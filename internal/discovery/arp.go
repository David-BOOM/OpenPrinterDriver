package discovery

import (
	"bufio"
	"bytes"
	"net/netip"
	"sort"
	"strings"

	"github.com/David-BOOM/OpenPrinterDriver/internal/identity"
)

// LookupMACByIP resolves an IP address to its normalized lowercase MAC address
// ("aa:bb:cc:dd:ee:ff") from the local OS ARP/NDP neighbor cache.
func LookupMACByIP(ip netip.Addr) (string, bool) {
	if !ip.IsValid() {
		return "", false
	}
	target := ip.WithZone("").Unmap()
	table, err := SnapshotARPTable()
	if err != nil {
		return "", false
	}
	// Deterministic lookup order across normalized MAC keys.
	macs := make([]string, 0, len(table))
	for mac := range table {
		macs = append(macs, mac)
	}
	sort.Strings(macs)
	for _, mac := range macs {
		for _, addr := range table[mac] {
			if addr.WithZone("").Unmap() == target {
				return mac, true
			}
		}
	}
	return "", false
}

// LookupIPByMAC returns all IP addresses currently mapped to mac in the OS
// ARP/NDP neighbor cache (used as fast Stage 1 DHCP relocation in <5 ms).
func LookupIPByMAC(mac string) ([]netip.Addr, error) {
	norm := identity.NormalizeMAC(mac)
	if norm == "" {
		return nil, nil
	}
	table, err := SnapshotARPTable()
	if err != nil {
		return nil, err
	}
	ips := table[norm]
	if len(ips) == 0 {
		return nil, nil
	}
	out := make([]netip.Addr, len(ips))
	copy(out, ips)
	return out, nil
}

// ParseLinuxProcNetARP parses the contents of Linux /proc/net/arp into a
// map[normalizedMAC][]netip.Addr, skipping incomplete (flags == 0x0) entries.
func ParseLinuxProcNetARP(data []byte) map[string][]netip.Addr {
	entries := make(map[string][]netip.Addr)
	sc := bufio.NewScanner(bytes.NewReader(data))
	first := true
	for sc.Scan() {
		line := strings.TrimSpace(sc.Text())
		if line == "" {
			continue
		}
		if first && strings.HasPrefix(line, "IP address") {
			first = false
			continue
		}
		first = false

		fields := strings.Fields(line)
		// Format: IP address | HW type | Flags | HW address | Mask | Device
		if len(fields) < 4 {
			continue
		}
		// Flags 0x0 indicates incomplete / unresolved entry.
		if strings.EqualFold(fields[2], "0x0") {
			continue
		}
		addr, err := netip.ParseAddr(fields[0])
		if err != nil {
			continue
		}
		mac := normalizeARPMAC(fields[3])
		if mac == "" {
			continue
		}
		addARPAddr(entries, mac, addr.WithZone("").Unmap())
	}
	sortARPMap(entries)
	return entries
}

// ParseDarwinARPOutput parses macOS `arp -an` output into a
// map[normalizedMAC][]netip.Addr, zero-padding single-digit BSD hex octets.
func ParseDarwinARPOutput(data []byte) map[string][]netip.Addr {
	entries := make(map[string][]netip.Addr)
	sc := bufio.NewScanner(bytes.NewReader(data))
	for sc.Scan() {
		line := strings.TrimSpace(sc.Text())
		if line == "" {
			continue
		}
		// Example: "? (192.168.1.42) at 30:8:99:a:fa:c2 on en0 ifscope [ethernet]"
		lp := strings.IndexByte(line, '(')
		rp := strings.IndexByte(line, ')')
		if lp < 0 || rp <= lp+1 {
			continue
		}
		addr, err := netip.ParseAddr(line[lp+1 : rp])
		if err != nil {
			continue
		}
		rest := strings.TrimSpace(line[rp+1:])
		if !strings.HasPrefix(rest, "at ") {
			continue
		}
		fields := strings.Fields(rest[3:])
		if len(fields) == 0 {
			continue
		}
		rawMAC := fields[0]
		if strings.EqualFold(rawMAC, "(incomplete)") {
			continue
		}
		mac := normalizeARPMAC(rawMAC)
		if mac == "" {
			continue
		}
		addARPAddr(entries, mac, addr.WithZone("").Unmap())
	}
	sortARPMap(entries)
	return entries
}

// normalizeARPMAC pads single-digit colon-separated hex octets (as emitted by
// BSD/macOS `arp -an`) before delegating to identity.NormalizeMAC.
func normalizeARPMAC(raw string) string {
	s := strings.TrimSpace(raw)
	if strings.Contains(s, ":") {
		parts := strings.Split(s, ":")
		if len(parts) == 6 {
			for i, p := range parts {
				if len(p) == 1 {
					parts[i] = "0" + p
				}
			}
			s = strings.Join(parts, ":")
		}
	}
	return identity.NormalizeMAC(s)
}

func addARPAddr(m map[string][]netip.Addr, mac string, addr netip.Addr) {
	if !addr.IsValid() || mac == "" {
		return
	}
	for _, existing := range m[mac] {
		if existing == addr {
			return
		}
	}
	m[mac] = append(m[mac], addr)
}

func sortARPMap(m map[string][]netip.Addr) {
	for mac, addrs := range m {
		sort.Slice(addrs, func(i, j int) bool {
			return addrs[i].Compare(addrs[j]) < 0
		})
		m[mac] = addrs
	}
}
