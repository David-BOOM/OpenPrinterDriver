package discovery

import (
	"context"
	"encoding/binary"
	"errors"
	"fmt"
	"net"
	"net/netip"
	"sort"
	"strconv"
	"sync"
	"time"

	"github.com/David-BOOM/OpenPrinterDriver/internal/identity"
	"github.com/David-BOOM/OpenPrinterDriver/internal/security"
)

const (
	// DefaultSubnetMaxConcurrency enforces the hard concurrency ceiling for /24 scans.
	DefaultSubnetMaxConcurrency = 24
	// DefaultSubnetDialTimeout is the per-port TCP dial timeout for last-resort probing.
	DefaultSubnetDialTimeout = 250 * time.Millisecond
)

// DefaultSubnetPorts lists the default TCP ports probed during last-resort /24 fallback.
var DefaultSubnetPorts = []uint16{631, 9100}

// ErrInvalidSubnetPrefix indicates the supplied subnet prefix is invalid or not IPv4.
var ErrInvalidSubnetPrefix = errors.New("discovery: invalid or non-IPv4 subnet prefix")

// SubnetProbeOptions configures the bounded, rate-limited /24 last-resort probe.
type SubnetProbeOptions struct {
	Ports                 []uint16
	MaxConcurrency        int
	DialTimeout           time.Duration
	AllowLoopbackForTests bool
	// DialFunc overrides the dialer for unit tests; defaults to security.SafeDialContext.
	DialFunc func(ctx context.Context, network, addr string) (net.Conn, error)
}

// SubnetCandidate represents an open TCP printer port found during subnet probing.
// Callers MUST strictly verify printer identity (IPP/SNMP) before rebinding.
type SubnetCandidate struct {
	IP        netip.Addr
	Port      uint16
	Transport identity.TransportKind
}

// ProbeSubnet performs a strictly bounded TCP probe over at most a /24 IPv4 prefix
// (<= 254 host addresses), capped at 24 concurrent dials and 250ms dial timeout by default.
// Every candidate address and port is validated through security.ValidatePrinterAddr
// before dialing.
func ProbeSubnet(ctx context.Context, prefix netip.Prefix, opts SubnetProbeOptions) ([]SubnetCandidate, error) {
	if !prefix.IsValid() {
		return nil, ErrInvalidSubnetPrefix
	}
	baseAddr := prefix.Addr().WithZone("").Unmap()
	if !baseAddr.Is4() {
		return nil, ErrInvalidSubnetPrefix
	}

	// Enforce hard /24 prefix cap even if caller supplies /16 or /8.
	bits := prefix.Bits()
	if bits < 24 {
		bits = 24
	}
	clamped := netip.PrefixFrom(baseAddr, bits).Masked()

	ports := opts.Ports
	if len(ports) == 0 {
		ports = DefaultSubnetPorts
	}
	maxConc := opts.MaxConcurrency
	if maxConc <= 0 || maxConc > DefaultSubnetMaxConcurrency {
		maxConc = DefaultSubnetMaxConcurrency
	}
	dialTimeout := opts.DialTimeout
	if dialTimeout <= 0 {
		dialTimeout = DefaultSubnetDialTimeout
	}

	dialFn := opts.DialFunc
	if dialFn == nil {
		dialFn = security.SafeDialContext(opts.AllowLoopbackForTests)
	}

	hosts := enumerateIPv4Hosts(clamped)
	if len(hosts) == 0 {
		return nil, nil
	}

	type target struct {
		ip   netip.Addr
		port uint16
	}
	var targets []target
	for _, ip := range hosts {
		for _, port := range ports {
			var err error
			if opts.AllowLoopbackForTests && ip.IsLoopback() && port >= 32768 {
				err = security.ValidatePrinterAddrWithPorts(ip, port, true, port)
			} else {
				err = security.ValidatePrinterAddr(ip, port, opts.AllowLoopbackForTests)
			}
			if err != nil {
				continue
			}
			targets = append(targets, target{ip: ip, port: port})
		}
	}
	if len(targets) == 0 {
		return nil, nil
	}

	sem := make(chan struct{}, maxConc)
	var (
		mu         sync.Mutex
		candidates []SubnetCandidate
		wg         sync.WaitGroup
	)

loop:
	for _, tgt := range targets {
		select {
		case <-ctx.Done():
			break loop
		case sem <- struct{}{}:
		}

		wg.Add(1)
		go func(ip netip.Addr, port uint16) {
			defer wg.Done()
			defer func() { <-sem }()

			if ctx.Err() != nil {
				return
			}
			dialCtx, cancel := context.WithTimeout(ctx, dialTimeout)
			defer cancel()

			addrStr := net.JoinHostPort(ip.String(), strconv.Itoa(int(port)))
			conn, err := dialFn(dialCtx, "tcp", addrStr)
			if err != nil {
				return
			}
			_ = conn.Close()

			mu.Lock()
			candidates = append(candidates, SubnetCandidate{
				IP:        ip,
				Port:      port,
				Transport: transportForPort(port),
			})
			mu.Unlock()
		}(tgt.ip, tgt.port)
	}

	wg.Wait()

	sort.Slice(candidates, func(i, j int) bool {
		if c := candidates[i].IP.Compare(candidates[j].IP); c != 0 {
			return c < 0
		}
		return candidates[i].Port < candidates[j].Port
	})
	if ctx.Err() != nil && len(candidates) == 0 {
		return nil, ctx.Err()
	}
	return candidates, nil
}

// LocalLANPrefixes returns /24-clamped RFC1918 IPv4 prefixes for active, non-loopback,
// non-point-to-point network interfaces on the host.
func LocalLANPrefixes() []netip.Prefix {
	ifaces, err := net.Interfaces()
	if err != nil {
		return nil
	}
	seen := make(map[netip.Prefix]struct{})
	var out []netip.Prefix
	for _, iface := range ifaces {
		if iface.Flags&net.FlagUp == 0 || iface.Flags&net.FlagLoopback != 0 || iface.Flags&net.FlagPointToPoint != 0 {
			continue
		}
		addrs, err := iface.Addrs()
		if err != nil {
			continue
		}
		for _, a := range addrs {
			ipNet, ok := a.(*net.IPNet)
			if !ok {
				continue
			}
			addr, ok := netip.AddrFromSlice(ipNet.IP)
			if !ok {
				continue
			}
			addr = addr.Unmap()
			if !addr.Is4() || security.ValidatePrinterIP(addr, false) != nil {
				continue
			}
			ones, _ := ipNet.Mask.Size()
			if ones < 24 {
				ones = 24
			}
			pfx := netip.PrefixFrom(addr, ones).Masked()
			if _, exists := seen[pfx]; !exists {
				seen[pfx] = struct{}{}
				out = append(out, pfx)
			}
		}
	}
	return out
}

func enumerateIPv4Hosts(prefix netip.Prefix) []netip.Addr {
	bits := prefix.Bits()
	if bits < 24 || bits > 32 {
		return nil
	}
	ip4 := prefix.Addr().As4()
	base := binary.BigEndian.Uint32(ip4[:])
	total := uint32(1) << (32 - bits)

	if bits == 32 {
		return []netip.Addr{prefix.Addr()}
	}
	if bits == 31 {
		out := make([]netip.Addr, 0, 2)
		for i := uint32(0); i < 2; i++ {
			var b [4]byte
			binary.BigEndian.PutUint32(b[:], base+i)
			out = append(out, netip.AddrFrom4(b))
		}
		return out
	}

	// Skip network address (0) and broadcast address (total-1).
	out := make([]netip.Addr, 0, total-2)
	for i := uint32(1); i < total-1; i++ {
		var b [4]byte
		binary.BigEndian.PutUint32(b[:], base+i)
		out = append(out, netip.AddrFrom4(b))
	}
	return out
}

func transportForPort(port uint16) identity.TransportKind {
	switch port {
	case 443, 8443:
		return identity.TransportIPPS
	case 631, 80, 8080:
		return identity.TransportIPP
	case 515:
		return identity.TransportLPR515
	default:
		return identity.TransportRAW9100
	}
}

// String formats a SubnetCandidate concisely for diagnostics.
func (c SubnetCandidate) String() string {
	return fmt.Sprintf("%s:%d (%s)", c.IP, c.Port, c.Transport)
}
