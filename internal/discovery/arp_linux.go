//go:build linux

package discovery

import (
	"fmt"
	"net/netip"
	"os"
)

// SnapshotARPTable reads the Linux kernel ARP cache directly from /proc/net/arp
// without spawning any subprocess.
func SnapshotARPTable() (map[string][]netip.Addr, error) {
	data, err := os.ReadFile("/proc/net/arp")
	if err != nil {
		return nil, fmt.Errorf("read /proc/net/arp: %w", err)
	}
	return ParseLinuxProcNetARP(data), nil
}
