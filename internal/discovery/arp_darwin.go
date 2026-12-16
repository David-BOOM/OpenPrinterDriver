//go:build darwin

package discovery

import (
	"context"
	"fmt"
	"net/netip"
	"os/exec"
	"time"
)

// SnapshotARPTable reads the macOS kernel ARP table via argv-only `arp -an`
// (zero shell invocation) and returns map[normalizedMAC][]netip.Addr.
func SnapshotARPTable() (map[string][]netip.Addr, error) {
	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
	defer cancel()

	out, err := exec.CommandContext(ctx, "arp", "-an").Output()
	if err != nil {
		return nil, fmt.Errorf("arp -an failed: %w", err)
	}
	return ParseDarwinARPOutput(out), nil
}
