//go:build !windows

package discovery

import (
	"context"

	"github.com/David-BOOM/OpenPrinterDriver/internal/identity"
)

// browseMDNSPlatform is a no-op on macOS and Linux where pure-Go UDP 5353
// handles mDNS/DNS-SD discovery directly.
func browseMDNSPlatform(_ context.Context, _ []string, _ MDNSOptions) []identity.Observation {
	return nil
}
