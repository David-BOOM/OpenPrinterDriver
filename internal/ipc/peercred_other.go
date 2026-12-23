//go:build !windows && !linux && !darwin

package ipc

import (
	"fmt"
	"net"

	"github.com/David-BOOM/OpenPrinterDriver/internal/security"
)

func peerUIDFromConn(_ net.Conn) (uint32, error) {
	return 0, fmt.Errorf("%w: peer credential verification unsupported on this platform", security.ErrInsecurePermissions)
}
