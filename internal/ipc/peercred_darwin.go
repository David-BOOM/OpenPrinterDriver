//go:build darwin

package ipc

import (
	"fmt"
	"net"

	"github.com/David-BOOM/OpenPrinterDriver/internal/security"
	"golang.org/x/sys/unix"
)

func peerUIDFromConn(conn net.Conn) (uint32, error) {
	uc, ok := conn.(*net.UnixConn)
	if !ok {
		return 0, fmt.Errorf("%w: expected Unix domain socket connection", security.ErrInsecurePermissions)
	}
	raw, err := uc.SyscallConn()
	if err != nil {
		return 0, fmt.Errorf("%w: syscall conn: %v", security.ErrInsecurePermissions, err)
	}
	var (
		cred   *unix.Xucred
		optErr error
	)
	if ctrlErr := raw.Control(func(fd uintptr) {
		cred, optErr = unix.GetsockoptXucred(int(fd), unix.SOL_LOCAL, unix.LOCAL_PEERCRED)
	}); ctrlErr != nil {
		return 0, fmt.Errorf("%w: LOCAL_PEERCRED control: %v", security.ErrInsecurePermissions, ctrlErr)
	}
	if optErr != nil {
		return 0, fmt.Errorf("%w: LOCAL_PEERCRED: %v", security.ErrInsecurePermissions, optErr)
	}
	return cred.Uid, nil
}
