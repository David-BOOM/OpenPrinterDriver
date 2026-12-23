//go:build !windows

package ipc

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"net"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"syscall"
	"time"

	"github.com/David-BOOM/OpenPrinterDriver/internal/security"
)

const (
	defaultSocketName = "openprinterd.sock"
	// sun_path limit is 104 bytes on macOS/BSD and 108 bytes on Linux.
	maxUnixSocketPathLen = 96
)

// DefaultAddr returns the private Unix Domain Socket path inside a 0700 directory.
func DefaultAddr(stateDir string) (string, error) {
	var dir string
	if strings.TrimSpace(stateDir) != "" {
		dir = filepath.Clean(stateDir)
	} else if xdg := strings.TrimSpace(os.Getenv("XDG_RUNTIME_DIR")); xdg != "" {
		dir = filepath.Join(xdg, "openprinterd")
	} else if cache, err := os.UserCacheDir(); err == nil && cache != "" {
		dir = filepath.Join(cache, "OpenPrinterDriver")
	} else {
		dir = filepath.Join(os.TempDir(), fmt.Sprintf("openprinterd-%d", os.Geteuid()))
	}

	sockPath := filepath.Join(dir, defaultSocketName)
	if len(sockPath) > maxUnixSocketPathLen {
		sum := sha256.Sum256([]byte(sockPath))
		shortDir := filepath.Join(os.TempDir(), fmt.Sprintf("opd-%d-%s", os.Geteuid(), hex.EncodeToString(sum[:4])))
		sockPath = filepath.Join(shortDir, "ipc.sock")
	}
	return sockPath, nil
}

// ValidateAddr ensures addr is an absolute Unix socket path within sun_path bounds.
func ValidateAddr(addr string) error {
	clean := filepath.Clean(strings.TrimSpace(addr))
	if clean == "" || !filepath.IsAbs(clean) {
		return fmt.Errorf("%w: Unix socket path must be absolute", ErrInvalidAddr)
	}
	if len(clean) > maxUnixSocketPathLen {
		return fmt.Errorf("%w: Unix socket path exceeds %d bytes", ErrInvalidAddr, maxUnixSocketPathLen)
	}
	if strings.ContainsRune(clean, 0) {
		return fmt.Errorf("%w: NUL byte in socket path", ErrInvalidAddr)
	}
	return nil
}

func verifyOwnerUID(info os.FileInfo, path string) error {
	st, ok := info.Sys().(*syscall.Stat_t)
	if !ok {
		return fmt.Errorf("%w: unable to verify owner UID for %s", security.ErrInsecurePermissions, path)
	}
	euid := uint32(os.Geteuid())
	if st.Uid != euid {
		return fmt.Errorf("%w: %s owned by UID %d, want %d", security.ErrInsecurePermissions, path, st.Uid, euid)
	}
	return nil
}

func validateSocketDir(dir string) error {
	info, err := os.Lstat(dir)
	if err != nil {
		return fmt.Errorf("ipc: lstat socket dir %s: %w", dir, err)
	}
	if info.Mode()&os.ModeSymlink != 0 {
		return fmt.Errorf("%w: parent %s", security.ErrReparsePoint, dir)
	}
	if !info.IsDir() {
		return fmt.Errorf("%w: parent %s is not a directory", ErrInvalidAddr, dir)
	}
	if info.Mode().Perm()&0o077 != 0 {
		return fmt.Errorf("%w: parent %s has mode %04o", security.ErrInsecurePermissions, dir, info.Mode().Perm())
	}
	return verifyOwnerUID(info, dir)
}

func verifyPeerConnUID(conn net.Conn, expectedUID uint32, peerUIDFn func(net.Conn) (uint32, error)) error {
	if peerUIDFn == nil {
		peerUIDFn = peerUIDFromConn
	}
	peerUID, err := peerUIDFn(conn)
	if err != nil {
		return err
	}
	if peerUID != expectedUID {
		return fmt.Errorf("%w: peer UID %d does not match expected UID %d", security.ErrInsecurePermissions, peerUID, expectedUID)
	}
	return nil
}

type unixIPCListener struct {
	net.Listener
	path        string
	expectedUID uint32
	peerUIDFn   func(net.Conn) (uint32, error) // optional override for tests
	once        sync.Once
}

func (l *unixIPCListener) Accept() (net.Conn, error) {
	for {
		conn, err := l.Listener.Accept()
		if err != nil {
			return nil, err
		}
		if err := verifyPeerConnUID(conn, l.expectedUID, l.peerUIDFn); err != nil {
			_ = conn.Close()
			continue
		}
		return conn, nil
	}
}

func (l *unixIPCListener) Close() error {
	var err error
	l.once.Do(func() {
		err = l.Listener.Close()
		if info, lerr := os.Lstat(l.path); lerr == nil &&
			info.Mode()&os.ModeSocket != 0 &&
			info.Mode()&os.ModeSymlink == 0 &&
			verifyOwnerUID(info, l.path) == nil {
			_ = os.Remove(l.path)
		}
	})
	return err
}

func listenIPC(addr string) (net.Listener, error) {
	if err := ValidateAddr(addr); err != nil {
		return nil, err
	}
	clean := filepath.Clean(addr)
	dir := filepath.Dir(clean)
	if err := security.EnsurePrivateDir(dir); err != nil {
		return nil, fmt.Errorf("ipc: private socket dir %s: %w", dir, err)
	}
	if err := validateSocketDir(dir); err != nil {
		return nil, err
	}

	if info, err := os.Lstat(clean); err == nil {
		if info.Mode()&os.ModeSymlink != 0 {
			return nil, fmt.Errorf("%w: %s", security.ErrReparsePoint, clean)
		}
		if info.Mode()&os.ModeSocket == 0 {
			return nil, fmt.Errorf("%w: %s exists and is not a socket", ErrInvalidAddr, clean)
		}
		if err := verifyOwnerUID(info, clean); err != nil {
			return nil, err
		}
		// Check if an active daemon is already listening on this socket.
		probeConn, derr := net.DialTimeout("unix", clean, 200*time.Millisecond)
		if derr == nil {
			_ = probeConn.Close()
			return nil, fmt.Errorf("%w: %s", ErrAlreadyListening, clean)
		}
		if err := os.Remove(clean); err != nil {
			return nil, fmt.Errorf("ipc: remove stale socket %s: %w", clean, err)
		}
	} else if !errors.Is(err, os.ErrNotExist) {
		return nil, fmt.Errorf("ipc: lstat socket %s: %w", clean, err)
	}

	ln, err := net.Listen("unix", clean)
	if err != nil {
		return nil, fmt.Errorf("ipc: listen unix %s: %w", clean, err)
	}
	if err := os.Chmod(clean, 0o600); err != nil {
		_ = ln.Close()
		_ = os.Remove(clean)
		return nil, fmt.Errorf("ipc: chmod 0600 %s: %w", clean, err)
	}
	info, err := os.Lstat(clean)
	if err != nil {
		_ = ln.Close()
		_ = os.Remove(clean)
		return nil, fmt.Errorf("ipc: verify socket %s: %w", clean, err)
	}
	if info.Mode()&os.ModeSymlink != 0 {
		_ = ln.Close()
		return nil, fmt.Errorf("%w: %s", security.ErrReparsePoint, clean)
	}
	if info.Mode()&os.ModeSocket == 0 || info.Mode().Perm()&0o077 != 0 {
		_ = ln.Close()
		_ = os.Remove(clean)
		return nil, fmt.Errorf("%w: %s has mode %04o", security.ErrInsecurePermissions, clean, info.Mode().Perm())
	}
	if err := verifyOwnerUID(info, clean); err != nil {
		_ = ln.Close()
		return nil, err
	}
	return &unixIPCListener{
		Listener:    ln,
		path:        clean,
		expectedUID: uint32(os.Geteuid()),
	}, nil
}

// Dial connects to the local Unix Domain Socket after rejecting symlinks,
// non-owner UIDs, and insecure directory/socket permissions, and verifies
// peer credentials on the connected socket.
func Dial(ctx context.Context, addr string) (net.Conn, error) {
	if strings.TrimSpace(addr) == "" {
		var err error
		addr, err = DefaultAddr("")
		if err != nil {
			return nil, err
		}
	}
	if err := ValidateAddr(addr); err != nil {
		return nil, err
	}
	clean := filepath.Clean(addr)
	if err := validateSocketDir(filepath.Dir(clean)); err != nil {
		return nil, err
	}
	info, err := os.Lstat(clean)
	if err != nil {
		return nil, fmt.Errorf("ipc: dial %s: %w", clean, err)
	}
	if info.Mode()&os.ModeSymlink != 0 {
		return nil, fmt.Errorf("%w: %s", security.ErrReparsePoint, clean)
	}
	if info.Mode()&os.ModeSocket == 0 {
		return nil, fmt.Errorf("%w: %s is not a socket", ErrInvalidAddr, clean)
	}
	if info.Mode().Perm()&0o077 != 0 {
		return nil, fmt.Errorf("%w: %s has mode %04o", security.ErrInsecurePermissions, clean, info.Mode().Perm())
	}
	if err := verifyOwnerUID(info, clean); err != nil {
		return nil, err
	}
	var d net.Dialer
	conn, err := d.DialContext(ctx, "unix", clean)
	if err != nil {
		return nil, err
	}
	if err := verifyPeerConnUID(conn, uint32(os.Geteuid()), nil); err != nil {
		_ = conn.Close()
		return nil, err
	}
	return conn, nil
}
