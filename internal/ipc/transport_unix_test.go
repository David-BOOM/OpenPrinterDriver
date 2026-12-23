//go:build !windows

package ipc

import (
	"context"
	"errors"
	"io/fs"
	"net"
	"os"
	"path/filepath"
	"syscall"
	"testing"
	"time"

	"github.com/David-BOOM/OpenPrinterDriver/internal/security"
)

type fakeFileInfo struct {
	name string
	mode fs.FileMode
	sys  any
}

func (f fakeFileInfo) Name() string       { return f.name }
func (f fakeFileInfo) Size() int64        { return 0 }
func (f fakeFileInfo) Mode() fs.FileMode  { return f.mode }
func (f fakeFileInfo) ModTime() time.Time { return time.Time{} }
func (f fakeFileInfo) IsDir() bool        { return f.mode.IsDir() }
func (f fakeFileInfo) Sys() any           { return f.sys }

func TestUnixVerifyOwnerUIDRejectsForeignUID(t *testing.T) {
	euid := uint32(os.Geteuid())

	okInfo := fakeFileInfo{name: "ipc.sock", mode: os.ModeSocket | 0o600, sys: &syscall.Stat_t{Uid: euid}}
	if err := verifyOwnerUID(okInfo, "/tmp/ipc.sock"); err != nil {
		t.Fatalf("verifyOwnerUID(matching euid=%d) failed: %v", euid, err)
	}

	foreignInfo := fakeFileInfo{name: "ipc.sock", mode: os.ModeSocket | 0o600, sys: &syscall.Stat_t{Uid: euid + 1}}
	if err := verifyOwnerUID(foreignInfo, "/tmp/ipc.sock"); !errors.Is(err, security.ErrInsecurePermissions) {
		t.Fatalf("CSO-03 regression: foreign UID err = %v, want security.ErrInsecurePermissions", err)
	}

	nilSys := fakeFileInfo{name: "ipc.sock", mode: os.ModeSocket | 0o600, sys: nil}
	if err := verifyOwnerUID(nilSys, "/tmp/ipc.sock"); !errors.Is(err, security.ErrInsecurePermissions) {
		t.Fatalf("CSO-03 regression: missing Stat_t err = %v, want security.ErrInsecurePermissions", err)
	}
}

type fakeConn struct {
	net.Conn
	closed bool
}

func (c *fakeConn) Close() error {
	c.closed = true
	return nil
}

type scriptedListener struct {
	conns []net.Conn
	idx   int
}

func (l *scriptedListener) Accept() (net.Conn, error) {
	if l.idx >= len(l.conns) {
		return nil, net.ErrClosed
	}
	c := l.conns[l.idx]
	l.idx++
	return c, nil
}
func (l *scriptedListener) Close() error   { return nil }
func (l *scriptedListener) Addr() net.Addr { return &net.UnixAddr{Name: "/tmp/test.sock", Net: "unix"} }

func TestUnixListenerAcceptRejectsMismatchedPeerUID(t *testing.T) {
	euid := uint32(os.Geteuid())
	badConn := &fakeConn{}
	goodConn := &fakeConn{}

	ln := &unixIPCListener{
		Listener:    &scriptedListener{conns: []net.Conn{badConn, goodConn}},
		path:        "/tmp/nonexistent-test.sock",
		expectedUID: euid,
		peerUIDFn: func(c net.Conn) (uint32, error) {
			if c == badConn {
				return euid + 1, nil
			}
			return euid, nil
		},
	}

	got, err := ln.Accept()
	if err != nil {
		t.Fatalf("Accept failed: %v", err)
	}
	if !badConn.closed {
		t.Fatalf("CSO-03 regression: connection with foreign peer UID was NOT closed")
	}
	if got != goodConn {
		t.Fatalf("Accept returned %v, want goodConn", got)
	}
}

func TestUnixListenAndDialEnforcesSocketDirAndPeerCred(t *testing.T) {
	base := t.TempDir()
	sockDir := filepath.Join(base, "run")
	sockPath := filepath.Join(sockDir, "ipc.sock")

	ln, err := listenIPC(sockPath)
	if err != nil {
		t.Fatalf("listenIPC failed: %v", err)
	}
	defer ln.Close()

	// Reject group-readable socket directory on Dial.
	if err := os.Chmod(sockDir, 0o750); err != nil {
		t.Fatalf("chmod 0750: %v", err)
	}
	if _, err := Dial(context.Background(), sockPath); !errors.Is(err, security.ErrInsecurePermissions) {
		t.Fatalf("Dial with 0750 dir err = %v, want security.ErrInsecurePermissions", err)
	}
	if err := os.Chmod(sockDir, 0o700); err != nil {
		t.Fatalf("chmod 0700: %v", err)
	}

	acceptCh := make(chan error, 1)
	go func() {
		conn, aerr := ln.Accept()
		if conn != nil {
			_ = conn.Close()
		}
		acceptCh <- aerr
	}()

	conn, err := Dial(context.Background(), sockPath)
	if err != nil {
		t.Fatalf("Dial with valid 0700 dir and matching peer UID failed: %v", err)
	}
	_ = conn.Close()
	if aerr := <-acceptCh; aerr != nil {
		t.Fatalf("Accept with matching peer UID failed: %v", aerr)
	}
}
