//go:build windows

package ipc

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"net"
	"os"
	"runtime"
	"strings"
	"sync"
	"sync/atomic"
	"time"
	"unsafe"

	"golang.org/x/sys/windows"
)

const (
	pipePrefix                = `\\.\pipe\OpenPrinterDriver-`
	pipeAccessDuplex          = 0x00000003
	fileFlagFirstPipeInstance = 0x00080000
	fileFlagOverlapped        = 0x40000000
	pipeTypeByte              = 0x00000000
	pipeReadmodeByte          = 0x00000000
	pipeWait                  = 0x00000000
	pipeRejectRemoteClients   = 0x00000008
	securitySQOSPresent       = 0x00100000
	securityIdentification    = 0x00010000
	maxPipeInstances          = 32
	pipeBufferBytes           = 64 * 1024
)

var (
	modKernel32IPC      = windows.NewLazySystemDLL("kernel32.dll")
	procCreateNamedPipe = modKernel32IPC.NewProc("CreateNamedPipeW")
	procWaitNamedPipe   = modKernel32IPC.NewProc("WaitNamedPipeW")
)

// DefaultAddr returns the user-scoped local Windows Named Pipe path:
// \\.\pipe\OpenPrinterDriver-<userSIDHash>.
func DefaultAddr(_ string) (string, error) {
	tu, err := windows.GetCurrentProcessToken().GetTokenUser()
	if err != nil {
		return "", fmt.Errorf("ipc: GetTokenUser: %w", err)
	}
	sidStr := tu.User.Sid.String()
	sum := sha256.Sum256([]byte(sidStr))
	return pipePrefix + hex.EncodeToString(sum[:8]), nil
}

// ValidateAddr ensures addr is strictly a local OpenPrinterDriver Named Pipe
// (never a remote UNC/SMB path or traversal).
func ValidateAddr(addr string) error {
	if !strings.HasPrefix(addr, pipePrefix) {
		return fmt.Errorf("%w: must start with %s", ErrInvalidAddr, pipePrefix)
	}
	suffix := strings.TrimPrefix(addr, pipePrefix)
	if suffix == "" || len(suffix) > 96 {
		return fmt.Errorf("%w: invalid pipe suffix length", ErrInvalidAddr)
	}
	for i := 0; i < len(suffix); i++ {
		c := suffix[i]
		ok := (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') ||
			(c >= '0' && c <= '9') || c == '-' || c == '_'
		if !ok {
			return fmt.Errorf("%w: invalid character in pipe name", ErrInvalidAddr)
		}
	}
	return nil
}

type pipeAddr string

func (a pipeAddr) Network() string { return "pipe" }
func (a pipeAddr) String() string  { return string(a) }

type pipeListener struct {
	name       string
	name16     *uint16
	sd         *windows.SECURITY_DESCRIPTOR
	dacl       *windows.ACL
	closeEvent windows.Handle
	closed     atomic.Bool

	acceptMu sync.Mutex
	nextPipe windows.Handle
}

func listenIPC(addr string) (net.Listener, error) {
	if err := ValidateAddr(addr); err != nil {
		return nil, err
	}
	name16, err := windows.UTF16PtrFromString(addr)
	if err != nil {
		return nil, fmt.Errorf("%w: %v", ErrInvalidAddr, err)
	}
	sd, dacl, err := buildPipeSecurityDescriptor()
	if err != nil {
		return nil, err
	}
	closeEv, err := windows.CreateEvent(nil, 1, 0, nil)
	if err != nil {
		return nil, fmt.Errorf("ipc: CreateEvent: %w", err)
	}

	l := &pipeListener{
		name:       addr,
		name16:     name16,
		sd:         sd,
		dacl:       dacl,
		closeEvent: closeEv,
		nextPipe:   windows.InvalidHandle,
	}

	first, err := l.createPipeInstance(true)
	if err != nil {
		_ = windows.CloseHandle(closeEv)
		if errors.Is(err, windows.ERROR_ACCESS_DENIED) {
			return nil, fmt.Errorf("%w: %s", ErrAlreadyListening, addr)
		}
		return nil, err
	}
	l.nextPipe = first
	return l, nil
}

// buildPipeSecurityDescriptor creates a protected explicit-SID DACL granting
// GENERIC_ALL ONLY to the current process user SID, SYSTEM, and Administrators.
// Zero Everyone, Users, Authenticated Users, or Network SIDs are allowed.
func buildPipeSecurityDescriptor() (*windows.SECURITY_DESCRIPTOR, *windows.ACL, error) {
	tu, err := windows.GetCurrentProcessToken().GetTokenUser()
	if err != nil {
		return nil, nil, fmt.Errorf("ipc: GetTokenUser: %w", err)
	}
	systemSID, err := windows.CreateWellKnownSid(windows.WinLocalSystemSid)
	if err != nil {
		return nil, nil, fmt.Errorf("ipc: CreateWellKnownSid(SYSTEM): %w", err)
	}
	adminSID, err := windows.CreateWellKnownSid(windows.WinBuiltinAdministratorsSid)
	if err != nil {
		return nil, nil, fmt.Errorf("ipc: CreateWellKnownSid(Administrators): %w", err)
	}

	type trusteeSpec struct {
		sid   *windows.SID
		ttype windows.TRUSTEE_TYPE
	}
	candidates := []trusteeSpec{
		{sid: tu.User.Sid, ttype: windows.TRUSTEE_IS_USER},
		{sid: systemSID, ttype: windows.TRUSTEE_IS_WELL_KNOWN_GROUP},
		{sid: adminSID, ttype: windows.TRUSTEE_IS_WELL_KNOWN_GROUP},
	}
	var dedup []trusteeSpec
	for _, c := range candidates {
		dup := false
		for _, e := range dedup {
			if windows.EqualSid(c.sid, e.sid) {
				dup = true
				break
			}
		}
		if !dup {
			dedup = append(dedup, c)
		}
	}

	var pinner runtime.Pinner
	defer pinner.Unpin()
	entries := make([]windows.EXPLICIT_ACCESS, 0, len(dedup))
	for _, spec := range dedup {
		pinner.Pin(spec.sid)
		entries = append(entries, windows.EXPLICIT_ACCESS{
			AccessPermissions: windows.GENERIC_ALL,
			AccessMode:        windows.GRANT_ACCESS,
			Inheritance:       windows.NO_INHERITANCE,
			Trustee: windows.TRUSTEE{
				TrusteeForm:  windows.TRUSTEE_IS_SID,
				TrusteeType:  spec.ttype,
				TrusteeValue: windows.TrusteeValueFromSID(spec.sid),
			},
		})
	}
	dacl, err := windows.ACLFromEntries(entries, nil)
	runtime.KeepAlive(tu)
	if err != nil {
		return nil, nil, fmt.Errorf("ipc: ACLFromEntries: %w", err)
	}
	absSD, err := windows.NewSecurityDescriptor()
	if err != nil {
		return nil, nil, fmt.Errorf("ipc: NewSecurityDescriptor: %w", err)
	}
	if err := absSD.SetDACL(dacl, true, false); err != nil {
		return nil, nil, fmt.Errorf("ipc: SetDACL: %w", err)
	}
	if err := absSD.SetControl(windows.SE_DACL_PROTECTED, windows.SE_DACL_PROTECTED); err != nil {
		return nil, nil, fmt.Errorf("ipc: SetControl(SE_DACL_PROTECTED): %w", err)
	}
	selfRel, err := absSD.ToSelfRelative()
	runtime.KeepAlive(dacl)
	runtime.KeepAlive(absSD)
	if err != nil {
		return nil, nil, fmt.Errorf("ipc: ToSelfRelative: %w", err)
	}
	return selfRel, dacl, nil
}

func (l *pipeListener) createPipeInstance(first bool) (windows.Handle, error) {
	openMode := uint32(pipeAccessDuplex | fileFlagOverlapped)
	if first {
		openMode |= fileFlagFirstPipeInstance
	}
	pipeMode := uint32(pipeTypeByte | pipeReadmodeByte | pipeWait | pipeRejectRemoteClients)

	sa := windows.SecurityAttributes{
		Length:             uint32(unsafe.Sizeof(windows.SecurityAttributes{})),
		SecurityDescriptor: l.sd,
	}

	r1, _, callErr := procCreateNamedPipe.Call(
		uintptr(unsafe.Pointer(l.name16)),
		uintptr(openMode),
		uintptr(pipeMode),
		uintptr(maxPipeInstances),
		uintptr(pipeBufferBytes),
		uintptr(pipeBufferBytes),
		0,
		uintptr(unsafe.Pointer(&sa)),
	)
	runtime.KeepAlive(l.name16)
	runtime.KeepAlive(l.sd)
	runtime.KeepAlive(l.dacl)
	runtime.KeepAlive(&sa)

	h := windows.Handle(r1)
	if h == windows.InvalidHandle {
		if callErr != nil && !errors.Is(callErr, windows.ERROR_SUCCESS) {
			return windows.InvalidHandle, fmt.Errorf("ipc: CreateNamedPipeW(%s): %w", l.name, callErr)
		}
		return windows.InvalidHandle, fmt.Errorf("ipc: CreateNamedPipeW(%s) returned INVALID_HANDLE_VALUE", l.name)
	}
	return h, nil
}

func (l *pipeListener) Accept() (net.Conn, error) {
	l.acceptMu.Lock()
	defer l.acceptMu.Unlock()

	if l.closed.Load() {
		return nil, net.ErrClosed
	}
	h := l.nextPipe
	l.nextPipe = windows.InvalidHandle
	if h == windows.InvalidHandle {
		var err error
		h, err = l.createPipeInstance(false)
		if err != nil {
			return nil, err
		}
	}

	ioEv, err := windows.CreateEvent(nil, 1, 0, nil)
	if err != nil {
		_ = windows.CloseHandle(h)
		return nil, fmt.Errorf("ipc: CreateEvent: %w", err)
	}
	defer windows.CloseHandle(ioEv)

	ov := &windows.Overlapped{HEvent: ioEv}
	var pinner runtime.Pinner
	pinner.Pin(ov)
	defer pinner.Unpin()

	err = windows.ConnectNamedPipe(h, ov)
	if err != nil && !errors.Is(err, windows.ERROR_PIPE_CONNECTED) {
		if !errors.Is(err, windows.ERROR_IO_PENDING) {
			_ = windows.CloseHandle(h)
			return nil, fmt.Errorf("ipc: ConnectNamedPipe: %w", err)
		}
		ev, waitErr := windows.WaitForMultipleObjects([]windows.Handle{ioEv, l.closeEvent}, false, windows.INFINITE)
		if waitErr != nil || ev != windows.WAIT_OBJECT_0 {
			_ = windows.CancelIoEx(h, ov)
			var n uint32
			_ = windows.GetOverlappedResult(h, ov, &n, true)
			_ = windows.CloseHandle(h)
			if l.closed.Load() {
				return nil, net.ErrClosed
			}
			if waitErr != nil {
				return nil, waitErr
			}
			return nil, net.ErrClosed
		}
		var n uint32
		if err := windows.GetOverlappedResult(h, ov, &n, false); err != nil {
			_ = windows.CloseHandle(h)
			return nil, fmt.Errorf("ipc: ConnectNamedPipe result: %w", err)
		}
	}

	if !l.closed.Load() {
		if next, err := l.createPipeInstance(false); err == nil {
			l.nextPipe = next
		}
	}

	conn, err := newPipeConn(h, l.name)
	if err != nil {
		_ = windows.CloseHandle(h)
		return nil, err
	}
	return conn, nil
}

func (l *pipeListener) Close() error {
	if l.closed.Swap(true) {
		return nil
	}
	_ = windows.SetEvent(l.closeEvent)
	l.acceptMu.Lock()
	if l.nextPipe != windows.InvalidHandle {
		_ = windows.CloseHandle(l.nextPipe)
		l.nextPipe = windows.InvalidHandle
	}
	l.acceptMu.Unlock()
	_ = windows.CloseHandle(l.closeEvent)
	return nil
}

func (l *pipeListener) Addr() net.Addr {
	return pipeAddr(l.name)
}

// Dial connects to a local Windows Named Pipe with SECURITY_IDENTIFICATION so
// the server cannot impersonate the calling client token.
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
	name16, err := windows.UTF16PtrFromString(addr)
	if err != nil {
		return nil, fmt.Errorf("%w: %v", ErrInvalidAddr, err)
	}

	const flags = fileFlagOverlapped | securitySQOSPresent | securityIdentification
	for {
		if err := ctx.Err(); err != nil {
			return nil, err
		}
		h, err := windows.CreateFile(
			name16,
			windows.GENERIC_READ|windows.GENERIC_WRITE,
			0,
			nil,
			windows.OPEN_EXISTING,
			flags,
			0,
		)
		if err == nil {
			conn, cerr := newPipeConn(h, addr)
			if cerr != nil {
				_ = windows.CloseHandle(h)
				return nil, cerr
			}
			return conn, nil
		}
		if !errors.Is(err, windows.ERROR_PIPE_BUSY) {
			return nil, fmt.Errorf("ipc: dial %s: %w", addr, err)
		}
		waitMS := uint32(250)
		if dl, ok := ctx.Deadline(); ok {
			rem := time.Until(dl)
			if rem <= 0 {
				return nil, context.DeadlineExceeded
			}
			if rem < 250*time.Millisecond {
				waitMS = uint32(rem.Milliseconds())
				if waitMS < 1 {
					waitMS = 1
				}
			}
		}
		_, _, _ = procWaitNamedPipe.Call(uintptr(unsafe.Pointer(name16)), uintptr(waitMS))
		runtime.KeepAlive(name16)
	}
}

type pipeConn struct {
	h          windows.Handle
	addr       pipeAddr
	closeEvent windows.Handle
	readWake   windows.Handle
	writeWake  windows.Handle
	closed     atomic.Bool

	readMu        sync.Mutex
	writeMu       sync.Mutex
	readDeadline  atomic.Int64
	writeDeadline atomic.Int64
}

func newPipeConn(h windows.Handle, name string) (*pipeConn, error) {
	closeEv, err := windows.CreateEvent(nil, 1, 0, nil)
	if err != nil {
		return nil, err
	}
	readWake, err := windows.CreateEvent(nil, 1, 0, nil)
	if err != nil {
		_ = windows.CloseHandle(closeEv)
		return nil, err
	}
	writeWake, err := windows.CreateEvent(nil, 1, 0, nil)
	if err != nil {
		_ = windows.CloseHandle(closeEv)
		_ = windows.CloseHandle(readWake)
		return nil, err
	}
	return &pipeConn{
		h:          h,
		addr:       pipeAddr(name),
		closeEvent: closeEv,
		readWake:   readWake,
		writeWake:  writeWake,
	}, nil
}

func (c *pipeConn) Read(p []byte) (int, error) {
	c.readMu.Lock()
	defer c.readMu.Unlock()

	if c.closed.Load() {
		return 0, net.ErrClosed
	}
	if len(p) == 0 {
		return 0, nil
	}
	if dl := c.readDeadline.Load(); dl != 0 && time.Now().UnixNano() >= dl {
		return 0, os.ErrDeadlineExceeded
	}

	ioEv, err := windows.CreateEvent(nil, 1, 0, nil)
	if err != nil {
		return 0, err
	}
	defer windows.CloseHandle(ioEv)

	ov := &windows.Overlapped{HEvent: ioEv}
	var pinner runtime.Pinner
	pinner.Pin(ov)
	pinner.Pin(&p[0])
	defer pinner.Unpin()

	var n uint32
	err = windows.ReadFile(c.h, p, &n, ov)
	if err == nil {
		return int(n), nil
	}
	if isPipeEOF(err) {
		if n > 0 {
			return int(n), nil
		}
		return 0, io.EOF
	}
	if !errors.Is(err, windows.ERROR_IO_PENDING) {
		return 0, err
	}

	return c.waitOverlapped(ov, ioEv, c.readWake, &c.readDeadline, true)
}

func (c *pipeConn) Write(p []byte) (int, error) {
	c.writeMu.Lock()
	defer c.writeMu.Unlock()

	if c.closed.Load() {
		return 0, net.ErrClosed
	}
	if len(p) == 0 {
		return 0, nil
	}

	total := 0
	for total < len(p) {
		if c.closed.Load() {
			return total, net.ErrClosed
		}
		if dl := c.writeDeadline.Load(); dl != 0 && time.Now().UnixNano() >= dl {
			return total, os.ErrDeadlineExceeded
		}
		chunk := p[total:]
		if len(chunk) > pipeBufferBytes {
			chunk = chunk[:pipeBufferBytes]
		}
		n, err := c.writeChunkLocked(chunk)
		total += n
		if err != nil {
			return total, err
		}
		if n == 0 {
			return total, io.ErrShortWrite
		}
	}
	return total, nil
}

func (c *pipeConn) writeChunkLocked(chunk []byte) (int, error) {
	ioEv, err := windows.CreateEvent(nil, 1, 0, nil)
	if err != nil {
		return 0, err
	}
	defer windows.CloseHandle(ioEv)

	ov := &windows.Overlapped{HEvent: ioEv}
	var pinner runtime.Pinner
	pinner.Pin(ov)
	pinner.Pin(&chunk[0])
	defer pinner.Unpin()

	var n uint32
	err = windows.WriteFile(c.h, chunk, &n, ov)
	if err == nil {
		return int(n), nil
	}
	if !errors.Is(err, windows.ERROR_IO_PENDING) {
		if isPipeEOF(err) {
			return int(n), io.ErrClosedPipe
		}
		return int(n), err
	}
	return c.waitOverlapped(ov, ioEv, c.writeWake, &c.writeDeadline, false)
}

func (c *pipeConn) waitOverlapped(ov *windows.Overlapped, ioEv, wakeEv windows.Handle, dlAtom *atomic.Int64, isRead bool) (int, error) {
	handles := []windows.Handle{ioEv, c.closeEvent, wakeEv}
	for {
		timeoutMS := uint32(windows.INFINITE)
		if dl := dlAtom.Load(); dl != 0 {
			rem := time.Until(time.Unix(0, dl))
			if rem <= 0 {
				return c.cancelAndDrain(ov, os.ErrDeadlineExceeded)
			}
			ms := rem.Milliseconds()
			if ms < 1 {
				ms = 1
			} else if ms > 0x7FFFFFFF {
				ms = 0x7FFFFFFF
			}
			timeoutMS = uint32(ms)
		}

		ev, waitErr := windows.WaitForMultipleObjects(handles, false, timeoutMS)
		switch {
		case waitErr != nil:
			return c.cancelAndDrain(ov, waitErr)
		case ev == windows.WAIT_OBJECT_0:
			var n uint32
			err := windows.GetOverlappedResult(c.h, ov, &n, false)
			if err == nil {
				return int(n), nil
			}
			if isPipeEOF(err) {
				if isRead {
					if n > 0 {
						return int(n), nil
					}
					return 0, io.EOF
				}
				return int(n), io.ErrClosedPipe
			}
			return int(n), err
		case ev == windows.WAIT_OBJECT_0+1:
			return c.cancelAndDrain(ov, net.ErrClosed)
		case ev == windows.WAIT_OBJECT_0+2:
			_ = windows.ResetEvent(wakeEv)
			continue
		case ev == uint32(windows.WAIT_TIMEOUT):
			return c.cancelAndDrain(ov, os.ErrDeadlineExceeded)
		default:
			return c.cancelAndDrain(ov, fmt.Errorf("ipc: unexpected wait result %d", ev))
		}
	}
}

func (c *pipeConn) cancelAndDrain(ov *windows.Overlapped, reason error) (int, error) {
	_ = windows.CancelIoEx(c.h, ov)
	var n uint32
	if err := windows.GetOverlappedResult(c.h, ov, &n, true); err == nil && n > 0 {
		return int(n), nil
	}
	return 0, reason
}

func isPipeEOF(err error) bool {
	return errors.Is(err, windows.ERROR_BROKEN_PIPE) ||
		errors.Is(err, windows.ERROR_PIPE_NOT_CONNECTED) ||
		errors.Is(err, windows.ERROR_NO_DATA) ||
		errors.Is(err, windows.ERROR_HANDLE_EOF)
}

func (c *pipeConn) Close() error {
	if c.closed.Swap(true) {
		return nil
	}
	_ = windows.SetEvent(c.closeEvent)
	// Wait for any in-flight Read/Write to complete CancelIoEx + GetOverlappedResult
	// before closing handles so no syscall ever references a closed handle.
	c.readMu.Lock()
	c.writeMu.Lock()
	err := windows.CloseHandle(c.h)
	_ = windows.CloseHandle(c.closeEvent)
	_ = windows.CloseHandle(c.readWake)
	_ = windows.CloseHandle(c.writeWake)
	c.writeMu.Unlock()
	c.readMu.Unlock()
	return err
}

func (c *pipeConn) LocalAddr() net.Addr  { return c.addr }
func (c *pipeConn) RemoteAddr() net.Addr { return c.addr }

func (c *pipeConn) SetDeadline(t time.Time) error {
	_ = c.SetReadDeadline(t)
	return c.SetWriteDeadline(t)
}

func (c *pipeConn) SetReadDeadline(t time.Time) error {
	if t.IsZero() {
		c.readDeadline.Store(0)
	} else {
		c.readDeadline.Store(t.UnixNano())
	}
	if !c.closed.Load() {
		_ = windows.SetEvent(c.readWake)
	}
	return nil
}

func (c *pipeConn) SetWriteDeadline(t time.Time) error {
	if t.IsZero() {
		c.writeDeadline.Store(0)
	} else {
		c.writeDeadline.Store(t.UnixNano())
	}
	if !c.closed.Load() {
		_ = windows.SetEvent(c.writeWake)
	}
	return nil
}
