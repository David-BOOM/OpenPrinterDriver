//go:build windows

package security

import (
	"encoding/binary"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"unicode/utf16"

	"golang.org/x/sys/windows"
)

func TestWindowsPrivateDirAndFileDACL(t *testing.T) {
	base := t.TempDir()
	dir := filepath.Join(base, "private_spool")
	if err := EnsurePrivateDir(dir); err != nil {
		t.Fatalf("EnsurePrivateDir: %v", err)
	}
	assertProtectedExplicitDACL(t, dir)

	filePath := filepath.Join(dir, "job.enc")
	f, err := CreatePrivateFile(filePath)
	if err != nil {
		t.Fatalf("CreatePrivateFile: %v", err)
	}
	_, _ = f.WriteString("encrypted-bytes")
	_ = f.Close()
	assertProtectedExplicitDACL(t, filePath)
}

func TestWindowsReparsePointRejected(t *testing.T) {
	base := t.TempDir()
	realDir := filepath.Join(base, "real")
	if err := os.Mkdir(realDir, 0o700); err != nil {
		t.Fatalf("mkdir real: %v", err)
	}
	junction := filepath.Join(base, "junction")
	if err := createNTFSJunction(junction, realDir); err != nil {
		t.Skipf("unable to create NTFS junction in test environment: %v", err)
	}

	if err := EnsurePrivateDir(junction); !errors.Is(err, ErrReparsePoint) {
		t.Errorf("EnsurePrivateDir(junction) = %v, want ErrReparsePoint", err)
	}
	if _, err := CreatePrivateFile(filepath.Join(junction, "evil.enc")); !errors.Is(err, ErrReparsePoint) {
		t.Errorf("CreatePrivateFile inside junction = %v, want ErrReparsePoint", err)
	}
}

func assertProtectedExplicitDACL(t *testing.T, path string) {
	t.Helper()
	sd, err := windows.GetNamedSecurityInfo(path, windows.SE_FILE_OBJECT, windows.DACL_SECURITY_INFORMATION)
	if err != nil {
		t.Fatalf("GetNamedSecurityInfo(%s): %v", path, err)
	}
	ctrl, _, err := sd.Control()
	if err != nil {
		t.Fatalf("sd.Control(%s): %v", path, err)
	}
	if ctrl&windows.SE_DACL_PROTECTED == 0 {
		t.Errorf("%s: SE_DACL_PROTECTED not set (control=0x%x)", path, ctrl)
	}

	sddl := sd.String()
	if !strings.HasPrefix(sddl, "D:P") {
		t.Errorf("%s: SDDL=%q does not have protected DACL prefix D:P", path, sddl)
	}

	// Must have ZERO Users (BU), Authenticated Users (AU), Everyone (WD), or OWNER RIGHTS (OW) ACEs.
	forbiddenTrustees := []string{";BU)", ";S-1-5-32-545)", ";AU)", ";S-1-5-11)", ";WD)", ";S-1-1-0)", ";OW)", ";S-1-3-4)"}
	for _, ft := range forbiddenTrustees {
		if strings.Contains(sddl, ft) {
			t.Errorf("%s: forbidden trustee %q found in SDDL %q", path, ft, sddl)
		}
	}

	// Must grant access ONLY to SYSTEM, Administrators, and current process user SID.
	tu, err := windows.GetCurrentProcessToken().GetTokenUser()
	if err != nil {
		t.Fatalf("GetTokenUser: %v", err)
	}
	userSIDStr := tu.User.Sid.String()
	allowedTrustees := map[string]bool{
		"SY":         true,
		"BA":         true,
		userSIDStr:   true,
	}
	seenTrustees := make(map[string]bool)
	rest := sddl
	for {
		open := strings.IndexByte(rest, '(')
		if open < 0 {
			break
		}
		closeIdx := strings.IndexByte(rest[open:], ')')
		if closeIdx < 0 {
			break
		}
		ace := rest[open+1 : open+closeIdx]
		parts := strings.Split(ace, ";")
		if len(parts) < 6 {
			t.Fatalf("%s: unexpected ACE syntax %q in SDDL %q", path, ace, sddl)
		}
		trustee := parts[5]
		if !allowedTrustees[trustee] {
			t.Errorf("%s: unexpected ACE trustee %q in SDDL %q", path, trustee, sddl)
		}
		seenTrustees[trustee] = true
		rest = rest[open+closeIdx+1:]
	}
	for _, required := range []string{"SY", "BA", userSIDStr} {
		if !seenTrustees[required] {
			t.Errorf("%s: required trustee %q missing from SDDL %q", path, required, sddl)
		}
	}
}

// createNTFSJunction creates an NTFS mount-point junction using pure Win32
// DeviceIoControl (FSCTL_SET_REPARSE_POINT) without invoking any shell.
func createNTFSJunction(junctionPath, targetPath string) error {
	if err := os.Mkdir(junctionPath, 0o700); err != nil {
		return err
	}
	p16, err := windows.UTF16PtrFromString(junctionPath)
	if err != nil {
		return err
	}
	h, err := windows.CreateFile(
		p16,
		windows.GENERIC_WRITE,
		0,
		nil,
		windows.OPEN_EXISTING,
		windows.FILE_FLAG_BACKUP_SEMANTICS|windows.FILE_FLAG_OPEN_REPARSE_POINT,
		0,
	)
	if err != nil {
		return err
	}
	defer windows.CloseHandle(h)

	absTarget, err := filepath.Abs(targetPath)
	if err != nil {
		return err
	}
	subst := utf16.Encode([]rune(`\??\` + absTarget))
	printName := utf16.Encode([]rune(absTarget))

	substBytes := len(subst) * 2
	printBytes := len(printName) * 2
	pathBufBytes := substBytes + 2 + printBytes + 2 // NUL terminators
	reparseDataLen := 8 + pathBufBytes
	buf := make([]byte, 8+reparseDataLen)

	const (
		ioReparseTagMountPoint = 0xA0000003
		fsctlSetReparsePoint   = 0x000900A4
	)
	binary.LittleEndian.PutUint32(buf[0:4], ioReparseTagMountPoint)
	binary.LittleEndian.PutUint16(buf[4:6], uint16(reparseDataLen))
	binary.LittleEndian.PutUint16(buf[6:8], 0)
	binary.LittleEndian.PutUint16(buf[8:10], 0)                      // SubstituteNameOffset
	binary.LittleEndian.PutUint16(buf[10:12], uint16(substBytes))    // SubstituteNameLength
	binary.LittleEndian.PutUint16(buf[12:14], uint16(substBytes+2))  // PrintNameOffset
	binary.LittleEndian.PutUint16(buf[14:16], uint16(printBytes))    // PrintNameLength

	off := 16
	for _, u := range subst {
		binary.LittleEndian.PutUint16(buf[off:off+2], u)
		off += 2
	}
	off += 2 // NUL
	for _, u := range printName {
		binary.LittleEndian.PutUint16(buf[off:off+2], u)
		off += 2
	}

	var returned uint32
	return windows.DeviceIoControl(
		h,
		fsctlSetReparsePoint,
		&buf[0],
		uint32(len(buf)),
		nil,
		0,
		&returned,
		nil,
	)
}
