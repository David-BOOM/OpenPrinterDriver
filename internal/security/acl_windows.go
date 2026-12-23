//go:build windows

package security

import (
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"runtime"
	"unsafe"

	"golang.org/x/sys/windows"
)

var (
	// ErrReparsePoint indicates a symlink, junction, or mount point was detected and rejected.
	ErrReparsePoint = errors.New("security: reparse point or symlink rejected")
	// ErrInsecurePermissions indicates an existing private file or directory has unsafe ACLs/mode.
	ErrInsecurePermissions = errors.New("security: insecure file or directory permissions")
)

// EnsurePrivateDir creates path if absent, rejects reparse points/junctions, and
// applies a protected explicit-SID DACL (PROTECTED_DACL_SECURITY_INFORMATION)
// granting GENERIC_ALL ONLY to the current process user SID, SYSTEM, and
// Administrators (zero Users/Authenticated Users/Everyone/OW ACEs).
func EnsurePrivateDir(path string) error {
	if path == "" {
		return errors.New("security: empty directory path")
	}
	clean := filepath.Clean(path)
	p16, err := windows.UTF16PtrFromString(clean)
	if err != nil {
		return fmt.Errorf("security: invalid path: %w", err)
	}

	attrs, err := windows.GetFileAttributes(p16)
	if err == nil {
		if attrs&windows.FILE_ATTRIBUTE_REPARSE_POINT != 0 {
			return fmt.Errorf("%w: %s", ErrReparsePoint, clean)
		}
		if attrs&windows.FILE_ATTRIBUTE_DIRECTORY == 0 {
			return fmt.Errorf("security: path exists and is not a directory: %s", clean)
		}
	} else {
		if err := rejectReparsePointIfExists(filepath.Dir(clean)); err != nil {
			return err
		}
		if err := os.MkdirAll(clean, 0o700); err != nil {
			return fmt.Errorf("security: mkdir %s: %w", clean, err)
		}
		attrs, err = windows.GetFileAttributes(p16)
		if err != nil {
			return fmt.Errorf("security: stat created dir %s: %w", clean, err)
		}
		if attrs&windows.FILE_ATTRIBUTE_REPARSE_POINT != 0 {
			return fmt.Errorf("%w: %s", ErrReparsePoint, clean)
		}
		if attrs&windows.FILE_ATTRIBUTE_DIRECTORY == 0 {
			return fmt.Errorf("security: path is not a directory: %s", clean)
		}
	}

	dacl, err := buildPrivateACL(windows.SUB_CONTAINERS_AND_OBJECTS_INHERIT)
	if err != nil {
		return err
	}
	err = windows.SetNamedSecurityInfo(
		clean,
		windows.SE_FILE_OBJECT,
		windows.DACL_SECURITY_INFORMATION|windows.PROTECTED_DACL_SECURITY_INFORMATION,
		nil, nil, dacl, nil,
	)
	runtime.KeepAlive(dacl)
	if err != nil {
		return fmt.Errorf("security: SetNamedSecurityInfo(%s): %w", clean, err)
	}
	return nil
}

// CreatePrivateFile exclusively creates a new file at path (failing if it already
// exists or if parent/target is a reparse point) with a protected explicit-SID
// DACL applied atomically at CreateFile time (zero TOCTOU inheritance window).
func CreatePrivateFile(path string) (*os.File, error) {
	if path == "" {
		return nil, errors.New("security: empty file path")
	}
	clean := filepath.Clean(path)
	if err := rejectReparsePointIfExists(filepath.Dir(clean)); err != nil {
		return nil, err
	}
	if err := rejectReparsePointIfExists(clean); err != nil {
		return nil, err
	}

	sd, dacl, err := buildPrivateSecurityDescriptor(windows.NO_INHERITANCE)
	if err != nil {
		return nil, err
	}
	sa := windows.SecurityAttributes{
		Length:             uint32(unsafe.Sizeof(windows.SecurityAttributes{})),
		SecurityDescriptor: sd,
	}

	p16, err := windows.UTF16PtrFromString(clean)
	if err != nil {
		return nil, fmt.Errorf("security: invalid file path: %w", err)
	}
	h, err := windows.CreateFile(
		p16,
		windows.GENERIC_READ|windows.GENERIC_WRITE,
		windows.FILE_SHARE_READ|windows.FILE_SHARE_DELETE,
		&sa,
		windows.CREATE_NEW,
		windows.FILE_ATTRIBUTE_NORMAL|windows.FILE_FLAG_OPEN_REPARSE_POINT,
		0,
	)
	runtime.KeepAlive(dacl)
	runtime.KeepAlive(sd)
	if err != nil {
		if errors.Is(err, windows.ERROR_FILE_EXISTS) {
			return nil, &os.PathError{Op: "open", Path: clean, Err: os.ErrExist}
		}
		return nil, fmt.Errorf("security: CreateFile(%s): %w", clean, err)
	}
	return os.NewFile(uintptr(h), clean), nil
}

// OpenPrivateFile opens an existing regular file for reading, rejecting symlinks,
// junctions, reparse points, and directories (verified on the opened handle).
func OpenPrivateFile(path string) (*os.File, error) {
	if path == "" {
		return nil, errors.New("security: empty file path")
	}
	clean := filepath.Clean(path)
	p16, err := windows.UTF16PtrFromString(clean)
	if err != nil {
		return nil, fmt.Errorf("security: invalid file path: %w", err)
	}
	h, err := windows.CreateFile(
		p16,
		windows.GENERIC_READ|windows.READ_CONTROL,
		windows.FILE_SHARE_READ|windows.FILE_SHARE_DELETE,
		nil,
		windows.OPEN_EXISTING,
		windows.FILE_ATTRIBUTE_NORMAL|windows.FILE_FLAG_OPEN_REPARSE_POINT,
		0,
	)
	if err != nil {
		if errors.Is(err, windows.ERROR_FILE_NOT_FOUND) || errors.Is(err, windows.ERROR_PATH_NOT_FOUND) {
			return nil, &os.PathError{Op: "open", Path: clean, Err: os.ErrNotExist}
		}
		return nil, fmt.Errorf("security: OpenPrivateFile(%s): %w", clean, err)
	}
	var info windows.ByHandleFileInformation
	if err := windows.GetFileInformationByHandle(h, &info); err != nil {
		_ = windows.CloseHandle(h)
		return nil, fmt.Errorf("security: GetFileInformationByHandle(%s): %w", clean, err)
	}
	if info.FileAttributes&windows.FILE_ATTRIBUTE_REPARSE_POINT != 0 {
		_ = windows.CloseHandle(h)
		return nil, fmt.Errorf("%w: %s", ErrReparsePoint, clean)
	}
	if info.FileAttributes&windows.FILE_ATTRIBUTE_DIRECTORY != 0 {
		_ = windows.CloseHandle(h)
		return nil, fmt.Errorf("security: %s is a directory", clean)
	}
	if err := verifyPrivateFileDACL(h, clean); err != nil {
		_ = windows.CloseHandle(h)
		return nil, err
	}
	return os.NewFile(uintptr(h), clean), nil
}

// verifyPrivateFileDACL verifies on the open handle that the file has a present,
// non-NULL, protected DACL (SE_DACL_PROTECTED) with zero ACCESS_ALLOWED ACEs
// granting permissions to Everyone (S-1-1-0), Users (S-1-5-32-545), or
// Authenticated Users (S-1-5-11).
func verifyPrivateFileDACL(h windows.Handle, path string) error {
	sd, err := windows.GetSecurityInfo(h, windows.SE_FILE_OBJECT, windows.DACL_SECURITY_INFORMATION)
	if err != nil {
		return fmt.Errorf("security: GetSecurityInfo(%s): %w", path, err)
	}
	defer runtime.KeepAlive(sd)

	ctrl, _, err := sd.Control()
	if err != nil {
		return fmt.Errorf("security: sd.Control(%s): %w", path, err)
	}
	if ctrl&windows.SE_DACL_PRESENT == 0 {
		return fmt.Errorf("%w: %s has no DACL", ErrInsecurePermissions, path)
	}
	if ctrl&windows.SE_DACL_PROTECTED == 0 {
		return fmt.Errorf("%w: %s DACL is not protected", ErrInsecurePermissions, path)
	}

	dacl, _, err := sd.DACL()
	if err != nil {
		return fmt.Errorf("security: sd.DACL(%s): %w", path, err)
	}
	if dacl == nil {
		return fmt.Errorf("%w: %s has NULL DACL", ErrInsecurePermissions, path)
	}

	everyoneSID, err := windows.CreateWellKnownSid(windows.WinWorldSid)
	if err != nil {
		return fmt.Errorf("security: CreateWellKnownSid(Everyone): %w", err)
	}
	usersSID, err := windows.CreateWellKnownSid(windows.WinBuiltinUsersSid)
	if err != nil {
		return fmt.Errorf("security: CreateWellKnownSid(Users): %w", err)
	}
	authUsersSID, err := windows.CreateWellKnownSid(windows.WinAuthenticatedUserSid)
	if err != nil {
		return fmt.Errorf("security: CreateWellKnownSid(AuthenticatedUsers): %w", err)
	}
	forbidden := []struct {
		name string
		sid  *windows.SID
	}{
		{name: "Everyone", sid: everyoneSID},
		{name: "Users", sid: usersSID},
		{name: "AuthenticatedUsers", sid: authUsersSID},
	}

	for i := uint32(0); i < uint32(dacl.AceCount); i++ {
		var ace *windows.ACCESS_ALLOWED_ACE
		if err := windows.GetAce(dacl, i, &ace); err != nil {
			return fmt.Errorf("security: GetAce(%s, %d): %w", path, i, err)
		}
		if ace.Header.AceType != windows.ACCESS_ALLOWED_ACE_TYPE {
			continue
		}
		aceSID := (*windows.SID)(unsafe.Pointer(&ace.SidStart))
		for _, f := range forbidden {
			if windows.EqualSid(aceSID, f.sid) {
				return fmt.Errorf("%w: %s DACL grants access to %s", ErrInsecurePermissions, path, f.name)
			}
		}
	}
	return nil
}

func rejectReparsePointIfExists(path string) error {
	p16, err := windows.UTF16PtrFromString(path)
	if err != nil {
		return err
	}
	attrs, err := windows.GetFileAttributes(p16)
	if err != nil {
		return nil
	}
	if attrs&windows.FILE_ATTRIBUTE_REPARSE_POINT != 0 {
		return fmt.Errorf("%w: %s", ErrReparsePoint, path)
	}
	return nil
}

func buildPrivateSecurityDescriptor(inheritance uint32) (*windows.SECURITY_DESCRIPTOR, *windows.ACL, error) {
	dacl, err := buildPrivateACL(inheritance)
	if err != nil {
		return nil, nil, err
	}
	absSD, err := windows.NewSecurityDescriptor()
	if err != nil {
		return nil, nil, fmt.Errorf("security: NewSecurityDescriptor: %w", err)
	}
	if err := absSD.SetDACL(dacl, true, false); err != nil {
		return nil, nil, fmt.Errorf("security: SetDACL: %w", err)
	}
	if err := absSD.SetControl(windows.SE_DACL_PROTECTED, windows.SE_DACL_PROTECTED); err != nil {
		return nil, nil, fmt.Errorf("security: SetControl(SE_DACL_PROTECTED): %w", err)
	}
	selfRel, err := absSD.ToSelfRelative()
	runtime.KeepAlive(dacl)
	runtime.KeepAlive(absSD)
	if err != nil {
		return nil, nil, fmt.Errorf("security: ToSelfRelative: %w", err)
	}
	return selfRel, dacl, nil
}

// buildPrivateACL builds an explicit-SID DACL granting GENERIC_ALL exclusively to
// the current process user SID, LocalSystem, and Builtin Administrators.
// Never uses OWNER RIGHTS (OW), Users, Authenticated Users, or Everyone.
func buildPrivateACL(inheritance uint32) (*windows.ACL, error) {
	tu, err := windows.GetCurrentProcessToken().GetTokenUser()
	if err != nil {
		return nil, fmt.Errorf("security: GetTokenUser: %w", err)
	}
	systemSID, err := windows.CreateWellKnownSid(windows.WinLocalSystemSid)
	if err != nil {
		return nil, fmt.Errorf("security: CreateWellKnownSid(SYSTEM): %w", err)
	}
	adminSID, err := windows.CreateWellKnownSid(windows.WinBuiltinAdministratorsSid)
	if err != nil {
		return nil, fmt.Errorf("security: CreateWellKnownSid(Administrators): %w", err)
	}

	type trusteeSpec struct {
		sid   *windows.SID
		ttype windows.TRUSTEE_TYPE
	}
	raw := []trusteeSpec{
		{sid: tu.User.Sid, ttype: windows.TRUSTEE_IS_USER},
		{sid: systemSID, ttype: windows.TRUSTEE_IS_WELL_KNOWN_GROUP},
		{sid: adminSID, ttype: windows.TRUSTEE_IS_WELL_KNOWN_GROUP},
	}

	var dedup []trusteeSpec
	for _, cand := range raw {
		dup := false
		for _, existing := range dedup {
			if windows.EqualSid(cand.sid, existing.sid) {
				dup = true
				break
			}
		}
		if !dup {
			dedup = append(dedup, cand)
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
			Inheritance:       inheritance,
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
		return nil, fmt.Errorf("security: ACLFromEntries: %w", err)
	}
	return dacl, nil
}
