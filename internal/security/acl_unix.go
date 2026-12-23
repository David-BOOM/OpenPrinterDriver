//go:build !windows

package security

import (
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"syscall"

	"golang.org/x/sys/unix"
)

var (
	// ErrReparsePoint indicates a symlink was detected and rejected.
	ErrReparsePoint = errors.New("security: symlink rejected")
	// ErrInsecurePermissions indicates an existing private file or directory has unsafe mode bits.
	ErrInsecurePermissions = errors.New("security: insecure file or directory permissions")
)

// EnsurePrivateDir creates path (0700) if absent, rejects symlinks, verifies
// owner UID matches os.Geteuid() (CSO-03), and enforces strict 0700 permissions
// regardless of process umask.
func EnsurePrivateDir(path string) error {
	if path == "" {
		return errors.New("security: empty directory path")
	}
	clean := filepath.Clean(path)

	info, err := os.Lstat(clean)
	if err == nil {
		if info.Mode()&os.ModeSymlink != 0 {
			return fmt.Errorf("%w: %s", ErrReparsePoint, clean)
		}
		if !info.IsDir() {
			return fmt.Errorf("security: path exists and is not a directory: %s", clean)
		}
		if err := verifyOwnerUID(info, clean); err != nil {
			return err
		}
	} else if os.IsNotExist(err) {
		if parentInfo, pErr := os.Lstat(filepath.Dir(clean)); pErr == nil {
			if parentInfo.Mode()&os.ModeSymlink != 0 {
				return fmt.Errorf("%w: parent %s", ErrReparsePoint, filepath.Dir(clean))
			}
		}
		if err := os.MkdirAll(clean, 0o700); err != nil {
			return fmt.Errorf("security: mkdir %s: %w", clean, err)
		}
	} else {
		return fmt.Errorf("security: lstat %s: %w", clean, err)
	}

	if err := os.Chmod(clean, 0o700); err != nil {
		return fmt.Errorf("security: chmod 0700 %s: %w", clean, err)
	}
	info, err = os.Lstat(clean)
	if err != nil {
		return fmt.Errorf("security: verify dir %s: %w", clean, err)
	}
	if info.Mode()&os.ModeSymlink != 0 {
		return fmt.Errorf("%w: %s", ErrReparsePoint, clean)
	}
	if err := verifyOwnerUID(info, clean); err != nil {
		return err
	}
	if !info.IsDir() || info.Mode().Perm()&0o077 != 0 {
		return fmt.Errorf("%w: %s has mode %04o", ErrInsecurePermissions, clean, info.Mode().Perm())
	}
	return nil
}

// CreatePrivateFile exclusively creates a 0600 file using O_CREAT|O_EXCL|O_NOFOLLOW,
// rejecting symlinked parent directories and enforcing 0600 via fchmod on the open fd.
func CreatePrivateFile(path string) (*os.File, error) {
	if path == "" {
		return nil, errors.New("security: empty file path")
	}
	clean := filepath.Clean(path)
	if parentInfo, err := os.Lstat(filepath.Dir(clean)); err == nil {
		if parentInfo.Mode()&os.ModeSymlink != 0 {
			return nil, fmt.Errorf("%w: parent %s", ErrReparsePoint, filepath.Dir(clean))
		}
	}

	fd, err := unix.Open(clean, unix.O_RDWR|unix.O_CREAT|unix.O_EXCL|unix.O_NOFOLLOW|unix.O_CLOEXEC, 0o600)
	if err != nil {
		if errors.Is(err, unix.ELOOP) {
			return nil, fmt.Errorf("%w: %s", ErrReparsePoint, clean)
		}
		if errors.Is(err, unix.EEXIST) {
			return nil, &os.PathError{Op: "open", Path: clean, Err: os.ErrExist}
		}
		return nil, fmt.Errorf("security: create private file %s: %w", clean, err)
	}
	f := os.NewFile(uintptr(fd), clean)
	if err := f.Chmod(0o600); err != nil {
		_ = f.Close()
		_ = os.Remove(clean)
		return nil, fmt.Errorf("security: fchmod 0600 %s: %w", clean, err)
	}
	return f, nil
}

// OpenPrivateFile opens an existing regular file with O_NOFOLLOW and verifies
// it is a regular file owned by os.Geteuid() (CSO-03) with zero group/other
// permission bits (mode & 0077 == 0).
func OpenPrivateFile(path string) (*os.File, error) {
	if path == "" {
		return nil, errors.New("security: empty file path")
	}
	clean := filepath.Clean(path)
	fd, err := unix.Open(clean, unix.O_RDONLY|unix.O_NOFOLLOW|unix.O_CLOEXEC, 0)
	if err != nil {
		if errors.Is(err, unix.ELOOP) {
			return nil, fmt.Errorf("%w: %s", ErrReparsePoint, clean)
		}
		if errors.Is(err, unix.ENOENT) {
			return nil, &os.PathError{Op: "open", Path: clean, Err: os.ErrNotExist}
		}
		return nil, fmt.Errorf("security: open private file %s: %w", clean, err)
	}
	f := os.NewFile(uintptr(fd), clean)
	info, err := f.Stat()
	if err != nil {
		_ = f.Close()
		return nil, fmt.Errorf("security: fstat %s: %w", clean, err)
	}
	if !info.Mode().IsRegular() {
		_ = f.Close()
		return nil, fmt.Errorf("security: %s is not a regular file", clean)
	}
	if err := verifyOwnerUID(info, clean); err != nil {
		_ = f.Close()
		return nil, err
	}
	if info.Mode().Perm()&0o077 != 0 {
		_ = f.Close()
		return nil, fmt.Errorf("%w: %s has mode %04o", ErrInsecurePermissions, clean, info.Mode().Perm())
	}
	return f, nil
}

func verifyOwnerUID(info os.FileInfo, path string) error {
	st, ok := info.Sys().(*syscall.Stat_t)
	if !ok || st.Uid != uint32(os.Geteuid()) {
		if ok {
			return fmt.Errorf("%w: %s owned by uid %d (want %d)", ErrInsecurePermissions, path, st.Uid, os.Geteuid())
		}
		return fmt.Errorf("%w: unable to verify owner UID for %s", ErrInsecurePermissions, path)
	}
	return nil
}

func rejectReparsePointIfExists(path string) error {
	info, err := os.Lstat(path)
	if err != nil {
		return nil
	}
	if info.Mode()&os.ModeSymlink != 0 {
		return fmt.Errorf("%w: %s", ErrReparsePoint, path)
	}
	return nil
}
