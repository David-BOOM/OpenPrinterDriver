//go:build !windows

package security

import (
	"errors"
	"io"
	"os"
	"path/filepath"
	"syscall"
	"testing"
)

type fakeOwnerFileInfo struct {
	os.FileInfo
	uid uint32
}

func (f fakeOwnerFileInfo) Sys() any {
	return &syscall.Stat_t{Uid: f.uid}
}

func TestUnixVerifyOwnerUIDRejectsForeignOwner(t *testing.T) {
	dir := t.TempDir()
	info, err := os.Lstat(dir)
	if err != nil {
		t.Fatalf("Lstat: %v", err)
	}

	if err := verifyOwnerUID(info, dir); err != nil {
		t.Fatalf("verifyOwnerUID(own dir) = %v, want nil", err)
	}

	foreignUID := uint32(os.Geteuid()) + 1
	if err := verifyOwnerUID(fakeOwnerFileInfo{FileInfo: info, uid: foreignUID}, dir); !errors.Is(err, ErrInsecurePermissions) {
		t.Errorf("verifyOwnerUID(foreign uid %d) = %v, want ErrInsecurePermissions", foreignUID, err)
	}
}

func TestUnixOpenPrivateFileAndWriteAtomic(t *testing.T) {
	dir := filepath.Join(t.TempDir(), "private")
	if err := EnsurePrivateDir(dir); err != nil {
		t.Fatalf("EnsurePrivateDir: %v", err)
	}

	p := filepath.Join(dir, "state.json")
	if err := WritePrivateFileAtomic(p, []byte("alpha")); err != nil {
		t.Fatalf("WritePrivateFileAtomic(alpha): %v", err)
	}
	if err := WritePrivateFileAtomic(p, []byte("beta")); err != nil {
		t.Fatalf("WritePrivateFileAtomic(beta): %v", err)
	}

	f, err := OpenPrivateFile(p)
	if err != nil {
		t.Fatalf("OpenPrivateFile: %v", err)
	}
	got, err := io.ReadAll(f)
	_ = f.Close()
	if err != nil || string(got) != "beta" {
		t.Fatalf("got (%q, %v), want (\"beta\", nil)", string(got), err)
	}

	// Group/world-readable file MUST be rejected.
	if err := os.Chmod(p, 0o644); err != nil {
		t.Fatalf("chmod 0644: %v", err)
	}
	if f, err := OpenPrivateFile(p); !errors.Is(err, ErrInsecurePermissions) {
		if f != nil {
			_ = f.Close()
		}
		t.Errorf("OpenPrivateFile(0644) = %v, want ErrInsecurePermissions", err)
	}

	// Symlink MUST be rejected by OpenPrivateFile and WritePrivateFileAtomic.
	link := filepath.Join(dir, "link.json")
	if err := os.Symlink(p, link); err != nil {
		t.Fatalf("symlink: %v", err)
	}
	if f, err := OpenPrivateFile(link); !errors.Is(err, ErrReparsePoint) {
		if f != nil {
			_ = f.Close()
		}
		t.Errorf("OpenPrivateFile(symlink) = %v, want ErrReparsePoint", err)
	}
	if err := WritePrivateFileAtomic(link, []byte("evil")); !errors.Is(err, ErrReparsePoint) {
		t.Errorf("WritePrivateFileAtomic(symlink) = %v, want ErrReparsePoint", err)
	}
}
