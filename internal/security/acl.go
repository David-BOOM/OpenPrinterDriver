package security

import (
	"crypto/rand"
	"encoding/hex"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"runtime"
	"time"
)

// WritePrivateFileAtomic writes data to a sibling private temp file created via
// CreatePrivateFile (strict 0600 on Unix / protected explicit-SID DACL on Windows),
// fsyncs and closes it, and atomically replaces path without ever removing path
// before the rename.
func WritePrivateFileAtomic(path string, data []byte) error {
	if path == "" {
		return errors.New("security: empty file path")
	}
	clean := filepath.Clean(path)
	dir := filepath.Dir(clean)

	if _, err := os.Lstat(dir); errors.Is(err, os.ErrNotExist) {
		if err := EnsurePrivateDir(dir); err != nil {
			return err
		}
	}
	if err := rejectReparsePointIfExists(clean); err != nil {
		return err
	}

	var rnd [8]byte
	if _, err := rand.Read(rnd[:]); err != nil {
		return fmt.Errorf("security: random temp suffix: %w", err)
	}
	tmpPath := filepath.Join(dir, fmt.Sprintf(".%s.%s.tmp", filepath.Base(clean), hex.EncodeToString(rnd[:])))

	f, err := CreatePrivateFile(tmpPath)
	if err != nil {
		return err
	}
	cleanup := true
	defer func() {
		if cleanup {
			_ = os.Remove(tmpPath)
		}
	}()

	if len(data) > 0 {
		if _, err := f.Write(data); err != nil {
			_ = f.Close()
			return fmt.Errorf("security: write temp file %s: %w", tmpPath, err)
		}
	}
	if err := f.Sync(); err != nil {
		_ = f.Close()
		return fmt.Errorf("security: sync temp file %s: %w", tmpPath, err)
	}
	if err := f.Close(); err != nil {
		return fmt.Errorf("security: close temp file %s: %w", tmpPath, err)
	}

	if err := ReplaceFileAtomic(tmpPath, clean); err != nil {
		return err
	}
	cleanup = false
	return nil
}

// ReplaceFileAtomic atomically replaces dst with src using os.Rename (never
// removing dst beforehand). On Windows it retries briefly with exponential
// backoff to ride out transient antivirus/indexer sharing violations. On POSIX
// systems it performs a best-effort parent directory fsync after rename.
func ReplaceFileAtomic(src, dst string) error {
	if src == "" || dst == "" {
		return errors.New("security: empty rename path")
	}
	cleanSrc := filepath.Clean(src)
	cleanDst := filepath.Clean(dst)
	if err := rejectReparsePointIfExists(cleanDst); err != nil {
		return err
	}

	err := os.Rename(cleanSrc, cleanDst)
	if err != nil && runtime.GOOS == "windows" {
		backoff := 5 * time.Millisecond
		for attempt := 0; attempt < 5; attempt++ {
			time.Sleep(backoff)
			backoff *= 2
			if err = os.Rename(cleanSrc, cleanDst); err == nil {
				break
			}
		}
	}
	if err != nil {
		return fmt.Errorf("security: atomic replace %s: %w", cleanDst, err)
	}

	if runtime.GOOS != "windows" {
		if d, dErr := os.Open(filepath.Dir(cleanDst)); dErr == nil {
			_ = d.Sync()
			_ = d.Close()
		}
	}
	return nil
}
