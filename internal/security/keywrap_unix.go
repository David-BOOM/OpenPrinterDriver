//go:build !windows

package security

import (
	"crypto/aes"
	"crypto/cipher"
	"crypto/rand"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"sync"
)

const masterKeyFileName = "master.key"

var unixWrapAAD = []byte("OpenPrinterDriver-DEK-v1")

// KeyProtector wraps and unwraps per-job DEKs on Unix systems using an atomic
// 0600 (O_NOFOLLOW) AES-256 master key stored in the private state directory.
type KeyProtector struct {
	mu        sync.Mutex
	masterKey []byte
}

// NewKeyProtector ensures stateDir is private (0700) and atomically loads or
// creates stateDir/master.key (0600, O_NOFOLLOW).
func NewKeyProtector(stateDir string) (*KeyProtector, error) {
	if stateDir == "" {
		return nil, errors.New("security: stateDir is required for Unix KeyProtector")
	}
	if err := EnsurePrivateDir(stateDir); err != nil {
		return nil, err
	}
	key, err := LoadOrCreateMasterKey(filepath.Join(stateDir, masterKeyFileName))
	if err != nil {
		return nil, err
	}
	return &KeyProtector{masterKey: key}, nil
}

// LoadOrCreateMasterKey atomically loads an existing 32-byte 0600 master key
// (rejecting symlinks and group/world-readable files) or creates a new one.
func LoadOrCreateMasterKey(path string) ([]byte, error) {
	if key, err := readMasterKeyFile(path); err == nil {
		return key, nil
	} else if !os.IsNotExist(err) {
		return nil, err
	}

	key, err := GenerateDEK()
	if err != nil {
		return nil, err
	}

	var rnd [8]byte
	if _, err := rand.Read(rnd[:]); err != nil {
		Zeroize(key)
		return nil, fmt.Errorf("security: temp filename entropy: %w", err)
	}
	tmpPath := filepath.Join(filepath.Dir(path), ".master.key."+hex.EncodeToString(rnd[:])+".tmp")

	f, err := CreatePrivateFile(tmpPath)
	if err != nil {
		Zeroize(key)
		return nil, err
	}
	writeErr := func() error {
		if _, err := f.Write(key); err != nil {
			return err
		}
		if err := f.Sync(); err != nil {
			return err
		}
		return f.Close()
	}()
	if writeErr != nil {
		_ = f.Close()
		_ = os.Remove(tmpPath)
		Zeroize(key)
		return nil, fmt.Errorf("security: write master key: %w", writeErr)
	}

	// Atomically link into place without ever overwriting an existing master key.
	linkErr := os.Link(tmpPath, path)
	_ = os.Remove(tmpPath)
	if linkErr == nil {
		return key, nil
	}
	if os.IsExist(linkErr) {
		Zeroize(key)
		return readMasterKeyFile(path)
	}

	// Fallback for filesystems without hard links: O_CREATE|O_EXCL|O_NOFOLLOW directly.
	direct, err := CreatePrivateFile(path)
	if err != nil {
		Zeroize(key)
		if os.IsExist(err) {
			return readMasterKeyFile(path)
		}
		return nil, fmt.Errorf("security: create master key: %w", err)
	}
	if _, err := direct.Write(key); err != nil {
		_ = direct.Close()
		_ = os.Remove(path)
		Zeroize(key)
		return nil, err
	}
	if err := direct.Sync(); err != nil {
		_ = direct.Close()
		_ = os.Remove(path)
		Zeroize(key)
		return nil, err
	}
	if err := direct.Close(); err != nil {
		Zeroize(key)
		return nil, err
	}
	return key, nil
}

func readMasterKeyFile(path string) ([]byte, error) {
	f, err := OpenPrivateFile(path)
	if err != nil {
		return nil, err
	}
	defer f.Close()

	data, err := io.ReadAll(io.LimitReader(f, DEKSize+1))
	if err != nil {
		return nil, err
	}
	if len(data) != DEKSize {
		Zeroize(data)
		return nil, fmt.Errorf("%w: master key file has %d bytes", ErrInvalidKey, len(data))
	}
	return data, nil
}

// WrapKey encrypts dek with AES-256-GCM under the 0600 master key.
func (kp *KeyProtector) WrapKey(dek []byte) ([]byte, error) {
	if len(dek) == 0 {
		return nil, ErrInvalidKey
	}
	kp.mu.Lock()
	defer kp.mu.Unlock()
	if len(kp.masterKey) != DEKSize {
		return nil, ErrInvalidKey
	}
	block, err := aes.NewCipher(kp.masterKey)
	if err != nil {
		return nil, err
	}
	gcm, err := cipher.NewGCM(block)
	if err != nil {
		return nil, err
	}
	nonce := make([]byte, gcm.NonceSize())
	if _, err := rand.Read(nonce); err != nil {
		return nil, err
	}
	return gcm.Seal(nonce, nonce, dek, unixWrapAAD), nil
}

// UnwrapKey decrypts a wrapped DEK produced by WrapKey.
func (kp *KeyProtector) UnwrapKey(wrapped []byte) ([]byte, error) {
	kp.mu.Lock()
	defer kp.mu.Unlock()
	if len(kp.masterKey) != DEKSize {
		return nil, ErrInvalidKey
	}
	block, err := aes.NewCipher(kp.masterKey)
	if err != nil {
		return nil, err
	}
	gcm, err := cipher.NewGCM(block)
	if err != nil {
		return nil, err
	}
	ns := gcm.NonceSize()
	if len(wrapped) < ns+gcm.Overhead()+1 {
		return nil, ErrSpoolCorrupted
	}
	pt, err := gcm.Open(nil, wrapped[:ns], wrapped[ns:], unixWrapAAD)
	if err != nil {
		return nil, fmt.Errorf("%w: key unwrap failed", ErrSpoolCorrupted)
	}
	return pt, nil
}

// Close zeroizes the in-memory master key.
func (kp *KeyProtector) Close() {
	if kp == nil {
		return
	}
	kp.mu.Lock()
	defer kp.mu.Unlock()
	Zeroize(kp.masterKey)
	kp.masterKey = nil
}
