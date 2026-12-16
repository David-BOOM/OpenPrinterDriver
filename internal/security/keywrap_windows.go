//go:build windows

package security

import (
	"errors"
	"fmt"
	"runtime"
	"unsafe"

	"golang.org/x/sys/windows"
)

var dpapiAppEntropy = []byte("OpenPrinterDriver-DEK-v1")

// KeyProtector wraps and unwraps per-job DEKs using Windows DPAPI
// (CryptProtectData / CryptUnprotectData with CRYPTPROTECT_UI_FORBIDDEN).
type KeyProtector struct {
	entropy []byte
}

// NewKeyProtector initializes a Windows DPAPI KeyProtector.
// If stateDir is non-empty, EnsurePrivateDir is enforced on it.
func NewKeyProtector(stateDir string) (*KeyProtector, error) {
	if stateDir != "" {
		if err := EnsurePrivateDir(stateDir); err != nil {
			return nil, err
		}
	}
	ent := make([]byte, len(dpapiAppEntropy))
	copy(ent, dpapiAppEntropy)
	return &KeyProtector{entropy: ent}, nil
}

// WrapKey encrypts dek using Windows DPAPI bound to the current user/service identity.
func (kp *KeyProtector) WrapKey(dek []byte) ([]byte, error) {
	if len(dek) == 0 {
		return nil, ErrInvalidKey
	}
	return DPAPIProtect(dek, kp.entropy)
}

// UnwrapKey decrypts a DPAPI-protected key blob produced by WrapKey.
func (kp *KeyProtector) UnwrapKey(wrapped []byte) ([]byte, error) {
	if len(wrapped) == 0 {
		return nil, ErrInvalidKey
	}
	return DPAPIUnprotect(wrapped, kp.entropy)
}

// Close releases in-memory metadata. Safe to call multiple times.
func (kp *KeyProtector) Close() {
	if kp != nil {
		Zeroize(kp.entropy)
	}
}

// DPAPIProtect protects plaintext with Windows CryptProtectData (CRYPTPROTECT_UI_FORBIDDEN).
func DPAPIProtect(plaintext, entropy []byte) ([]byte, error) {
	if len(plaintext) == 0 {
		return nil, errors.New("security: dpapi plaintext must not be empty")
	}
	inBlob := bytesToDataBlob(plaintext)
	var entBlob *windows.DataBlob
	if len(entropy) > 0 {
		b := bytesToDataBlob(entropy)
		entBlob = &b
	}
	var outBlob windows.DataBlob
	err := windows.CryptProtectData(&inBlob, nil, entBlob, 0, nil, windows.CRYPTPROTECT_UI_FORBIDDEN, &outBlob)
	runtime.KeepAlive(plaintext)
	runtime.KeepAlive(entropy)
	if err != nil {
		return nil, fmt.Errorf("security: CryptProtectData failed: %w", err)
	}
	defer freeDataBlob(&outBlob, false)

	out := make([]byte, outBlob.Size)
	copy(out, unsafe.Slice(outBlob.Data, outBlob.Size))
	return out, nil
}

// DPAPIUnprotect decrypts ciphertext with Windows CryptUnprotectData (CRYPTPROTECT_UI_FORBIDDEN).
func DPAPIUnprotect(ciphertext, entropy []byte) ([]byte, error) {
	if len(ciphertext) == 0 {
		return nil, errors.New("security: dpapi ciphertext must not be empty")
	}
	inBlob := bytesToDataBlob(ciphertext)
	var entBlob *windows.DataBlob
	if len(entropy) > 0 {
		b := bytesToDataBlob(entropy)
		entBlob = &b
	}
	var outBlob windows.DataBlob
	err := windows.CryptUnprotectData(&inBlob, nil, entBlob, 0, nil, windows.CRYPTPROTECT_UI_FORBIDDEN, &outBlob)
	runtime.KeepAlive(ciphertext)
	runtime.KeepAlive(entropy)
	if err != nil {
		return nil, fmt.Errorf("security: CryptUnprotectData failed: %w", err)
	}
	defer freeDataBlob(&outBlob, true)

	out := make([]byte, outBlob.Size)
	copy(out, unsafe.Slice(outBlob.Data, outBlob.Size))
	return out, nil
}

func bytesToDataBlob(b []byte) windows.DataBlob {
	if len(b) == 0 {
		return windows.DataBlob{}
	}
	return windows.DataBlob{
		Size: uint32(len(b)),
		Data: &b[0],
	}
}

func freeDataBlob(blob *windows.DataBlob, wipe bool) {
	if blob == nil || blob.Data == nil {
		return
	}
	if wipe && blob.Size > 0 {
		Zeroize(unsafe.Slice(blob.Data, blob.Size))
	}
	_, _ = windows.LocalFree(windows.Handle(unsafe.Pointer(blob.Data)))
	blob.Data = nil
	blob.Size = 0
}
