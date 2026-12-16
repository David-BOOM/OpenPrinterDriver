package security

import (
	"crypto/aes"
	"crypto/cipher"
	"crypto/rand"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"math"
	"runtime"
)

const (
	// DEKSize is the byte length of a per-job AES-256 data encryption key.
	DEKSize = 32
	// SpoolChunkSize is the maximum plaintext chunk size (64 KiB) per AES-256-GCM frame.
	SpoolChunkSize = 64 * 1024

	spoolMagic      = "OPD1"
	spoolNonceSize  = 12
	spoolHeaderSize = len(spoolMagic) + spoolNonceSize
	chunkHeaderSize = 1 + 4 // 1-byte final flag + 4-byte ciphertext length
	flagNonFinal    = 0x00
	flagFinal       = 0x01
)

var (
	// ErrInvalidKey indicates a DEK or master key has the wrong byte length.
	ErrInvalidKey = errors.New("security: key must be exactly 32 bytes (AES-256)")
	// ErrSpoolCorrupted indicates authenticated decryption failed (tampering, reordering, or truncation).
	ErrSpoolCorrupted = errors.New("security: encrypted spool stream failed authentication")
)

// GenerateDEK generates a cryptographically random 256-bit per-job data encryption key.
func GenerateDEK() ([]byte, error) {
	dek := make([]byte, DEKSize)
	if _, err := rand.Read(dek); err != nil {
		return nil, fmt.Errorf("security: generate DEK: %w", err)
	}
	return dek, nil
}

// Zeroize overwrites b with zero bytes to scrub sensitive key or plaintext material from memory.
func Zeroize(b []byte) {
	clear(b)
	runtime.KeepAlive(b)
}

// EncryptStream encrypts src into dst as a chunked AES-256-GCM authenticated stream
// (64 KiB chunks). Every chunk derives a unique 96-bit nonce from a random stream
// base nonce XORed with the big-endian chunk index, and binds magic + chunk index
// + final-chunk flag into GCM AAD so truncation, reordering, or splicing fails auth.
// Returns the total plaintext bytes read and encrypted.
func EncryptStream(dst io.Writer, src io.Reader, dek []byte) (int64, error) {
	if len(dek) != DEKSize {
		return 0, ErrInvalidKey
	}
	block, err := aes.NewCipher(dek)
	if err != nil {
		return 0, err
	}
	gcm, err := cipher.NewGCM(block)
	if err != nil {
		return 0, err
	}

	var baseNonce [spoolNonceSize]byte
	if _, err := rand.Read(baseNonce[:]); err != nil {
		return 0, fmt.Errorf("security: generate stream nonce: %w", err)
	}

	var header [spoolHeaderSize]byte
	copy(header[:len(spoolMagic)], spoolMagic)
	copy(header[len(spoolMagic):], baseNonce[:])
	if _, err := dst.Write(header[:]); err != nil {
		return 0, err
	}

	ptBuf := make([]byte, SpoolChunkSize)
	defer Zeroize(ptBuf)
	ctBuf := make([]byte, 0, SpoolChunkSize+gcm.Overhead())
	var chunkHdr [chunkHeaderSize]byte
	var peek [1]byte
	hasPeek := false

	var chunkIdx uint64
	var totalPlain int64

	for {
		n := 0
		if hasPeek {
			ptBuf[0] = peek[0]
			n = 1
			hasPeek = false
		}
		var readErr error
		for n < SpoolChunkSize {
			k, err := src.Read(ptBuf[n:SpoolChunkSize])
			n += k
			if err != nil {
				readErr = err
				break
			}
		}

		isFinal := false
		if readErr != nil {
			if !errors.Is(readErr, io.EOF) {
				return totalPlain, readErr
			}
			isFinal = true
		} else {
			// Filled exact SpoolChunkSize; peek 1 byte to know whether more data follows.
			for {
				k, err := src.Read(peek[:])
				if k == 1 {
					hasPeek = true
					break
				}
				if err != nil {
					if errors.Is(err, io.EOF) {
						isFinal = true
						break
					}
					return totalPlain, err
				}
			}
		}

		var flag byte = flagNonFinal
		if isFinal {
			flag = flagFinal
		}

		nonce := deriveChunkNonce(baseNonce, chunkIdx)
		aad := buildChunkAAD(chunkIdx, flag)
		ctBuf = gcm.Seal(ctBuf[:0], nonce[:], ptBuf[:n], aad[:])

		chunkHdr[0] = flag
		binary.BigEndian.PutUint32(chunkHdr[1:], uint32(len(ctBuf)))
		if _, err := dst.Write(chunkHdr[:]); err != nil {
			return totalPlain, err
		}
		if _, err := dst.Write(ctBuf); err != nil {
			return totalPlain, err
		}

		totalPlain += int64(n)
		if isFinal {
			return totalPlain, nil
		}
		if chunkIdx == math.MaxUint64 {
			return totalPlain, ErrSpoolCorrupted
		}
		chunkIdx++
	}
}

// DecryptStream authenticates and decrypts a stream produced by EncryptStream,
// writing verified plaintext chunks to dst. Returns ErrSpoolCorrupted on wrong key,
// ciphertext tampering, chunk reordering, early truncation, or trailing bytes.
func DecryptStream(dst io.Writer, src io.Reader, dek []byte) (int64, error) {
	if len(dek) != DEKSize {
		return 0, ErrInvalidKey
	}
	block, err := aes.NewCipher(dek)
	if err != nil {
		return 0, err
	}
	gcm, err := cipher.NewGCM(block)
	if err != nil {
		return 0, err
	}

	var header [spoolHeaderSize]byte
	if _, err := io.ReadFull(src, header[:]); err != nil {
		return 0, fmt.Errorf("%w: truncated header", ErrSpoolCorrupted)
	}
	if string(header[:len(spoolMagic)]) != spoolMagic {
		return 0, fmt.Errorf("%w: invalid stream magic", ErrSpoolCorrupted)
	}
	var baseNonce [spoolNonceSize]byte
	copy(baseNonce[:], header[len(spoolMagic):])

	maxCT := SpoolChunkSize + gcm.Overhead()
	ctBuf := make([]byte, maxCT)
	ptBuf := make([]byte, 0, SpoolChunkSize)
	defer Zeroize(ptBuf[:cap(ptBuf)])
	var chunkHdr [chunkHeaderSize]byte

	var chunkIdx uint64
	var totalPlain int64

	for {
		if _, err := io.ReadFull(src, chunkHdr[:]); err != nil {
			return totalPlain, fmt.Errorf("%w: unexpected EOF before final chunk", ErrSpoolCorrupted)
		}
		flag := chunkHdr[0]
		if flag != flagNonFinal && flag != flagFinal {
			return totalPlain, fmt.Errorf("%w: invalid chunk flag 0x%02x", ErrSpoolCorrupted, flag)
		}
		ctLen := int(binary.BigEndian.Uint32(chunkHdr[1:]))
		if ctLen < gcm.Overhead() || ctLen > maxCT {
			return totalPlain, fmt.Errorf("%w: invalid chunk length %d", ErrSpoolCorrupted, ctLen)
		}
		if _, err := io.ReadFull(src, ctBuf[:ctLen]); err != nil {
			return totalPlain, fmt.Errorf("%w: truncated chunk payload", ErrSpoolCorrupted)
		}

		nonce := deriveChunkNonce(baseNonce, chunkIdx)
		aad := buildChunkAAD(chunkIdx, flag)
		ptBuf, err = gcm.Open(ptBuf[:0], nonce[:], ctBuf[:ctLen], aad[:])
		if err != nil {
			return totalPlain, fmt.Errorf("%w: chunk %d tag mismatch", ErrSpoolCorrupted, chunkIdx)
		}
		if len(ptBuf) > 0 {
			if _, err := dst.Write(ptBuf); err != nil {
				return totalPlain, err
			}
			totalPlain += int64(len(ptBuf))
		}

		if flag == flagFinal {
			// Verify no trailing bytes were appended after the authenticated final chunk.
			var extra [1]byte
			n, err := src.Read(extra[:])
			if n > 0 || (err != nil && !errors.Is(err, io.EOF)) {
				return totalPlain, fmt.Errorf("%w: unexpected trailing data after final chunk", ErrSpoolCorrupted)
			}
			return totalPlain, nil
		}
		if chunkIdx == math.MaxUint64 {
			return totalPlain, ErrSpoolCorrupted
		}
		chunkIdx++
	}
}

func deriveChunkNonce(base [spoolNonceSize]byte, chunkIdx uint64) [spoolNonceSize]byte {
	var nonce [spoolNonceSize]byte
	nonce = base
	var idxBytes [8]byte
	binary.BigEndian.PutUint64(idxBytes[:], chunkIdx)
	for i := 0; i < 8; i++ {
		nonce[4+i] ^= idxBytes[i]
	}
	return nonce
}

func buildChunkAAD(chunkIdx uint64, flag byte) [13]byte {
	var aad [13]byte
	copy(aad[:4], spoolMagic)
	binary.BigEndian.PutUint64(aad[4:12], chunkIdx)
	aad[12] = flag
	return aad
}
