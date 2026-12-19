package spool

import (
	"bytes"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"time"

	"github.com/David-BOOM/OpenPrinterDriver/internal/security"
)

// Hard spool safety limits and cryptographic-erasure TTL defaults (PLAN.md §2.3D / §5.1).
const (
	MaxJobBytes      int64 = 256 << 20 // 256 MiB per-job maximum
	MaxSpoolBytes    int64 = 1 << 30   // 1 GiB total spool disk maximum
	DefaultOrphanTTL       = 24 * time.Hour
)

// Typed spool quota and lookup errors.
var (
	ErrJobTooLarge        = errors.New("spool: job payload exceeds maximum per-job size limit")
	ErrSpoolQuotaExceeded = errors.New("spool: total spool disk usage exceeds maximum quota")
	ErrJobNotFound        = errors.New("spool: job not found")
	ErrInvalidJobID       = errors.New("spool: invalid job ID")
)

// PayloadStore manages encrypted job payloads (<stateDir>/spool/jobs/<job-id>.enc)
// and OS-protected per-job DEKs (<job-id>.key) with strict quotas and instant
// cryptographic erasure. Plaintext document bytes NEVER touch disk (F7).
type PayloadStore struct {
	stateDir      string
	spoolDir      string
	jobsDir       string
	maxJobBytes   int64
	maxSpoolBytes int64
	protector     *security.KeyProtector

	mu         sync.Mutex
	activeDEKs map[string][]byte
	closed     bool
}

// NewPayloadStore initializes private spool directories and the OS KeyProtector.
// Zero or negative maxJobBytes/maxSpoolBytes fall back to 256 MiB / 1 GiB.
func NewPayloadStore(stateDir string, maxJobBytes, maxSpoolBytes int64) (*PayloadStore, error) {
	if strings.TrimSpace(stateDir) == "" {
		return nil, errors.New("spool: empty state directory")
	}
	if maxJobBytes <= 0 {
		maxJobBytes = MaxJobBytes
	}
	if maxSpoolBytes <= 0 {
		maxSpoolBytes = MaxSpoolBytes
	}

	cleanState := filepath.Clean(stateDir)
	spoolDir := filepath.Join(cleanState, "spool")
	jobsDir := filepath.Join(spoolDir, "jobs")

	for _, dir := range []string{cleanState, spoolDir, jobsDir} {
		if err := security.EnsurePrivateDir(dir); err != nil {
			return nil, fmt.Errorf("spool: ensure private dir %s: %w", dir, err)
		}
	}

	kp, err := security.NewKeyProtector(cleanState)
	if err != nil {
		return nil, fmt.Errorf("spool: init key protector: %w", err)
	}

	return &PayloadStore{
		stateDir:      cleanState,
		spoolDir:      spoolDir,
		jobsDir:       jobsDir,
		maxJobBytes:   maxJobBytes,
		maxSpoolBytes: maxSpoolBytes,
		protector:     kp,
		activeDEKs:    make(map[string][]byte),
	}, nil
}

// JobsDir returns the directory storing encrypted .enc and wrapped .key files.
func (s *PayloadStore) JobsDir() string {
	return s.jobsDir
}

// EncPath returns the full path to jobID's encrypted payload file.
func (s *PayloadStore) EncPath(jobID string) string {
	return filepath.Join(s.jobsDir, jobID+".enc")
}

// KeyPath returns the full path to jobID's wrapped DEK file.
func (s *PayloadStore) KeyPath(jobID string) string {
	return filepath.Join(s.jobsDir, jobID+".key")
}

// HasJobFiles reports whether either the .enc or .key file exists on disk for jobID.
func (s *PayloadStore) HasJobFiles(jobID string) bool {
	if !isValidJobID(jobID) {
		return false
	}
	if _, err := os.Stat(s.EncPath(jobID)); err == nil {
		return true
	}
	if _, err := os.Stat(s.KeyPath(jobID)); err == nil {
		return true
	}
	return false
}

// TotalBytes returns the total bytes currently occupied in spool/jobs.
func (s *PayloadStore) TotalBytes() (int64, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.totalBytesLocked()
}

func (s *PayloadStore) totalBytesLocked() (int64, error) {
	entries, err := os.ReadDir(s.jobsDir)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return 0, nil
		}
		return 0, err
	}
	var total int64
	for _, e := range entries {
		if e.IsDir() {
			continue
		}
		info, err := e.Info()
		if err != nil {
			continue
		}
		total += info.Size()
	}
	return total, nil
}

// WriteJob streams src directly into an AES-256-GCM authenticated .enc file with
// a freshly generated 256-bit DEK persisted via KeyProtector (.key).
// Enforces hard per-job (256 MiB) and total spool disk (1 GiB) quotas without
// ever writing plaintext to disk.
func (s *PayloadStore) WriteJob(jobID string, src io.Reader) (plainBytes int64, encBytes int64, err error) {
	if !isValidJobID(jobID) {
		return 0, 0, fmt.Errorf("%w: %q", ErrInvalidJobID, jobID)
	}
	if src == nil {
		src = bytes.NewReader(nil)
	}

	s.mu.Lock()
	if s.closed {
		s.mu.Unlock()
		return 0, 0, errors.New("spool: payload store closed")
	}
	usedBytes, err := s.totalBytesLocked()
	s.mu.Unlock()
	if err != nil {
		return 0, 0, fmt.Errorf("spool: measure spool usage: %w", err)
	}
	if usedBytes >= s.maxSpoolBytes {
		return 0, 0, ErrSpoolQuotaExceeded
	}

	dek, err := security.GenerateDEK()
	if err != nil {
		return 0, 0, fmt.Errorf("spool: generate DEK: %w", err)
	}
	cleanupDEK := true
	defer func() {
		if cleanupDEK {
			security.Zeroize(dek)
		}
	}()

	wrappedKey, err := s.protector.WrapKey(dek)
	if err != nil {
		return 0, 0, fmt.Errorf("spool: wrap DEK: %w", err)
	}

	remainingDisk := s.maxSpoolBytes - usedBytes
	if int64(len(wrappedKey)) >= remainingDisk {
		return 0, 0, ErrSpoolQuotaExceeded
	}

	keyPath := s.KeyPath(jobID)
	encPath := s.EncPath(jobID)
	_ = os.Remove(keyPath)
	_ = os.Remove(encPath)

	kf, err := security.CreatePrivateFile(keyPath)
	if err != nil {
		return 0, 0, fmt.Errorf("spool: create key file: %w", err)
	}
	if _, err := kf.Write(wrappedKey); err != nil {
		_ = kf.Close()
		_ = os.Remove(keyPath)
		return 0, 0, fmt.Errorf("spool: write key file: %w", err)
	}
	if err := kf.Sync(); err != nil {
		_ = kf.Close()
		_ = os.Remove(keyPath)
		return 0, 0, fmt.Errorf("spool: sync key file: %w", err)
	}
	if err := kf.Close(); err != nil {
		_ = os.Remove(keyPath)
		return 0, 0, fmt.Errorf("spool: close key file: %w", err)
	}

	ef, err := security.CreatePrivateFile(encPath)
	if err != nil {
		_ = os.Remove(keyPath)
		return 0, 0, fmt.Errorf("spool: create enc file: %w", err)
	}

	qr := &quotaReader{r: src, limit: s.maxJobBytes}
	qw := &quotaWriter{w: ef, limit: remainingDisk - int64(len(wrappedKey))}

	plainBytes, encErr := security.EncryptStream(qw, qr, dek)
	if encErr != nil {
		_ = ef.Close()
		_ = os.Remove(encPath)
		_ = os.Remove(keyPath)
		if qr.exceeded {
			return 0, 0, ErrJobTooLarge
		}
		if qw.exceeded {
			return 0, 0, ErrSpoolQuotaExceeded
		}
		return 0, 0, fmt.Errorf("spool: encrypt stream: %w", encErr)
	}

	if err := ef.Sync(); err != nil {
		_ = ef.Close()
		_ = os.Remove(encPath)
		_ = os.Remove(keyPath)
		return 0, 0, fmt.Errorf("spool: sync enc file: %w", err)
	}
	if err := ef.Close(); err != nil {
		_ = os.Remove(encPath)
		_ = os.Remove(keyPath)
		return 0, 0, fmt.Errorf("spool: close enc file: %w", err)
	}

	s.mu.Lock()
	if s.closed {
		s.mu.Unlock()
		_ = os.Remove(encPath)
		_ = os.Remove(keyPath)
		return 0, 0, errors.New("spool: payload store closed")
	}
	if old, ok := s.activeDEKs[jobID]; ok {
		security.Zeroize(old)
	}
	dekCopy := make([]byte, len(dek))
	copy(dekCopy, dek)
	s.activeDEKs[jobID] = dekCopy
	s.mu.Unlock()

	return plainBytes, qw.written, nil
}

// DecryptJob authenticates and decrypts jobID's encrypted spool payload into dst.
// On daemon restart, the DEK is transparently unwrapped from <job-id>.key via
// KeyProtector. The temporary DEK copy is zeroized immediately upon return.
func (s *PayloadStore) DecryptJob(jobID string, dst io.Writer) (int64, error) {
	if !isValidJobID(jobID) {
		return 0, fmt.Errorf("%w: %q", ErrInvalidJobID, jobID)
	}

	dek, err := s.loadDEKCopy(jobID)
	if err != nil {
		return 0, err
	}
	defer security.Zeroize(dek)

	ef, err := security.OpenPrivateFile(s.EncPath(jobID))
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return 0, ErrJobNotFound
		}
		return 0, fmt.Errorf("spool: open enc file: %w", err)
	}
	defer ef.Close()

	n, err := security.DecryptStream(dst, ef, dek)
	if err != nil {
		return n, fmt.Errorf("spool: decrypt payload: %w", err)
	}
	return n, nil
}

// OpenJobReader returns a streaming io.ReadCloser that decrypts jobID's payload
// on the fly without writing plaintext to disk.
func (s *PayloadStore) OpenJobReader(jobID string) (io.ReadCloser, error) {
	if !isValidJobID(jobID) {
		return nil, fmt.Errorf("%w: %q", ErrInvalidJobID, jobID)
	}

	dek, err := s.loadDEKCopy(jobID)
	if err != nil {
		return nil, err
	}

	ef, err := security.OpenPrivateFile(s.EncPath(jobID))
	if err != nil {
		security.Zeroize(dek)
		if errors.Is(err, os.ErrNotExist) {
			return nil, ErrJobNotFound
		}
		return nil, fmt.Errorf("spool: open enc file: %w", err)
	}

	pr, pw := io.Pipe()
	go func() {
		defer security.Zeroize(dek)
		defer ef.Close()
		_, decErr := security.DecryptStream(pw, ef, dek)
		_ = pw.CloseWithError(decErr)
	}()
	return pr, nil
}

func (s *PayloadStore) loadDEKCopy(jobID string) ([]byte, error) {
	s.mu.Lock()
	if s.closed {
		s.mu.Unlock()
		return nil, errors.New("spool: payload store closed")
	}
	if cached, ok := s.activeDEKs[jobID]; ok && len(cached) == security.DEKSize {
		cp := make([]byte, len(cached))
		copy(cp, cached)
		s.mu.Unlock()
		return cp, nil
	}
	s.mu.Unlock()

	kf, err := security.OpenPrivateFile(s.KeyPath(jobID))
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return nil, ErrJobNotFound
		}
		return nil, fmt.Errorf("spool: open key file: %w", err)
	}
	wrapped, readErr := io.ReadAll(io.LimitReader(kf, 64<<10))
	_ = kf.Close()
	if readErr != nil {
		return nil, fmt.Errorf("spool: read key file: %w", readErr)
	}

	dek, err := s.protector.UnwrapKey(wrapped)
	if err != nil {
		return nil, fmt.Errorf("spool: unwrap DEK: %w", err)
	}
	if len(dek) != security.DEKSize {
		security.Zeroize(dek)
		return nil, security.ErrInvalidKey
	}

	// Cache copy for subsequent retries while job remains active.
	s.mu.Lock()
	if !s.closed {
		if old, ok := s.activeDEKs[jobID]; ok {
			security.Zeroize(old)
		}
		cacheCopy := make([]byte, len(dek))
		copy(cacheCopy, dek)
		s.activeDEKs[jobID] = cacheCopy
	}
	s.mu.Unlock()

	return dek, nil
}

// WipeJob performs immediate cryptographic erasure for jobID: zeroizes the DEK
// in RAM and deletes both <job-id>.key and <job-id>.enc from disk.
func (s *PayloadStore) WipeJob(jobID string) error {
	if !isValidJobID(jobID) {
		return fmt.Errorf("%w: %q", ErrInvalidJobID, jobID)
	}

	s.mu.Lock()
	if dek, ok := s.activeDEKs[jobID]; ok {
		security.Zeroize(dek)
		delete(s.activeDEKs, jobID)
	}
	s.mu.Unlock()

	var firstErr error
	for _, p := range []string{s.KeyPath(jobID), s.EncPath(jobID)} {
		if err := os.Remove(p); err != nil && !errors.Is(err, os.ErrNotExist) && firstErr == nil {
			firstErr = err
		}
	}
	return firstErr
}

// GarbageCollect scans spool/jobs and cryptographically wipes any .enc/.key files
// that are not actively owned by a live job (according to isKnownActive) and are
// older than orphanTTL (24h by default). Pass orphanTTL <= 0 to wipe all unowned
// files regardless of age.
func (s *PayloadStore) GarbageCollect(isKnownActive func(jobID string) bool, orphanTTL time.Duration, now time.Time) (int, error) {
	if now.IsZero() {
		now = time.Now().UTC()
	}
	entries, err := os.ReadDir(s.jobsDir)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return 0, nil
		}
		return 0, err
	}

	newestMod := make(map[string]time.Time)
	for _, e := range entries {
		if e.IsDir() {
			continue
		}
		name := e.Name()
		var jobID string
		switch {
		case strings.HasSuffix(name, ".enc"):
			jobID = strings.TrimSuffix(name, ".enc")
		case strings.HasSuffix(name, ".key"):
			jobID = strings.TrimSuffix(name, ".key")
		default:
			continue
		}
		if !isValidJobID(jobID) {
			continue
		}
		info, infoErr := e.Info()
		if infoErr != nil {
			continue
		}
		mod := info.ModTime().UTC()
		if prev, ok := newestMod[jobID]; !ok || mod.After(prev) {
			newestMod[jobID] = mod
		}
	}

	wiped := 0
	for jobID, mod := range newestMod {
		if isKnownActive != nil && isKnownActive(jobID) {
			continue
		}
		if orphanTTL <= 0 || now.Sub(mod) >= orphanTTL {
			if err := s.WipeJob(jobID); err == nil {
				wiped++
			}
		}
	}
	return wiped, nil
}

// Close zeroizes all in-memory DEKs and closes the KeyProtector. Idempotent.
func (s *PayloadStore) Close() error {
	s.mu.Lock()
	if s.closed {
		s.mu.Unlock()
		return nil
	}
	s.closed = true
	for id, dek := range s.activeDEKs {
		security.Zeroize(dek)
		delete(s.activeDEKs, id)
	}
	s.mu.Unlock()

	if s.protector != nil {
		s.protector.Close()
	}
	return nil
}

func isValidJobID(id string) bool {
	if len(id) == 0 || len(id) > 128 {
		return false
	}
	for i := 0; i < len(id); i++ {
		c := id[i]
		if !((c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') || (c >= '0' && c <= '9') || c == '-' || c == '_') {
			return false
		}
	}
	return true
}

type quotaReader struct {
	r        io.Reader
	limit    int64
	read     int64
	exceeded bool
}

func (q *quotaReader) Read(p []byte) (int, error) {
	if q.exceeded {
		return 0, ErrJobTooLarge
	}
	rem := (q.limit + 1) - q.read
	if rem <= 0 {
		q.exceeded = true
		return 0, ErrJobTooLarge
	}
	if int64(len(p)) > rem {
		p = p[:rem]
	}
	n, err := q.r.Read(p)
	q.read += int64(n)
	if q.read > q.limit {
		q.exceeded = true
		return 0, ErrJobTooLarge
	}
	return n, err
}

type quotaWriter struct {
	w        io.Writer
	limit    int64
	written  int64
	exceeded bool
}

func (q *quotaWriter) Write(p []byte) (int, error) {
	if q.exceeded || q.written+int64(len(p)) > q.limit {
		q.exceeded = true
		return 0, ErrSpoolQuotaExceeded
	}
	n, err := q.w.Write(p)
	q.written += int64(n)
	return n, err
}
