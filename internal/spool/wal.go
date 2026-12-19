// Package spool implements the durable append-only NDJSON Write-Ahead Log (WAL),
// quota-enforced AES-256-GCM encrypted payload store with cryptographic erasure,
// and per-printer serialized resilient Job State Machine.
package spool

import (
	"bytes"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"os"
	"path/filepath"
	"runtime"
	"sort"
	"strings"
	"sync"
	"time"

	"github.com/David-BOOM/OpenPrinterDriver/internal/raster"
	"github.com/David-BOOM/OpenPrinterDriver/internal/security"
)

// WALSchemaVersion is the persisted NDJSON WAL record schema version.
const WALSchemaVersion = 1

// WALEventType identifies an append-only event recorded in wal.ndjson.
type WALEventType string

const (
	WALEventJobCreated            WALEventType = "JobCreated"
	WALEventStateChanged          WALEventType = "StateChanged"
	WALEventRemoteJobBound        WALEventType = "RemoteJobBound"
	WALEventPageProgress          WALEventType = "PageProgress"
	WALEventManualDuplexPass1Done WALEventType = "ManualDuplexPass1Done"
	WALEventJobFinalized          WALEventType = "JobFinalized"
)

// WALRecord is a single line-delimited JSON event in wal.ndjson.
type WALRecord struct {
	SchemaVersion    int                `json:"schema_version"`
	Seq              uint64             `json:"seq"`
	Timestamp        time.Time          `json:"timestamp"`
	Type             WALEventType       `json:"type"`
	JobID            string             `json:"job_id"`
	LocalJobNum      int                `json:"local_job_num,omitempty"`
	PrinterID        string             `json:"printer_id,omitempty"`
	JobName          string             `json:"job_name,omitempty"`
	InputFormat      string             `json:"input_format,omitempty"`
	Options          *raster.JobOptions `json:"options,omitempty"`
	State            JobState           `json:"state,omitempty"`
	RemoteJobID      int                `json:"remote_job_id,omitempty"`
	Impressions      int                `json:"impressions,omitempty"`
	TotalPages       int                `json:"total_pages,omitempty"`
	RetryCount       int                `json:"retry_count,omitempty"`
	StatusMessage    string             `json:"status_message,omitempty"`
	CertMismatchSPKI string             `json:"cert_mismatch_spki,omitempty"`
	RemoveLastOdd    bool               `json:"remove_last_odd,omitempty"`
}

// WAL manages an append-only, fsync-durable NDJSON write-ahead log with
// crash-safe truncated-tail recovery and atomic compaction.
type WAL struct {
	mu            sync.Mutex
	path          string
	file          *os.File
	nextSeq       uint64
	recoveredTail bool
	closed        bool
}

// OpenWAL opens (or creates) wal.ndjson at path, performs crash-safe truncated
// final-line recovery if power loss interrupted a write, replays all intact
// records into a job state map, and returns (wal, jobs, recoveredTail, error).
func OpenWAL(path string) (*WAL, map[string]*Job, bool, error) {
	if strings.TrimSpace(path) == "" {
		return nil, nil, false, errors.New("spool: empty WAL path")
	}
	cleanPath := filepath.Clean(path)
	if err := security.EnsurePrivateDir(filepath.Dir(cleanPath)); err != nil {
		return nil, nil, false, fmt.Errorf("spool: ensure WAL dir: %w", err)
	}

	jobs := make(map[string]*Job)
	var (
		maxSeq        uint64
		recoveredTail bool
	)

	// Open existing WAL securely (rejecting symlinks/reparse points) or create private file.
	rf, err := security.OpenPrivateFile(cleanPath)
	if err != nil {
		if !errors.Is(err, os.ErrNotExist) {
			return nil, nil, false, fmt.Errorf("spool: open WAL for replay: %w", err)
		}
		cf, createErr := security.CreatePrivateFile(cleanPath)
		if createErr != nil {
			return nil, nil, false, fmt.Errorf("spool: create WAL: %w", createErr)
		}
		if syncErr := cf.Sync(); syncErr != nil {
			_ = cf.Close()
			return nil, nil, false, fmt.Errorf("spool: sync new WAL: %w", syncErr)
		}
		if closeErr := cf.Close(); closeErr != nil {
			return nil, nil, false, fmt.Errorf("spool: close new WAL: %w", closeErr)
		}
	} else {
		var data []byte
		data, err = readAllAndClose(rf)
		if err != nil {
			return nil, nil, false, fmt.Errorf("spool: read WAL: %w", err)
		}

		var validOffset int64
		validOffset, maxSeq, recoveredTail = replayWALBytes(data, jobs)

		if recoveredTail {
			tf, truncOpenErr := os.OpenFile(cleanPath, os.O_RDWR, 0o600)
			if truncOpenErr != nil {
				return nil, nil, true, fmt.Errorf("spool: open WAL for tail truncation: %w", truncOpenErr)
			}
			if truncErr := tf.Truncate(validOffset); truncErr != nil {
				_ = tf.Close()
				return nil, nil, true, fmt.Errorf("spool: truncate WAL tail: %w", truncErr)
			}
			if syncErr := tf.Sync(); syncErr != nil {
				_ = tf.Close()
				return nil, nil, true, fmt.Errorf("spool: fsync truncated WAL: %w", syncErr)
			}
			if closeErr := tf.Close(); closeErr != nil {
				return nil, nil, true, fmt.Errorf("spool: close truncated WAL: %w", closeErr)
			}
		}
	}

	af, err := os.OpenFile(cleanPath, os.O_WRONLY|os.O_APPEND, 0o600)
	if err != nil {
		return nil, nil, recoveredTail, fmt.Errorf("spool: open WAL for append: %w", err)
	}

	return &WAL{
		path:          cleanPath,
		file:          af,
		nextSeq:       maxSeq + 1,
		recoveredTail: recoveredTail,
	}, jobs, recoveredTail, nil
}

func readAllAndClose(f *os.File) ([]byte, error) {
	defer f.Close()
	info, err := f.Stat()
	if err != nil {
		return nil, err
	}
	var buf bytes.Buffer
	if info.Size() > 0 && info.Size() < 64<<20 {
		buf.Grow(int(info.Size()))
	}
	if _, err := buf.ReadFrom(f); err != nil {
		return nil, err
	}
	return buf.Bytes(), nil
}

func replayWALBytes(data []byte, jobs map[string]*Job) (validOffset int64, maxSeq uint64, recoveredTail bool) {
	pos := 0
	for pos < len(data) {
		nlRel := bytes.IndexByte(data[pos:], '\n')
		if nlRel < 0 {
			// Unterminated final line (crash mid-append).
			slog.Warn("spool wal: truncated final line without newline; truncating cleanly",
				"valid_offset", validOffset,
				"dropped_bytes", len(data)-pos,
			)
			recoveredTail = true
			return validOffset, maxSeq, recoveredTail
		}

		lineEnd := pos + nlRel
		nextPos := lineEnd + 1
		line := bytes.TrimSpace(data[pos:lineEnd])
		if len(line) == 0 {
			validOffset = int64(nextPos)
			pos = nextPos
			continue
		}

		var rec WALRecord
		if err := json.Unmarshal(line, &rec); err != nil || rec.SchemaVersion != WALSchemaVersion || rec.Type == "" || rec.JobID == "" {
			// If nothing valid follows (final record corrupted), truncate cleanly at validOffset.
			rest := bytes.TrimSpace(data[nextPos:])
			if len(rest) == 0 {
				slog.Warn("spool wal: invalid trailing JSON record; truncating cleanly",
					"valid_offset", validOffset,
					"error", err,
				)
				recoveredTail = true
				return validOffset, maxSeq, recoveredTail
			}
			slog.Warn("spool wal: skipping malformed intermediate WAL record",
				"offset", pos,
				"error", err,
			)
			pos = nextPos
			validOffset = int64(nextPos)
			continue
		}

		applyWALRecord(jobs, rec)
		if rec.Seq > maxSeq {
			maxSeq = rec.Seq
		}
		validOffset = int64(nextPos)
		pos = nextPos
	}
	return validOffset, maxSeq, recoveredTail
}

func applyWALRecord(jobs map[string]*Job, rec WALRecord) {
	j, exists := jobs[rec.JobID]
	if !exists {
		j = &Job{
			ID:        rec.JobID,
			State:     StateSpooled,
			CreatedAt: rec.Timestamp,
			UpdatedAt: rec.Timestamp,
		}
		jobs[rec.JobID] = j
	}

	if !rec.Timestamp.IsZero() {
		j.UpdatedAt = rec.Timestamp
		if j.CreatedAt.IsZero() {
			j.CreatedAt = rec.Timestamp
		}
	}

	switch rec.Type {
	case WALEventJobCreated:
		j.PrinterID = rec.PrinterID
		j.Name = rec.JobName
		j.InputFormat = rec.InputFormat
		if rec.Options != nil {
			j.Options = *rec.Options
		}
		if rec.LocalJobNum > 0 {
			j.LocalJobNum = rec.LocalJobNum
		}
		if rec.State != "" {
			j.State = rec.State
		} else {
			j.State = StateSpooled
		}
		if rec.StatusMessage != "" {
			j.StatusMessage = rec.StatusMessage
		}
		if !rec.Timestamp.IsZero() {
			j.CreatedAt = rec.Timestamp
		}

	case WALEventStateChanged:
		if rec.State != "" {
			j.State = rec.State
		}
		j.StatusMessage = rec.StatusMessage
		if rec.RetryCount > 0 {
			j.RetryCount = rec.RetryCount
		}
		j.CertMismatchSPKI = rec.CertMismatchSPKI

	case WALEventRemoteJobBound:
		j.RemoteJobID = rec.RemoteJobID

	case WALEventPageProgress:
		if rec.Impressions >= 0 {
			j.ImpressionsCompleted = rec.Impressions
		}
		if rec.TotalPages > 0 {
			j.TotalPages = rec.TotalPages
		}

	case WALEventManualDuplexPass1Done:
		j.ManualDuplexPass1Done = true
		j.ManualDuplexRemoveLastOdd = rec.RemoveLastOdd
		j.RemoteJobID = 0
		if rec.State != "" {
			j.State = rec.State
		} else {
			j.State = StateManualDuplexWait
		}
		if rec.StatusMessage != "" {
			j.StatusMessage = rec.StatusMessage
		}

	case WALEventJobFinalized:
		if rec.State != "" {
			j.State = rec.State
		}
		j.StatusMessage = rec.StatusMessage
		if rec.Impressions > 0 {
			j.ImpressionsCompleted = rec.Impressions
		}
		if rec.TotalPages > 0 {
			j.TotalPages = rec.TotalPages
		}
	}
}

// RecoveredTail reports whether crash-safe tail truncation occurred when this WAL opened.
func (w *WAL) RecoveredTail() bool {
	w.mu.Lock()
	defer w.mu.Unlock()
	return w.recoveredTail
}

// Path returns the filesystem path of wal.ndjson.
func (w *WAL) Path() string {
	return w.path
}

// Append serializes rec as a single NDJSON line, writes it, and calls fsync.
func (w *WAL) Append(rec WALRecord) error {
	w.mu.Lock()
	defer w.mu.Unlock()

	if w.closed || w.file == nil {
		return errors.New("spool: WAL is closed")
	}

	rec.SchemaVersion = WALSchemaVersion
	rec.Seq = w.nextSeq
	w.nextSeq++
	if rec.Timestamp.IsZero() {
		rec.Timestamp = time.Now().UTC()
	}

	raw, err := json.Marshal(rec)
	if err != nil {
		return fmt.Errorf("spool: marshal WAL record: %w", err)
	}
	raw = append(raw, '\n')

	if _, err := w.file.Write(raw); err != nil {
		return fmt.Errorf("spool: write WAL record: %w", err)
	}
	if err := w.file.Sync(); err != nil {
		return fmt.Errorf("spool: fsync WAL record: %w", err)
	}
	return nil
}

// Compact atomically rewrites wal.ndjson containing only minimal replay records
// for activeJobs (or an empty file when the active queue is empty).
func (w *WAL) Compact(activeJobs []*Job) error {
	w.mu.Lock()
	defer w.mu.Unlock()

	if w.closed {
		return errors.New("spool: WAL is closed")
	}

	// Deterministic job order by CreatedAt, then ID.
	sorted := make([]*Job, 0, len(activeJobs))
	for _, j := range activeJobs {
		if j != nil && !j.State.IsTerminal() {
			sorted = append(sorted, j)
		}
	}
	sort.Slice(sorted, func(i, k int) bool {
		if !sorted[i].CreatedAt.Equal(sorted[k].CreatedAt) {
			return sorted[i].CreatedAt.Before(sorted[k].CreatedAt)
		}
		return sorted[i].ID < sorted[k].ID
	})

	var randBuf [8]byte
	_, _ = rand.Read(randBuf[:])
	tmpPath := fmt.Sprintf("%s.tmp.%s", w.path, hex.EncodeToString(randBuf[:]))

	tf, err := security.CreatePrivateFile(tmpPath)
	if err != nil {
		return fmt.Errorf("spool: create WAL compaction temp file: %w", err)
	}
	cleanupTmp := func() {
		_ = tf.Close()
		_ = os.Remove(tmpPath)
	}

	seq := w.nextSeq
	writeRec := func(rec WALRecord) error {
		rec.SchemaVersion = WALSchemaVersion
		rec.Seq = seq
		seq++
		if rec.Timestamp.IsZero() {
			rec.Timestamp = time.Now().UTC()
		}
		raw, mErr := json.Marshal(rec)
		if mErr != nil {
			return mErr
		}
		raw = append(raw, '\n')
		_, wErr := tf.Write(raw)
		return wErr
	}

	for _, j := range sorted {
		opts := j.Options
		if err := writeRec(WALRecord{
			Timestamp:   j.CreatedAt,
			Type:        WALEventJobCreated,
			JobID:       j.ID,
			LocalJobNum: j.LocalJobNum,
			PrinterID:   j.PrinterID,
			JobName:     j.Name,
			InputFormat: j.InputFormat,
			Options:     &opts,
			State:       StateSpooled,
		}); err != nil {
			cleanupTmp()
			return fmt.Errorf("spool: write compacted JobCreated: %w", err)
		}
		if j.RemoteJobID > 0 {
			if err := writeRec(WALRecord{
				Timestamp:   j.UpdatedAt,
				Type:        WALEventRemoteJobBound,
				JobID:       j.ID,
				RemoteJobID: j.RemoteJobID,
			}); err != nil {
				cleanupTmp()
				return fmt.Errorf("spool: write compacted RemoteJobBound: %w", err)
			}
		}
		if j.ImpressionsCompleted > 0 || j.TotalPages > 0 {
			if err := writeRec(WALRecord{
				Timestamp:   j.UpdatedAt,
				Type:        WALEventPageProgress,
				JobID:       j.ID,
				Impressions: j.ImpressionsCompleted,
				TotalPages:  j.TotalPages,
			}); err != nil {
				cleanupTmp()
				return fmt.Errorf("spool: write compacted PageProgress: %w", err)
			}
		}
		if j.ManualDuplexPass1Done {
			if err := writeRec(WALRecord{
				Timestamp:     j.UpdatedAt,
				Type:          WALEventManualDuplexPass1Done,
				JobID:         j.ID,
				State:         j.State,
				RemoveLastOdd: j.ManualDuplexRemoveLastOdd,
				StatusMessage: j.StatusMessage,
			}); err != nil {
				cleanupTmp()
				return fmt.Errorf("spool: write compacted ManualDuplexPass1Done: %w", err)
			}
		} else if j.State != StateSpooled || j.StatusMessage != "" || j.RetryCount > 0 || j.CertMismatchSPKI != "" {
			if err := writeRec(WALRecord{
				Timestamp:        j.UpdatedAt,
				Type:             WALEventStateChanged,
				JobID:            j.ID,
				State:            j.State,
				RetryCount:       j.RetryCount,
				StatusMessage:    j.StatusMessage,
				CertMismatchSPKI: j.CertMismatchSPKI,
			}); err != nil {
				cleanupTmp()
				return fmt.Errorf("spool: write compacted StateChanged: %w", err)
			}
		}
	}

	if err := tf.Sync(); err != nil {
		cleanupTmp()
		return fmt.Errorf("spool: fsync compacted WAL: %w", err)
	}
	if err := tf.Close(); err != nil {
		_ = os.Remove(tmpPath)
		return fmt.Errorf("spool: close compacted WAL: %w", err)
	}

	// Close current WAL handle before atomic replace (required on Windows).
	if w.file != nil {
		_ = w.file.Sync()
		_ = w.file.Close()
		w.file = nil
	}

	if err := replaceFileAtomic(tmpPath, w.path); err != nil {
		_ = os.Remove(tmpPath)
		// Best-effort reopen original WAL so future operations don't lose file handle.
		if rf, reopenErr := os.OpenFile(w.path, os.O_WRONLY|os.O_APPEND|os.O_CREATE, 0o600); reopenErr == nil {
			w.file = rf
		}
		return fmt.Errorf("spool: replace compacted WAL: %w", err)
	}

	nf, err := os.OpenFile(w.path, os.O_WRONLY|os.O_APPEND, 0o600)
	if err != nil {
		return fmt.Errorf("spool: reopen compacted WAL: %w", err)
	}
	w.file = nf
	w.nextSeq = seq
	return nil
}

// Close fsyncs and closes the underlying WAL file. Idempotent.
func (w *WAL) Close() error {
	w.mu.Lock()
	defer w.mu.Unlock()
	if w.closed {
		return nil
	}
	w.closed = true
	if w.file == nil {
		return nil
	}
	syncErr := w.file.Sync()
	closeErr := w.file.Close()
	w.file = nil
	if syncErr != nil {
		return syncErr
	}
	return closeErr
}

func replaceFileAtomic(src, dst string) error {
	err := os.Rename(src, dst)
	if err == nil {
		return nil
	}
	if runtime.GOOS != "windows" {
		return err
	}
	// Windows Rename fails if dst exists or transiently held by AV/indexer.
	var lastErr error = err
	for attempt := 0; attempt < 5; attempt++ {
		if rmErr := os.Remove(dst); rmErr != nil && !errors.Is(rmErr, os.ErrNotExist) {
			lastErr = rmErr
			time.Sleep(time.Duration(attempt+1) * 15 * time.Millisecond)
			continue
		}
		if rnErr := os.Rename(src, dst); rnErr == nil {
			return nil
		} else {
			lastErr = rnErr
			time.Sleep(time.Duration(attempt+1) * 15 * time.Millisecond)
		}
	}
	return lastErr
}
