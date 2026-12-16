package identity

import (
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"runtime"
	"sync"
	"time"
)

var (
	// ErrCorruptStore indicates the persisted printers.json file is malformed or
	// has an unsupported schema_version.
	ErrCorruptStore = errors.New("identity store corrupt or unsupported schema")

	// ErrNoStorePath indicates Save was called on an in-memory Store with no file path.
	ErrNoStorePath = errors.New("identity store has no file path configured")
)

type storeFile struct {
	SchemaVersion int             `json:"schema_version"`
	UpdatedAt     time.Time       `json:"updated_at,omitempty"`
	Printers      []PrinterRecord `json:"printers"`
}

// ObservationResult reports the outcome of Store.RecordObservation.
type ObservationResult struct {
	Record        *PrinterRecord
	MatchTier     int
	IPChanged     bool
	EndpointAdded bool
	Ambiguous     bool
	Created       bool
}

// Store is a thread-safe, atomically persisted Printer Identity Graph store.
type Store struct {
	mu    sync.RWMutex
	path  string
	graph *Graph
}

// NewStore creates a Store backed by path (or memory-only if path == "").
func NewStore(path string) *Store {
	return &Store{
		path:  path,
		graph: NewGraph(),
	}
}

// Path returns the configured persistence file path.
func (s *Store) Path() string {
	return s.path
}

// Load reads printers.json from disk and replaces in-memory state if valid.
// Missing files initialize an empty store without error. Corrupt JSON or an
// unsupported schema_version returns ErrCorruptStore without modifying disk state.
func (s *Store) Load() error {
	s.mu.Lock()
	defer s.mu.Unlock()

	if s.path == "" {
		s.graph = NewGraph()
		return nil
	}

	data, err := os.ReadFile(s.path)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			s.graph = NewGraph()
			return nil
		}
		return fmt.Errorf("read identity store: %w", err)
	}

	if len(data) == 0 {
		return fmt.Errorf("%w: empty store file", ErrCorruptStore)
	}

	var sf storeFile
	if err := json.Unmarshal(data, &sf); err != nil {
		return fmt.Errorf("%w: %v", ErrCorruptStore, err)
	}
	if sf.SchemaVersion != SchemaVersion {
		return fmt.Errorf("%w: unsupported schema_version %d (want %d)", ErrCorruptStore, sf.SchemaVersion, SchemaVersion)
	}

	s.graph = NewGraph(sf.Printers...)
	return nil
}

// Save atomically persists the current Identity Graph to disk (tmp -> fsync -> replace).
func (s *Store) Save() error {
	s.mu.Lock()
	defer s.mu.Unlock()

	if s.path == "" {
		return ErrNoStorePath
	}
	return s.saveLocked()
}

func (s *Store) saveLocked() error {
	if s.path == "" {
		return nil
	}

	payload := storeFile{
		SchemaVersion: SchemaVersion,
		UpdatedAt:     time.Now().UTC(),
		Printers:      s.graph.List(),
	}
	data, err := json.MarshalIndent(payload, "", "  ")
	if err != nil {
		return fmt.Errorf("marshal identity store: %w", err)
	}
	data = append(data, '\n')

	return atomicWriteFile(s.path, data)
}

// Get returns a defensive copy of the PrinterRecord with the given ID.
func (s *Store) Get(id string) (PrinterRecord, bool) {
	s.mu.RLock()
	defer s.mu.RUnlock()
	return s.graph.Get(id)
}

// List returns all PrinterRecords sorted deterministically by ID.
func (s *Store) List() []PrinterRecord {
	s.mu.RLock()
	defer s.mu.RUnlock()
	return s.graph.List()
}

// ListPaired returns all paired PrinterRecords sorted deterministically by ID.
func (s *Store) ListPaired() []PrinterRecord {
	s.mu.RLock()
	defer s.mu.RUnlock()
	return s.graph.ListPaired()
}

// Match performs a read-only 6-tier Identity Graph lookup for obs.
func (s *Store) Match(obs Observation) (record *PrinterRecord, tier int, ambiguous bool) {
	s.mu.RLock()
	defer s.mu.RUnlock()
	return s.graph.Match(obs)
}

// Upsert inserts or updates a PrinterRecord and persists atomically if backed by a file.
// If persistence fails, the in-memory state is rolled back.
func (s *Store) Upsert(rec PrinterRecord) error {
	s.mu.Lock()
	defer s.mu.Unlock()

	var prev *PrinterRecord
	if rec.ID != "" {
		if existing, ok := s.graph.records[rec.ID]; ok {
			prev = cloneRecord(existing)
		}
	}

	stored := s.graph.Upsert(rec)
	if err := s.saveLocked(); err != nil {
		if prev != nil {
			s.graph.records[prev.ID] = prev
		} else {
			delete(s.graph.records, stored.ID)
		}
		return err
	}
	return nil
}

// Delete removes a PrinterRecord by ID and persists atomically if backed by a file.
// If persistence fails, the in-memory state is rolled back.
func (s *Store) Delete(id string) error {
	s.mu.Lock()
	defer s.mu.Unlock()

	prev, existed := s.graph.records[id]
	if !existed {
		return nil
	}
	backup := cloneRecord(prev)
	delete(s.graph.records, id)

	if err := s.saveLocked(); err != nil {
		s.graph.records[id] = backup
		return err
	}
	return nil
}

// RecordObservation merges an incoming Observation into the Identity Graph and
// persists atomically when state changed (and the match was not ambiguous).
func (s *Store) RecordObservation(obs Observation) (ObservationResult, error) {
	s.mu.Lock()
	defer s.mu.Unlock()

	// Snapshot matched record before mutation for atomic rollback on save failure.
	matchedBefore, _, ambBefore := s.graph.matchInternal(obs)
	var prevBackup *PrinterRecord
	if !ambBefore && matchedBefore != nil {
		prevBackup = cloneRecord(matchedBefore)
	}

	rec, tier, ipChanged, endpointAdded, ambiguous, created := s.graph.mergeObservationDetailed(obs)
	res := ObservationResult{
		Record:        rec,
		MatchTier:     tier,
		IPChanged:     ipChanged,
		EndpointAdded: endpointAdded,
		Ambiguous:     ambiguous,
		Created:       created,
	}
	if ambiguous {
		return res, nil
	}

	if err := s.saveLocked(); err != nil {
		if prevBackup != nil {
			s.graph.records[prevBackup.ID] = prevBackup
		} else if rec != nil {
			delete(s.graph.records, rec.ID)
		}
		return ObservationResult{}, err
	}
	return res, nil
}

// MarkEndpointSuccess marks an endpoint healthy/successful, re-ranks endpoints,
// and persists atomically if backed by a file.
func (s *Store) MarkEndpointSuccess(id string, ep Endpoint, at time.Time) error {
	s.mu.Lock()
	defer s.mu.Unlock()

	existing, ok := s.graph.records[id]
	if !ok {
		return nil
	}
	backup := cloneRecord(existing)
	s.graph.MarkEndpointSuccess(id, ep, at)
	if err := s.saveLocked(); err != nil {
		s.graph.records[id] = backup
		return err
	}
	return nil
}

// MarkEndpointFailure increments an endpoint's consecutive failure count,
// re-ranks endpoints, and persists atomically if backed by a file.
func (s *Store) MarkEndpointFailure(id string, ep Endpoint, at time.Time) error {
	s.mu.Lock()
	defer s.mu.Unlock()

	existing, ok := s.graph.records[id]
	if !ok {
		return nil
	}
	backup := cloneRecord(existing)
	if !s.graph.MarkEndpointFailure(id, ep, at) {
		return nil
	}
	if err := s.saveLocked(); err != nil {
		s.graph.records[id] = backup
		return err
	}
	return nil
}

// atomicWriteFile writes data to a sibling temp file, fsyncs and closes it,
// then atomically replaces targetPath (with Windows-safe transient lock retry).
func atomicWriteFile(targetPath string, data []byte) error {
	dir := filepath.Dir(targetPath)
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return fmt.Errorf("create store dir: %w", err)
	}

	tmp, err := os.CreateTemp(dir, ".printers-*.tmp")
	if err != nil {
		return fmt.Errorf("create temp store file: %w", err)
	}
	tmpPath := tmp.Name()
	cleanup := true
	defer func() {
		if cleanup {
			_ = os.Remove(tmpPath)
		}
	}()

	if _, err := tmp.Write(data); err != nil {
		_ = tmp.Close()
		return fmt.Errorf("write temp store file: %w", err)
	}
	if err := tmp.Sync(); err != nil {
		_ = tmp.Close()
		return fmt.Errorf("fsync temp store file: %w", err)
	}
	if err := tmp.Close(); err != nil {
		return fmt.Errorf("close temp store file: %w", err)
	}

	if err := replaceFile(tmpPath, targetPath); err != nil {
		return fmt.Errorf("atomic replace store file: %w", err)
	}
	cleanup = false

	// Best-effort parent directory fsync on POSIX systems.
	if runtime.GOOS != "windows" {
		if d, err := os.Open(dir); err == nil {
			_ = d.Sync()
			_ = d.Close()
		}
	}
	return nil
}

func replaceFile(src, dst string) error {
	err := os.Rename(src, dst)
	if err == nil || runtime.GOOS != "windows" {
		return err
	}
	// On Windows, transient sharing violations (e.g. antivirus indexing) can
	// briefly block MoveFileExW(MOVEFILE_REPLACE_EXISTING). Retry with short backoff.
	backoff := 5 * time.Millisecond
	for attempt := 0; attempt < 5; attempt++ {
		time.Sleep(backoff)
		backoff *= 2
		if err = os.Rename(src, dst); err == nil {
			return nil
		}
	}
	return err
}
