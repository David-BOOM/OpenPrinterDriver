package spool

import (
	"bytes"
	"cmp"
	"context"
	crand "crypto/rand"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"math/rand/v2"
	"net"
	"path/filepath"
	"runtime/debug"
	"slices"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/David-BOOM/OpenPrinterDriver/internal/discovery"
	"github.com/David-BOOM/OpenPrinterDriver/internal/health"
	"github.com/David-BOOM/OpenPrinterDriver/internal/identity"
	"github.com/David-BOOM/OpenPrinterDriver/internal/ipp"
	"github.com/David-BOOM/OpenPrinterDriver/internal/raster"
	"github.com/David-BOOM/OpenPrinterDriver/internal/security"
	"github.com/David-BOOM/OpenPrinterDriver/internal/transport"
	"github.com/OpenPrinting/goipp"
)

// Compile-time assertion that Manager implements ipp.JobSink directly so the
// loopback IPP Everywhere server spools incoming OS jobs cleanly into the WAL.
var _ ipp.JobSink = (*Manager)(nil)

// Hard spool queue & pending-local admission caps (PLAN.md §3 Control S7).
const (
	MaxActiveJobs       = 16               // Maximum concurrent non-terminal jobs
	MaxPendingLocalJobs = 64               // Maximum unsubmitted local IPP Create-Job slots
	PendingLocalJobTTL  = 10 * time.Minute // Eviction TTL for abandoned Create-Job slots
)

// Typed spool admission errors.
var (
	ErrTooManyActiveJobs       = errors.New("spool: too many active jobs")
	ErrTooManyPendingLocalJobs = errors.New("spool: too many pending local jobs")
	ErrInvalidCopies           = errors.New("spool: invalid copies")
)

// JobState represents the lifecycle state of a spooled print job.
type JobState string

const (
	StateSpooled            JobState = "spooled"
	StatePreflight          JobState = "preflight"
	StateBlockedWait        JobState = "blocked_wait"
	StateRebinding          JobState = "rebinding"
	StateBackoffWait        JobState = "backoff_wait"
	StateSubmitting         JobState = "submitting"
	StateStreaming          JobState = "streaming"
	StateMonitoring         JobState = "monitoring"
	StateReconciling        JobState = "reconciling"
	StateManualDuplexWait   JobState = "manual_duplex_wait"
	StateNeedsUserConfirm   JobState = "needs_user_confirm"
	StateCertMismatchPaused JobState = "cert_mismatch_paused"
	StateCanceling          JobState = "canceling"
	StateCompleted          JobState = "completed"
	StateCanceled           JobState = "canceled"
	StateFailed             JobState = "failed"
)

// IsTerminal reports whether s is a final job state (Completed, Canceled, or Failed).
func (s JobState) IsTerminal() bool {
	return s == StateCompleted || s == StateCanceled || s == StateFailed
}

// Job is the persisted and observable state of a single print job in the spool.
type Job struct {
	ID                        string            `json:"id"`
	LocalJobNum               int               `json:"local_job_num,omitempty"`
	PrinterID                 string            `json:"printer_id"`
	Name                      string            `json:"name"`
	InputFormat               string            `json:"input_format"`
	Options                   raster.JobOptions `json:"options"`
	State                     JobState          `json:"state"`
	RemoteJobID               int               `json:"remote_job_id,omitempty"`
	ImpressionsCompleted      int               `json:"impressions_completed,omitempty"`
	TotalPages                int               `json:"total_pages,omitempty"`
	RetryCount                int               `json:"retry_count,omitempty"`
	StatusMessage             string            `json:"status_message,omitempty"`
	CertMismatchSPKI          string            `json:"cert_mismatch_spki,omitempty"`
	ManualDuplexRemoveLastOdd bool              `json:"manual_duplex_remove_last_odd,omitempty"`
	ManualDuplexPass1Done     bool              `json:"manual_duplex_pass1_done,omitempty"`
	CreatedAt                 time.Time         `json:"created_at"`
	UpdatedAt                 time.Time         `json:"updated_at"`
}

// Clone returns a defensive copy of Job.
func (j Job) Clone() Job {
	return j
}

// ManagerOptions configures dependencies, quotas, and retry timings for Manager.
type ManagerOptions struct {
	StateDir              string
	Store                 *identity.Store
	IPPClient             *ipp.Client
	Sender                *transport.Sender
	Discovery             *discovery.Manager
	Watchdog              *health.Watchdog
	AllowLoopbackForTests bool
	ExtraAllowedPorts     []uint16
	OnEvent               func(Job)

	// Configurable quotas and timings (zero values use production defaults).
	MaxJobBytes         int64
	MaxSpoolBytes       int64
	OrphanTTL           time.Duration
	BackoffSchedule     []time.Duration
	BackoffJitter       float64 // e.g. 0.20 for +/-20%; <0 disables jitter
	BlockedPollInterval time.Duration
	MonitorPollInterval time.Duration
	CancelTimeout       time.Duration
	PreflightTimeout    time.Duration
	RelocateTimeout     time.Duration
}

func normalizeManagerOptions(opts ManagerOptions) ManagerOptions {
	if opts.MaxJobBytes <= 0 {
		opts.MaxJobBytes = MaxJobBytes
	}
	if opts.MaxSpoolBytes <= 0 {
		opts.MaxSpoolBytes = MaxSpoolBytes
	}
	if opts.OrphanTTL <= 0 {
		opts.OrphanTTL = DefaultOrphanTTL
	}
	if len(opts.BackoffSchedule) == 0 {
		opts.BackoffSchedule = []time.Duration{
			2 * time.Second,
			4 * time.Second,
			8 * time.Second,
			15 * time.Second,
			30 * time.Second,
			60 * time.Second,
		}
	} else {
		opts.BackoffSchedule = slices.Clone(opts.BackoffSchedule)
	}
	if opts.BackoffJitter == 0 {
		opts.BackoffJitter = 0.20
	} else if opts.BackoffJitter < 0 {
		opts.BackoffJitter = 0
	}
	if opts.BlockedPollInterval <= 0 {
		opts.BlockedPollInterval = 5 * time.Second
	}
	if opts.MonitorPollInterval <= 0 {
		opts.MonitorPollInterval = 2 * time.Second
	}
	if opts.CancelTimeout <= 0 {
		opts.CancelTimeout = 3 * time.Second
	}
	if opts.PreflightTimeout <= 0 {
		opts.PreflightTimeout = 16 * time.Second
	}
	if opts.RelocateTimeout <= 0 {
		opts.RelocateTimeout = 5 * time.Second
	}
	if opts.IPPClient == nil {
		opts.IPPClient = ipp.NewClient(ipp.ClientOptions{
			AllowLoopbackForTests: opts.AllowLoopbackForTests,
			ExtraAllowedPorts:     opts.ExtraAllowedPorts,
		})
	}
	if opts.Sender == nil {
		opts.Sender = transport.NewSender(opts.IPPClient, opts.AllowLoopbackForTests, opts.ExtraAllowedPorts...)
	}
	return opts
}

type printerWorker struct {
	printerID string
	mu        sync.Mutex
	queue     []string
	inQueue   map[string]struct{}
	wakeCh    chan struct{}
}

func newPrinterWorker(printerID string) *printerWorker {
	return &printerWorker{
		printerID: printerID,
		inQueue:   make(map[string]struct{}),
		wakeCh:    make(chan struct{}, 1),
	}
}

func (pw *printerWorker) enqueue(jobID string) {
	pw.mu.Lock()
	if _, exists := pw.inQueue[jobID]; !exists {
		pw.queue = append(pw.queue, jobID)
		pw.inQueue[jobID] = struct{}{}
	}
	pw.mu.Unlock()
	pw.signalWake()
}

func (pw *printerWorker) pop() (string, bool) {
	pw.mu.Lock()
	defer pw.mu.Unlock()
	if len(pw.queue) == 0 {
		return "", false
	}
	id := pw.queue[0]
	pw.queue = pw.queue[1:]
	delete(pw.inQueue, id)
	return id, true
}

func (pw *printerWorker) signalWake() {
	select {
	case pw.wakeCh <- struct{}{}:
	default:
	}
}

type pendingLocalJob struct {
	jobID       string
	printerID   string
	slug        string
	localJobNum int
	incoming    ipp.IncomingJob
	createdAt   time.Time
}

// Manager coordinates durable WAL persistence, encrypted spool storage,
// per-printer serialized worker goroutines (F10), IPP/RAW/LPR delivery,
// reconciliation, guided manual duplex, TOFU hard-pause, and loopback ipp.JobSink.
type Manager struct {
	opts     ManagerOptions
	wal      *WAL
	payloads *PayloadStore

	rootCtx    context.Context
	rootCancel context.CancelFunc
	wg         sync.WaitGroup
	unsubHello func()

	mu              sync.RWMutex
	closed          bool
	jobs            map[string]*Job
	localToJobID    map[int]string
	pendingLocal    map[int]*pendingLocalJob
	nextLocalJobNum int
	workers         map[string]*printerWorker
	activeCancels   map[string]context.CancelFunc
	activeEndpoints map[string]identity.Endpoint
	finalizing      map[string]struct{}
	subscribers     map[int]func(Job)
	nextSubID       int
}

// NewManager opens the WAL and encrypted PayloadStore under opts.StateDir,
// recovers any truncated WAL tail, runs startup orphan garbage collection,
// subscribes to passive discovery Hello events, and resumes unfinished jobs.
func NewManager(opts ManagerOptions) (*Manager, error) {
	if strings.TrimSpace(opts.StateDir) == "" {
		return nil, errors.New("spool: StateDir is required")
	}
	if opts.Store == nil {
		return nil, errors.New("spool: identity.Store is required")
	}
	opts = normalizeManagerOptions(opts)

	ps, err := NewPayloadStore(opts.StateDir, opts.MaxJobBytes, opts.MaxSpoolBytes)
	if err != nil {
		return nil, err
	}

	walPath := filepath.Join(opts.StateDir, "spool", "wal.ndjson")
	wal, recoveredJobs, _, err := OpenWAL(walPath)
	if err != nil {
		_ = ps.Close()
		return nil, err
	}

	rootCtx, rootCancel := context.WithCancel(context.Background())
	m := &Manager{
		opts:            opts,
		wal:             wal,
		payloads:        ps,
		rootCtx:         rootCtx,
		rootCancel:      rootCancel,
		jobs:            make(map[string]*Job, len(recoveredJobs)),
		localToJobID:    make(map[int]string),
		pendingLocal:    make(map[int]*pendingLocalJob),
		nextLocalJobNum: 1,
		workers:         make(map[string]*printerWorker),
		activeCancels:   make(map[string]context.CancelFunc),
		activeEndpoints: make(map[string]identity.Endpoint),
		finalizing:      make(map[string]struct{}),
		subscribers:     make(map[int]func(Job)),
	}
	if opts.OnEvent != nil {
		m.subscribers[0] = opts.OnEvent
		m.nextSubID = 1
	}

	// Replay recovered jobs and prepare startup GC.
	var toResume []*Job
	activeIDs := make(map[string]struct{})
	for id, j := range recoveredJobs {
		m.jobs[id] = j
		if j.LocalJobNum > 0 {
			m.localToJobID[j.LocalJobNum] = id
			if j.LocalJobNum >= m.nextLocalJobNum {
				m.nextLocalJobNum = j.LocalJobNum + 1
			}
		}

		// Cleanly finish interrupted cancellations and wipe terminal payloads.
		if j.State == StateCanceling {
			j.State = StateCanceled
			j.StatusMessage = "Canceled before restart"
			j.UpdatedAt = time.Now().UTC()
			_ = m.wal.Append(WALRecord{
				Type:          WALEventJobFinalized,
				JobID:         j.ID,
				State:         StateCanceled,
				StatusMessage: j.StatusMessage,
			})
			_ = m.payloads.WipeJob(j.ID)
			continue
		}
		if j.State.IsTerminal() {
			_ = m.payloads.WipeJob(j.ID)
			continue
		}

		// Active non-terminal job must still have its encrypted payload (unless only monitoring remote job).
		if !m.payloads.HasJobFiles(j.ID) && j.RemoteJobID == 0 {
			j.State = StateFailed
			j.StatusMessage = "Spool payload missing after restart"
			j.UpdatedAt = time.Now().UTC()
			_ = m.wal.Append(WALRecord{
				Type:          WALEventJobFinalized,
				JobID:         j.ID,
				State:         StateFailed,
				StatusMessage: j.StatusMessage,
			})
			continue
		}

		activeIDs[j.ID] = struct{}{}
		switch j.State {
		case StateManualDuplexWait, StateNeedsUserConfirm, StateCertMismatchPaused:
			// Keep paused waiting for explicit user action.
		default:
			toResume = append(toResume, j)
		}
	}

	// Startup 24-hour orphan TTL garbage collection (and instant cleanup of finalized payloads).
	_, _ = m.payloads.GarbageCollect(func(jobID string) bool {
		_, active := activeIDs[jobID]
		return active
	}, opts.OrphanTTL, time.Now().UTC())

	// Compact WAL automatically if queue is empty after startup replay.
	if len(activeIDs) == 0 && len(recoveredJobs) > 0 {
		_ = m.wal.Compact(nil)
	}

	// Subscribe to passive discovery Hello events for instant backoff/rebind wakeup.
	if opts.Discovery != nil {
		ch, unsub := opts.Discovery.SubscribeHello()
		m.unsubHello = unsub
		m.wg.Add(1)
		go func() {
			defer m.wg.Done()
			m.runHelloListener(rootCtx, ch)
		}()
	}

	// Resume unfinished non-paused jobs in chronological order.
	slices.SortFunc(toResume, func(a, b *Job) int {
		if c := a.CreatedAt.Compare(b.CreatedAt); c != 0 {
			return c
		}
		return cmp.Compare(a.ID, b.ID)
	})
	for _, j := range toResume {
		m.enqueueOnPrinter(j.PrinterID, j.ID)
	}

	return m, nil
}

// WALRecoveredTail reports whether crash-safe truncated-tail recovery occurred on OpenWAL.
func (m *Manager) WALRecoveredTail() bool {
	return m.wal.RecoveredTail()
}

// PayloadStore returns the underlying encrypted PayloadStore.
func (m *Manager) PayloadStore() *PayloadStore {
	return m.payloads
}

// Subscribe registers a listener notified on every job state transition.
// Returns an unsubscribe function.
func (m *Manager) Subscribe(fn func(Job)) func() {
	if fn == nil {
		return func() {}
	}
	m.mu.Lock()
	id := m.nextSubID
	m.nextSubID++
	m.subscribers[id] = fn
	m.mu.Unlock()

	return func() {
		m.mu.Lock()
		delete(m.subscribers, id)
		m.mu.Unlock()
	}
}

// Submit encrypts bodyReader directly to disk (enforcing 256 MiB / 1 GiB quotas),
// durably logs JobCreated to the fsync'd WAL, and enqueues the job onto the
// printer's dedicated serialized worker goroutine (F10).
func (m *Manager) Submit(
	ctx context.Context,
	printerID string,
	jobName string,
	inputFormat string,
	opts raster.JobOptions,
	bodyReader io.Reader,
) (*Job, error) {
	if ctx != nil && ctx.Err() != nil {
		return nil, ctx.Err()
	}
	if strings.TrimSpace(printerID) == "" {
		return nil, errors.New("spool: printerID is required")
	}
	if err := validateCopies(opts.Copies); err != nil {
		return nil, err
	}
	if _, ok := m.opts.Store.Get(printerID); !ok {
		return nil, fmt.Errorf("spool: unknown printer %q", printerID)
	}

	m.mu.RLock()
	closed := m.closed
	activeCount := m.activeJobCountLocked()
	m.mu.RUnlock()
	if closed {
		return nil, errors.New("spool: manager is closed")
	}
	if activeCount >= MaxActiveJobs {
		return nil, fmt.Errorf("%w (limit %d)", ErrTooManyActiveJobs, MaxActiveJobs)
	}

	jobID := generateJobID()
	if strings.TrimSpace(jobName) == "" {
		jobName = "Untitled Document"
	}
	if strings.TrimSpace(inputFormat) == "" {
		inputFormat = raster.FormatPWGRaster
	}

	if _, _, err := m.payloads.WriteJob(jobID, bodyReader); err != nil {
		return nil, err
	}

	now := time.Now().UTC()
	m.mu.Lock()
	if m.closed {
		m.mu.Unlock()
		_ = m.payloads.WipeJob(jobID)
		return nil, errors.New("spool: manager is closed")
	}
	if m.activeJobCountLocked() >= MaxActiveJobs {
		m.mu.Unlock()
		_ = m.payloads.WipeJob(jobID)
		return nil, fmt.Errorf("%w (limit %d)", ErrTooManyActiveJobs, MaxActiveJobs)
	}
	localNum := m.nextLocalJobNum
	m.nextLocalJobNum++
	job := &Job{
		ID:            jobID,
		LocalJobNum:   localNum,
		PrinterID:     printerID,
		Name:          jobName,
		InputFormat:   inputFormat,
		Options:       opts,
		State:         StateSpooled,
		StatusMessage: "Spooled",
		CreatedAt:     now,
		UpdatedAt:     now,
	}
	m.jobs[jobID] = job
	m.localToJobID[localNum] = jobID
	snap := job.Clone()
	m.mu.Unlock()

	optsCopy := opts
	if err := m.wal.Append(WALRecord{
		Timestamp:     now,
		Type:          WALEventJobCreated,
		JobID:         jobID,
		LocalJobNum:   localNum,
		PrinterID:     printerID,
		JobName:       jobName,
		InputFormat:   inputFormat,
		Options:       &optsCopy,
		State:         StateSpooled,
		StatusMessage: "Spooled",
	}); err != nil {
		m.mu.Lock()
		delete(m.jobs, jobID)
		delete(m.localToJobID, localNum)
		m.mu.Unlock()
		_ = m.payloads.WipeJob(jobID)
		return nil, err
	}

	m.emit(snap)
	m.notifyWatchdogQueue(printerID, false)
	m.enqueueOnPrinter(printerID, jobID)
	return &snap, nil
}

// Cancel cancels a queued, paused, or actively streaming job: transitions WAL to
// Canceling, aborts the per-job context, sends a bounded 3s IPP Cancel-Job when
// RemoteJobID != 0, finalizes to Canceled, and cryptographically wipes .enc/.key.
func (m *Manager) Cancel(ctx context.Context, jobID string) error {
	m.mu.Lock()
	j, ok := m.jobs[jobID]
	if !ok {
		m.mu.Unlock()
		return ErrJobNotFound
	}
	if j.State.IsTerminal() {
		m.mu.Unlock()
		return nil
	}
	if _, fin := m.finalizing[jobID]; fin {
		m.mu.Unlock()
		return nil
	}
	printerID := j.PrinterID
	remoteJobID := j.RemoteJobID
	cancelFn := m.activeCancels[jobID]
	activeEp, hasActiveEp := m.activeEndpoints[jobID]

	now := time.Now().UTC()
	j.State = StateCanceling
	j.StatusMessage = "Canceling..."
	j.UpdatedAt = now
	cancelingSnap := j.Clone()
	m.mu.Unlock()

	_ = m.wal.Append(WALRecord{
		Timestamp:     now,
		Type:          WALEventStateChanged,
		JobID:         jobID,
		State:         StateCanceling,
		StatusMessage: "Canceling...",
	})
	m.emit(cancelingSnap)

	if cancelFn != nil {
		cancelFn()
	}

	// Send bounded 3s IPP Cancel-Job if a remote job was already created.
	if remoteJobID > 0 {
		m.sendRemoteCancel(printerID, remoteJobID, activeEp, hasActiveEp)
	}

	m.finalizeCanceled(jobID, "Canceled by user")
	return nil
}

func (m *Manager) sendRemoteCancel(printerID string, remoteJobID int, activeEp identity.Endpoint, hasActiveEp bool) {
	if remoteJobID <= 0 {
		return
	}
	rec, ok := m.opts.Store.Get(printerID)
	if !ok {
		return
	}
	pinned := strings.TrimSpace(rec.PinnedSPKI) != ""
	ep := activeEp
	validActive := hasActiveEp && (ep.Transport == identity.TransportIPPS || (!pinned && ep.Transport == identity.TransportIPP))
	if !validActive {
		found := false
		for _, cand := range allowedEndpointsForRecord(rec) {
			if cand.Transport == identity.TransportIPPS || cand.Transport == identity.TransportIPP {
				ep = cand
				found = true
				break
			}
		}
		if !found {
			return
		}
	}
	cCtx, cCancel := context.WithTimeout(context.Background(), m.opts.CancelTimeout)
	defer cCancel()
	_ = m.opts.IPPClient.CancelJob(cCtx, ep, rec.Quirks, rec.PinnedSPKI, remoteJobID)
}

// ResumeManualDuplex starts Pass 2 for a job paused in StateManualDuplexWait
// (running a fresh pre-flight check before streaming even pages).
func (m *Manager) ResumeManualDuplex(ctx context.Context, jobID string) error {
	if ctx != nil && ctx.Err() != nil {
		return ctx.Err()
	}

	m.mu.Lock()
	j, ok := m.jobs[jobID]
	if !ok {
		m.mu.Unlock()
		return ErrJobNotFound
	}
	if j.State != StateManualDuplexWait {
		st := j.State
		m.mu.Unlock()
		return fmt.Errorf("spool: job %s is in state %s, not %s", jobID, st, StateManualDuplexWait)
	}
	now := time.Now().UTC()
	j.ManualDuplexPass1Done = true
	j.Options.ManualDuplexPass = 2
	j.RemoteJobID = 0
	j.State = StatePreflight
	j.StatusMessage = "Resuming manual duplex Pass 2..."
	j.UpdatedAt = now
	printerID := j.PrinterID
	snap := j.Clone()
	m.mu.Unlock()

	if err := m.wal.Append(WALRecord{
		Timestamp:     now,
		Type:          WALEventStateChanged,
		JobID:         jobID,
		State:         StatePreflight,
		StatusMessage: snap.StatusMessage,
	}); err != nil {
		return err
	}
	m.emit(snap)
	m.enqueueOnPrinter(printerID, jobID)
	return nil
}

// ConfirmRetry resumes a job paused in StateNeedsUserConfirm (e.g. after a
// RAW 9100 mid-stream TCP drop once the user checks physical output).
func (m *Manager) ConfirmRetry(ctx context.Context, jobID string) error {
	if ctx != nil && ctx.Err() != nil {
		return ctx.Err()
	}

	m.mu.Lock()
	j, ok := m.jobs[jobID]
	if !ok {
		m.mu.Unlock()
		return ErrJobNotFound
	}
	if j.State != StateNeedsUserConfirm {
		st := j.State
		m.mu.Unlock()
		return fmt.Errorf("spool: job %s is in state %s, not %s", jobID, st, StateNeedsUserConfirm)
	}
	now := time.Now().UTC()
	j.RemoteJobID = 0
	j.RetryCount++
	j.State = StatePreflight
	j.StatusMessage = "User confirmed retry — re-running pre-flight..."
	j.UpdatedAt = now
	printerID := j.PrinterID
	snap := j.Clone()
	m.mu.Unlock()

	if err := m.wal.Append(WALRecord{
		Timestamp:     now,
		Type:          WALEventStateChanged,
		JobID:         jobID,
		State:         StatePreflight,
		RetryCount:    snap.RetryCount,
		StatusMessage: snap.StatusMessage,
	}); err != nil {
		return err
	}
	m.emit(snap)
	m.enqueueOnPrinter(printerID, jobID)
	return nil
}

// RetrustCertAndResume updates a printer's pinned TLS SPKI fingerprint after
// explicit user confirmation and resumes any jobs paused in StateCertMismatchPaused.
func (m *Manager) RetrustCertAndResume(ctx context.Context, printerID, expectedSPKI string) error {
	if ctx != nil && ctx.Err() != nil {
		return ctx.Err()
	}
	normExpected := security.NormalizeSPKIPin(expectedSPKI)
	if normExpected == "" {
		return errors.New("spool: expectedSPKI must not be empty")
	}

	rec, ok := m.opts.Store.Get(printerID)
	if !ok {
		return fmt.Errorf("spool: unknown printer %q", printerID)
	}

	// Verify observed mismatch SPKI matches expectedSPKI if a paused job recorded one.
	m.mu.RLock()
	for _, j := range m.jobs {
		if j.PrinterID == printerID && j.State == StateCertMismatchPaused && j.CertMismatchSPKI != "" {
			if security.NormalizeSPKIPin(j.CertMismatchSPKI) != normExpected {
				got := j.CertMismatchSPKI
				m.mu.RUnlock()
				return fmt.Errorf("spool: expected SPKI %s does not match observed mismatch SPKI %s", normExpected, got)
			}
		}
	}
	m.mu.RUnlock()

	rec.PinnedSPKI = normExpected
	rec.Identity.TLSSPKISHA256 = normExpected
	if err := m.opts.Store.Upsert(rec); err != nil {
		return fmt.Errorf("spool: persist re-trusted SPKI: %w", err)
	}
	if m.opts.Watchdog != nil {
		m.opts.Watchdog.ClearCertMismatch(printerID)
	}

	// Resume all CertMismatchPaused jobs for this printer.
	now := time.Now().UTC()
	var resumed []Job
	m.mu.Lock()
	for _, j := range m.jobs {
		if j.PrinterID == printerID && j.State == StateCertMismatchPaused {
			j.CertMismatchSPKI = ""
			j.State = StatePreflight
			j.StatusMessage = "Certificate re-trusted — resuming print..."
			j.UpdatedAt = now
			resumed = append(resumed, j.Clone())
		}
	}
	m.mu.Unlock()

	slices.SortFunc(resumed, func(a, b Job) int {
		if c := a.CreatedAt.Compare(b.CreatedAt); c != 0 {
			return c
		}
		return cmp.Compare(a.ID, b.ID)
	})
	for _, snap := range resumed {
		_ = m.wal.Append(WALRecord{
			Timestamp:     now,
			Type:          WALEventStateChanged,
			JobID:         snap.ID,
			State:         StatePreflight,
			StatusMessage: snap.StatusMessage,
		})
		m.emit(snap)
		m.enqueueOnPrinter(printerID, snap.ID)
	}
	return nil
}

// RetryNow immediately wakes a job waiting in BackoffWait, BlockedWait, or Rebinding.
func (m *Manager) RetryNow(ctx context.Context, jobID string) error {
	if ctx != nil && ctx.Err() != nil {
		return ctx.Err()
	}
	m.mu.RLock()
	j, ok := m.jobs[jobID]
	if !ok {
		m.mu.RUnlock()
		return ErrJobNotFound
	}
	printerID := j.PrinterID
	state := j.State
	pw := m.workers[printerID]
	m.mu.RUnlock()

	if state.IsTerminal() {
		return fmt.Errorf("spool: job %s is already terminal (%s)", jobID, state)
	}
	if state == StateManualDuplexWait || state == StateNeedsUserConfirm || state == StateCertMismatchPaused {
		return fmt.Errorf("spool: job %s requires explicit user confirmation (%s)", jobID, state)
	}
	if pw != nil {
		pw.signalWake()
	} else {
		m.enqueueOnPrinter(printerID, jobID)
	}
	return nil
}

// GetJob returns a defensive copy of job id if found.
func (m *Manager) GetJob(id string) (Job, bool) {
	m.mu.RLock()
	defer m.mu.RUnlock()
	j, ok := m.jobs[id]
	if !ok {
		return Job{}, false
	}
	return j.Clone(), true
}

// ListJobs returns defensive copies of jobs for printerID (or all jobs when
// printerID == ""), sorted chronologically by CreatedAt.
func (m *Manager) ListJobs(printerID string) []Job {
	m.mu.RLock()
	out := make([]Job, 0, len(m.jobs))
	for _, j := range m.jobs {
		if printerID == "" || j.PrinterID == printerID {
			out = append(out, j.Clone())
		}
	}
	m.mu.RUnlock()

	slices.SortFunc(out, func(a, b Job) int {
		if c := a.CreatedAt.Compare(b.CreatedAt); c != 0 {
			return c
		}
		return cmp.Compare(a.ID, b.ID)
	})
	return out
}

// QueuedCount returns the count of non-terminal jobs for printerID.
func (m *Manager) QueuedCount(printerID string) int {
	m.mu.RLock()
	defer m.mu.RUnlock()
	count := 0
	for _, j := range m.jobs {
		if j.PrinterID == printerID && !j.State.IsTerminal() {
			count++
		}
	}
	return count
}

// Close shuts down all printer workers, unsubscribes from discovery Hello, and
// closes the WAL and PayloadStore cleanly. Idempotent.
func (m *Manager) Close() error {
	m.mu.Lock()
	if m.closed {
		m.mu.Unlock()
		return nil
	}
	m.closed = true
	cancels := make([]context.CancelFunc, 0, len(m.activeCancels))
	for _, fn := range m.activeCancels {
		cancels = append(cancels, fn)
	}
	unsub := m.unsubHello
	m.unsubHello = nil
	m.mu.Unlock()

	for _, fn := range cancels {
		fn()
	}
	if unsub != nil {
		unsub()
	}
	m.rootCancel()
	m.wg.Wait()

	walErr := m.wal.Close()
	psErr := m.payloads.Close()
	if walErr != nil {
		return walErr
	}
	return psErr
}

// --- ipp.JobSink implementation ---

// CreateLocalJob implements ipp.JobSink for the loopback IPP Everywhere server.
func (m *Manager) CreateLocalJob(ctx context.Context, incoming ipp.IncomingJob) (int, error) {
	if ctx != nil && ctx.Err() != nil {
		return 0, ctx.Err()
	}
	if err := validateCopies(incoming.Copies); err != nil {
		return 0, err
	}
	rec, ok := m.resolvePrinterBySlug(incoming.PrinterSlug)
	if !ok {
		return 0, fmt.Errorf("spool: unknown printer slug %q", incoming.PrinterSlug)
	}

	now := time.Now().UTC()
	m.mu.Lock()
	defer m.mu.Unlock()
	if m.closed {
		return 0, errors.New("spool: manager is closed")
	}
	m.sweepPendingLocalLocked(now)
	if m.activeJobCountLocked() >= MaxActiveJobs {
		return 0, fmt.Errorf("%w (limit %d)", ErrTooManyActiveJobs, MaxActiveJobs)
	}
	if len(m.pendingLocal) >= MaxPendingLocalJobs {
		return 0, fmt.Errorf("%w (limit %d)", ErrTooManyPendingLocalJobs, MaxPendingLocalJobs)
	}

	localNum := m.nextLocalJobNum
	m.nextLocalJobNum++
	jobID := generateJobID()
	m.pendingLocal[localNum] = &pendingLocalJob{
		jobID:       jobID,
		printerID:   rec.ID,
		slug:        incoming.PrinterSlug,
		localJobNum: localNum,
		incoming:    incoming,
		createdAt:   now,
	}
	return localNum, nil
}

// SubmitJobDocument implements ipp.JobSink for the loopback IPP Everywhere server.
func (m *Manager) SubmitJobDocument(ctx context.Context, slug string, localJobID int, docFormat string, body io.Reader) error {
	if ctx != nil && ctx.Err() != nil {
		return ctx.Err()
	}

	now := time.Now().UTC()
	m.mu.Lock()
	m.sweepPendingLocalLocked(now)
	pend, ok := m.pendingLocal[localJobID]
	if ok {
		delete(m.pendingLocal, localJobID)
	}
	closed := m.closed
	activeCount := m.activeJobCountLocked()
	m.mu.Unlock()
	if !ok {
		return ErrJobNotFound
	}
	if closed {
		return errors.New("spool: manager is closed")
	}
	if activeCount >= MaxActiveJobs {
		return fmt.Errorf("%w (limit %d)", ErrTooManyActiveJobs, MaxActiveJobs)
	}

	if docFormat == "" {
		docFormat = pend.incoming.DocumentFormat
	}
	if docFormat == "" {
		docFormat = raster.FormatPWGRaster
	}
	jobName := pend.incoming.JobName
	if jobName == "" {
		jobName = fmt.Sprintf("Print Job #%d", localJobID)
	}
	opts := incomingJobToRasterOptions(pend.incoming)
	if err := validateCopies(opts.Copies); err != nil {
		return err
	}

	if _, _, err := m.payloads.WriteJob(pend.jobID, body); err != nil {
		return err
	}

	now = time.Now().UTC()
	m.mu.Lock()
	if m.closed {
		m.mu.Unlock()
		_ = m.payloads.WipeJob(pend.jobID)
		return errors.New("spool: manager is closed")
	}
	if m.activeJobCountLocked() >= MaxActiveJobs {
		m.mu.Unlock()
		_ = m.payloads.WipeJob(pend.jobID)
		return fmt.Errorf("%w (limit %d)", ErrTooManyActiveJobs, MaxActiveJobs)
	}
	job := &Job{
		ID:            pend.jobID,
		LocalJobNum:   localJobID,
		PrinterID:     pend.printerID,
		Name:          jobName,
		InputFormat:   docFormat,
		Options:       opts,
		State:         StateSpooled,
		StatusMessage: "Spooled",
		CreatedAt:     pend.createdAt,
		UpdatedAt:     now,
	}
	m.jobs[pend.jobID] = job
	m.localToJobID[localJobID] = pend.jobID
	snap := job.Clone()
	m.mu.Unlock()

	optsCopy := opts
	if err := m.wal.Append(WALRecord{
		Timestamp:     now,
		Type:          WALEventJobCreated,
		JobID:         pend.jobID,
		LocalJobNum:   localJobID,
		PrinterID:     pend.printerID,
		JobName:       jobName,
		InputFormat:   docFormat,
		Options:       &optsCopy,
		State:         StateSpooled,
		StatusMessage: "Spooled",
	}); err != nil {
		m.mu.Lock()
		delete(m.jobs, pend.jobID)
		delete(m.localToJobID, localJobID)
		m.mu.Unlock()
		_ = m.payloads.WipeJob(pend.jobID)
		return err
	}

	m.emit(snap)
	m.notifyWatchdogQueue(pend.printerID, false)
	m.enqueueOnPrinter(pend.printerID, pend.jobID)
	return nil
}

// GetLocalJob implements ipp.JobSink.
func (m *Manager) GetLocalJob(_ context.Context, slug string, localJobID int) (*ipp.LocalJobStatus, bool) {
	m.mu.RLock()
	defer m.mu.RUnlock()

	if pend, ok := m.pendingLocal[localJobID]; ok && time.Since(pend.createdAt) < PendingLocalJobTTL {
		return &ipp.LocalJobStatus{
			JobID:        localJobID,
			PrinterSlug:  pend.slug,
			JobName:      pend.incoming.JobName,
			StateCode:    3, // pending
			StateReasons: []string{"job-data-insufficient"},
			CreatedAt:    pend.createdAt,
		}, true
	}

	jobID, ok := m.localToJobID[localJobID]
	if !ok {
		return nil, false
	}
	j, ok := m.jobs[jobID]
	if !ok {
		return nil, false
	}
	return jobToLocalIPPStatus(j, slug), true
}

// ListLocalJobs implements ipp.JobSink.
func (m *Manager) ListLocalJobs(_ context.Context, slug string, whichJobs string) ([]ipp.LocalJobStatus, error) {
	rec, ok := m.resolvePrinterBySlug(slug)
	if !ok {
		return nil, nil
	}
	which := strings.ToLower(strings.TrimSpace(whichJobs))
	if which == "" {
		which = "not-completed"
	}

	m.mu.RLock()
	var out []ipp.LocalJobStatus
	for _, j := range m.jobs {
		if j.PrinterID != rec.ID || j.LocalJobNum <= 0 {
			continue
		}
		switch which {
		case "completed":
			if !j.State.IsTerminal() {
				continue
			}
		case "not-completed":
			if j.State.IsTerminal() {
				continue
			}
		case "all":
			// include all
		}
		out = append(out, *jobToLocalIPPStatus(j, slug))
	}
	m.mu.RUnlock()

	slices.SortFunc(out, func(a, b ipp.LocalJobStatus) int {
		return cmp.Compare(a.JobID, b.JobID)
	})
	return out, nil
}

// CancelLocalJob implements ipp.JobSink.
func (m *Manager) CancelLocalJob(ctx context.Context, _ string, localJobID int) error {
	m.mu.Lock()
	if _, ok := m.pendingLocal[localJobID]; ok {
		delete(m.pendingLocal, localJobID)
		m.mu.Unlock()
		return nil
	}
	jobID, ok := m.localToJobID[localJobID]
	m.mu.Unlock()
	if !ok {
		return ErrJobNotFound
	}
	return m.Cancel(ctx, jobID)
}

func incomingJobToRasterOptions(in ipp.IncomingJob) raster.JobOptions {
	duplex := raster.DuplexSimplex
	switch strings.ToLower(strings.TrimSpace(in.Sides)) {
	case "two-sided-long-edge":
		duplex = raster.DuplexLongEdge
	case "two-sided-short-edge":
		duplex = raster.DuplexShortEdge
	case "manual-long-edge":
		duplex = raster.DuplexManualLongEdge
	case "manual-short-edge":
		duplex = raster.DuplexManualShortEdge
	}

	nup := in.NumberUp
	if nup <= 0 {
		nup = 1
	}
	copies := in.Copies
	if copies <= 0 {
		copies = 1
	}
	quality := in.PrintQuality
	if quality < 3 || quality > 5 {
		quality = 4
	}
	return raster.JobOptions{
		ColorMode:      raster.ParseColorMode(in.ColorMode),
		Duplex:         duplex,
		NUp:            nup,
		AlreadyImposed: nup <= 1, // F1: never impose when OS already imposed (number-up=1)
		Copies:         copies,
		Collate:        true,
		MediaName:      in.Media,
		Quality:        quality,
		PageRanges:     in.PageRanges,
	}
}

func jobToLocalIPPStatus(j *Job, slug string) *ipp.LocalJobStatus {
	if slug == "" {
		slug = j.PrinterID
	}
	var code int
	var reason string
	switch j.State {
	case StateSpooled, StatePreflight:
		code, reason = 3, "none" // pending
	case StateBlockedWait, StateRebinding, StateBackoffWait, StateManualDuplexWait, StateNeedsUserConfirm, StateCertMismatchPaused:
		code, reason = 4, "job-hold-until-specified" // pending-held
	case StateSubmitting, StateStreaming, StateMonitoring, StateReconciling:
		code, reason = 5, "job-printing" // processing
	case StateCanceling:
		code, reason = 5, "processing-to-stop-point"
	case StateCanceled:
		code, reason = 7, "job-canceled-by-user"
	case StateFailed:
		code, reason = 8, "aborted-by-system"
	case StateCompleted:
		code, reason = 9, "job-completed-successfully"
	default:
		code, reason = 3, "none"
	}
	return &ipp.LocalJobStatus{
		JobID:                j.LocalJobNum,
		PrinterSlug:          slug,
		JobName:              j.Name,
		StateCode:            code,
		StateReasons:         []string{reason},
		ImpressionsCompleted: j.ImpressionsCompleted,
		CreatedAt:            j.CreatedAt,
	}
}

func (m *Manager) resolvePrinterBySlug(slug string) (identity.PrinterRecord, bool) {
	if rec, ok := m.opts.Store.Get(slug); ok {
		return rec, true
	}
	for _, rec := range m.opts.Store.List() {
		if strings.EqualFold(rec.ID, slug) || (rec.OSQueueName != "" && strings.EqualFold(rec.OSQueueName, slug)) {
			return rec, true
		}
	}
	return identity.PrinterRecord{}, false
}

// --- Per-printer worker management (F10) ---

func (m *Manager) enqueueOnPrinter(printerID, jobID string) {
	m.mu.Lock()
	if m.closed {
		m.mu.Unlock()
		return
	}
	pw, exists := m.workers[printerID]
	if !exists {
		pw = newPrinterWorker(printerID)
		m.workers[printerID] = pw
		m.wg.Add(1)
		go func(w *printerWorker) {
			defer m.wg.Done()
			m.runPrinterWorker(m.rootCtx, w)
		}(pw)
	}
	m.mu.Unlock()

	pw.enqueue(jobID)
}

func (m *Manager) runPrinterWorker(ctx context.Context, pw *printerWorker) {
	for {
		jobID, ok := pw.pop()
		if !ok {
			select {
			case <-ctx.Done():
				return
			case <-pw.wakeCh:
				continue
			}
		}
		if ctx.Err() != nil {
			return
		}
		m.executeJobSafe(ctx, pw, jobID)
	}
}

func (m *Manager) executeJobSafe(ctx context.Context, pw *printerWorker, jobID string) {
	defer func() {
		if r := recover(); r != nil {
			slog.Error("spool worker recovered from job panic",
				"printer_id", pw.printerID,
				"job_id", jobID,
				"panic", fmt.Sprint(r),
				"stack", string(debug.Stack()),
			)
			m.finalizeFailed(jobID, fmt.Sprintf("Internal error while processing job: %v", r))
			_ = m.payloads.WipeJob(jobID)
		}
	}()
	m.executeJob(ctx, pw, jobID)
}

func (m *Manager) runHelloListener(ctx context.Context, ch <-chan identity.Observation) {
	for {
		select {
		case <-ctx.Done():
			return
		case obs, ok := <-ch:
			if !ok {
				return
			}
			rec, tier, amb := m.opts.Store.Match(obs)
			if amb || rec == nil || tier == 0 {
				continue
			}
			_, _ = m.opts.Store.RecordObservation(obs)

			m.mu.RLock()
			pw := m.workers[rec.ID]
			m.mu.RUnlock()
			if pw != nil {
				pw.signalWake()
			}
		}
	}
}

// --- Resilient Job State Machine Execution ---

func (m *Manager) executeJob(parentCtx context.Context, pw *printerWorker, jobID string) {
	jSnap, ok := m.GetJob(jobID)
	if !ok || jSnap.State.IsTerminal() {
		return
	}
	switch jSnap.State {
	case StateManualDuplexWait, StateNeedsUserConfirm, StateCertMismatchPaused:
		return
	case StateCanceling:
		m.finalizeCanceled(jobID, "Canceled by user")
		return
	}

	jobCtx, jobCancel := context.WithCancel(parentCtx)
	m.mu.Lock()
	if cur, exists := m.jobs[jobID]; !exists || cur.State.IsTerminal() || cur.State == StateCanceling {
		m.mu.Unlock()
		jobCancel()
		if exists && cur.State == StateCanceling {
			m.finalizeCanceled(jobID, "Canceled by user")
		}
		return
	}
	m.activeCancels[jobID] = jobCancel
	m.mu.Unlock()

	defer func() {
		jobCancel()
		m.mu.Lock()
		delete(m.activeCancels, jobID)
		delete(m.activeEndpoints, jobID)
		m.mu.Unlock()
		m.notifyWatchdogQueue(jSnap.PrinterID, false)
	}()

	m.notifyWatchdogQueue(jSnap.PrinterID, true)

	for {
		if m.isCanceledOrClosed(jobCtx, jobID) {
			if m.isJobCanceling(jobID) {
				m.finalizeCanceled(jobID, "Canceled by user")
			}
			return
		}

		cur, exists := m.GetJob(jobID)
		if !exists || cur.State.IsTerminal() {
			return
		}

		// If a remote IPP job is already bound (crash recovery or mid-stream TCP drop),
		// reconcile remote state via Get-Job-Attributes before ever re-submitting!
		if cur.RemoteJobID > 0 {
			done := m.reconcileAndMonitor(jobCtx, pw, jobID)
			if done {
				return
			}
			continue
		}

		// Step 1: Preflight (live UUID-pinned check, cert pin verify, sleep wake, blocking fault check).
		ep, rec, preflightAction := m.runPreflight(jobCtx, pw, jobID, cur.PrinterID)
		switch preflightAction {
		case preflightStop:
			return
		case preflightRetry:
			continue
		}

		if m.isCanceledOrClosed(jobCtx, jobID) {
			if m.isJobCanceling(jobID) {
				m.finalizeCanceled(jobID, "Canceled by user")
			}
			return
		}

		// Step 2: Negotiate target PDL & run raster pipeline (F1-F5 + Guided Manual Duplex).
		cur, exists = m.GetJob(jobID)
		if !exists || cur.State.IsTerminal() {
			return
		}

		payload, procRes, ippReq, docFormat, prepErr := m.prepareDocumentPayload(jobCtx, cur, rec)
		if prepErr != nil {
			if m.isCanceledOrClosed(jobCtx, jobID) {
				if m.isJobCanceling(jobID) {
					m.finalizeCanceled(jobID, "Canceled by user")
				}
				return
			}
			m.finalizeFailed(jobID, prepErr.Error())
			return
		}

		// Record total output pages in WAL.
		if procRes.PageCount > 0 {
			m.recordPageProgress(jobID, cur.ImpressionsCompleted, procRes.PageCount)
		}
		if cur.Options.Duplex.IsManual() && !cur.ManualDuplexPass1Done {
			m.mu.Lock()
			if j, exists := m.jobs[jobID]; exists {
				j.ManualDuplexRemoveLastOdd = procRes.RemoveLastOddSheet
			}
			m.mu.Unlock()
		}

		// Handle 1-page document Pass 2 in manual duplex (0 even pages -> complete immediately!).
		if cur.Options.Duplex.IsManual() && cur.ManualDuplexPass1Done && procRes.PageCount == 0 {
			security.Zeroize(payload)
			m.finalizeCompleted(jobID, cur.TotalPages, "Completed")
			return
		}

		// Step 3: Submit -> Stream -> Monitor.
		m.mu.Lock()
		m.activeEndpoints[jobID] = ep
		m.mu.Unlock()

		outcome := m.transmitAndMonitor(jobCtx, pw, jobID, rec, ep, ippReq, docFormat, payload)
		security.Zeroize(payload)

		switch outcome {
		case transmitCompleted:
			// Check whether this was Pass 1 of Guided Manual Duplex.
			if cur.Options.Duplex.IsManual() && !cur.ManualDuplexPass1Done {
				m.pauseManualDuplexPass1(jobID, cur.Options.Duplex, procRes.RemoveLastOddSheet)
				return
			}
			m.finalizeCompleted(jobID, procRes.PageCount, "Completed")
			return
		case transmitStop:
			return
		case transmitReconcile, transmitRetry:
			continue
		}
	}
}

type preflightResult int

const (
	preflightOK preflightResult = iota
	preflightRetry
	preflightStop
)

func (m *Manager) runPreflight(
	jobCtx context.Context,
	pw *printerWorker,
	jobID string,
	printerID string,
) (identity.Endpoint, identity.PrinterRecord, preflightResult) {
	m.transitionState(jobID, StatePreflight, "Verifying printer identity & readiness...", 0, "")

	rec, ok := m.opts.Store.Get(printerID)
	if !ok {
		m.finalizeFailed(jobID, "Printer record not found")
		return identity.Endpoint{}, identity.PrinterRecord{}, preflightStop
	}

	endpoints := allowedEndpointsForRecord(rec)
	var lastErr error

	for _, ep := range endpoints {
		if m.isCanceledOrClosed(jobCtx, jobID) {
			if m.isJobCanceling(jobID) {
				m.finalizeCanceled(jobID, "Canceled by user")
			}
			return identity.Endpoint{}, identity.PrinterRecord{}, preflightStop
		}

		switch ep.Transport {
		case identity.TransportIPPS, identity.TransportIPP:
			pCtx, pCancel := context.WithTimeout(jobCtx, m.opts.PreflightTimeout)
			var firstSeenSPKI string
			st, err := m.opts.IPPClient.GetPrinterAttributes(pCtx, ep, rec.Quirks, rec.PinnedSPKI, func(spki string) {
				firstSeenSPKI = spki
			})
			pCancel()

			if err != nil {
				if m.isCanceledOrClosed(jobCtx, jobID) {
					if m.isJobCanceling(jobID) {
						m.finalizeCanceled(jobID, "Canceled by user")
					}
					return identity.Endpoint{}, identity.PrinterRecord{}, preflightStop
				}
				// HARD SECURITY INVARIANT: Never downgrade IPPS -> IPP on cert pin mismatch!
				if errors.Is(err, security.ErrCertPinMismatch) {
					gotSPKI := health.ExtractCertMismatchSPKI(err)
					m.transitionState(
						jobID,
						StateCertMismatchPaused,
						"Security certificate changed — verify the fingerprint before printing",
						0,
						gotSPKI,
					)
					return identity.Endpoint{}, identity.PrinterRecord{}, preflightStop
				}
				_ = m.opts.Store.MarkEndpointFailure(printerID, ep, time.Now().UTC())
				lastErr = err
				continue
			}

			// Pre-flight UUID verification: abort immediately on DHCP IP collision (Chaos 2)
			// or unexpected printer-uuid omission (DiD #9)!
			if uuidErr := checkPreflightUUID(rec, st); uuidErr != nil {
				_ = m.opts.Store.MarkEndpointFailure(printerID, ep, time.Now().UTC())
				lastErr = uuidErr
				continue
			}

			// Endpoint verified! Persist learned metadata (first-seen SPKI, IPP 1.1 quirk, capabilities).
			now := time.Now().UTC()
			_ = m.opts.Store.MarkEndpointSuccess(printerID, ep, now)
			rec = m.persistPreflightLearnings(printerID, ep, st, firstSeenSPKI)

			// Check for blocking printer faults (media-empty, media-jam, door-open, stopped).
			blocking, _, _, summary := health.ParseStateReasons(st.StateReasons)
			if len(blocking) > 0 || st.State == 5 {
				if summary == "" {
					if st.StateMessage != "" {
						summary = st.StateMessage
					} else {
						summary = "Printer requires attention — waiting for issue to clear"
					}
				}
				m.transitionState(jobID, StateBlockedWait, summary, 0, "")
				if m.opts.Watchdog != nil {
					go func(pid string) {
						wCtx, wCancel := context.WithTimeout(m.rootCtx, 4*time.Second)
						defer wCancel()
						_, _ = m.opts.Watchdog.ProbeNow(wCtx, pid)
					}(printerID)
				}
				if !m.waitInterruptible(jobCtx, pw, m.opts.BlockedPollInterval) {
					if m.isJobCanceling(jobID) {
						m.finalizeCanceled(jobID, "Canceled by user")
					}
					return identity.Endpoint{}, identity.PrinterRecord{}, preflightStop
				}
				return identity.Endpoint{}, identity.PrinterRecord{}, preflightRetry
			}

			return ep, rec, preflightOK

		case identity.TransportRAW9100, identity.TransportLPR515:
			port := ep.Port
			if port == 0 {
				port = ep.Transport.DefaultPort()
			}
			dialCtx, dialCancel := context.WithTimeout(jobCtx, minDur(m.opts.PreflightTimeout, 6*time.Second))
			dialFn := security.SafeDialContext(m.opts.AllowLoopbackForTests, m.opts.ExtraAllowedPorts...)
			conn, err := dialFn(dialCtx, "tcp", net.JoinHostPort(ep.Host, strconv.Itoa(int(port))))
			dialCancel()
			if err != nil {
				if m.isCanceledOrClosed(jobCtx, jobID) {
					if m.isJobCanceling(jobID) {
						m.finalizeCanceled(jobID, "Canceled by user")
					}
					return identity.Endpoint{}, identity.PrinterRecord{}, preflightStop
				}
				_ = m.opts.Store.MarkEndpointFailure(printerID, ep, time.Now().UTC())
				lastErr = err
				continue
			}
			_ = conn.Close()
			_ = m.opts.Store.MarkEndpointSuccess(printerID, ep, time.Now().UTC())
			if refreshed, found := m.opts.Store.Get(printerID); found {
				rec = refreshed
			}
			return ep, rec, preflightOK
		}
	}

	// All known endpoints failed or collided -> Rebinding via Identity Graph!
	msg := "Printer unreachable — searching network to rebind..."
	if errors.Is(lastErr, transport.ErrPrinterUUIDMismatch) {
		msg = "Different printer answered at old IP — locating paired printer..."
	}
	m.transitionState(jobID, StateRebinding, msg, 0, "")

	if m.opts.Discovery != nil && !m.isCanceledOrClosed(jobCtx, jobID) {
		relocCtx, relocCancel := context.WithTimeout(jobCtx, m.opts.RelocateTimeout)
		obsList, relocErr := m.opts.Discovery.Relocate(relocCtx, rec)
		relocCancel()
		if relocErr == nil && len(obsList) > 0 {
			updated := false
			for _, obs := range obsList {
				res, recErr := m.opts.Store.RecordObservation(obs)
				if recErr == nil && res.Record != nil && res.Record.ID == rec.ID {
					// If this newly observed endpoint differs from the failing ones (or was updated), retry immediately!
					updated = true
				}
			}
			if updated {
				// Avoid hot-spinning if the relocated observation is the exact same failing endpoint.
				if m.hasFreshUntriedEndpoint(rec, printerID) {
					return identity.Endpoint{}, identity.PrinterRecord{}, preflightRetry
				}
			}
		}
	}

	// BackoffWait with +/-20% jitter + instant wakeup on passive Hello or RetryNow.
	retryNum := m.incrementRetry(jobID)
	backoff := m.computeBackoff(retryNum)
	m.transitionState(
		jobID,
		StateBackoffWait,
		fmt.Sprintf("Waiting for printer to come online (retry %d)...", retryNum),
		retryNum,
		"",
	)
	if !m.waitInterruptible(jobCtx, pw, backoff) {
		if m.isJobCanceling(jobID) {
			m.finalizeCanceled(jobID, "Canceled by user")
		}
		return identity.Endpoint{}, identity.PrinterRecord{}, preflightStop
	}
	return identity.Endpoint{}, identity.PrinterRecord{}, preflightRetry
}

func (m *Manager) hasFreshUntriedEndpoint(before identity.PrinterRecord, printerID string) bool {
	after, ok := m.opts.Store.Get(printerID)
	if !ok {
		return false
	}
	oldURIs := make(map[string]struct{}, len(before.Endpoints))
	for _, ep := range before.Endpoints {
		oldURIs[ep.URI()] = struct{}{}
	}
	pinned := strings.TrimSpace(after.PinnedSPKI) != ""
	for _, ep := range after.Endpoints {
		if pinned && ep.Transport != identity.TransportIPPS {
			continue
		}
		if _, existed := oldURIs[ep.URI()]; !existed && ep.FailureCount == 0 {
			return true
		}
	}
	return false
}

func (m *Manager) persistPreflightLearnings(
	printerID string,
	ep identity.Endpoint,
	st *ipp.PrinterStatus,
	firstSeenSPKI string,
) identity.PrinterRecord {
	rec, ok := m.opts.Store.Get(printerID)
	if !ok {
		return identity.PrinterRecord{}
	}
	dirty := false
	if ep.Transport == identity.TransportIPPS && rec.PinnedSPKI == "" {
		spki := firstSeenSPKI
		if spki == "" {
			spki = st.ObservedSPKI
		}
		if spki != "" {
			rec.PinnedSPKI = spki
			rec.Identity.TLSSPKISHA256 = spki
			dirty = true
		}
	}
	if st.IPPVersion == goipp.MakeVersion(1, 1) && !rec.Quirks.ForceIPP11 {
		rec.Quirks.ForceIPP11 = true
		dirty = true
	}
	if len(st.Capabilities.DocumentFormats) > 0 {
		// Preserve cached SupportsCreateJob=false if already learned via 0x0501.
		prevNoCreate := rec.Quirks.DisableCreateJob || (rec.Capabilities.SupportsCreateJob != nil && !*rec.Capabilities.SupportsCreateJob)
		rec.Capabilities = st.Capabilities
		if prevNoCreate {
			f := false
			rec.Capabilities.SupportsCreateJob = &f
		}
		dirty = true
	}
	if rec.Identity.UUID == "" && st.PrinterUUID != "" {
		rec.Identity.UUID = identity.NormalizeUUID(st.PrinterUUID)
		dirty = true
	}
	if dirty {
		_ = m.opts.Store.Upsert(rec)
	}
	return rec
}

func (m *Manager) prepareDocumentPayload(
	jobCtx context.Context,
	job Job,
	rec identity.PrinterRecord,
) ([]byte, raster.ProcessResult, ipp.JobRequest, string, error) {
	targetFmt, passthrough, err := transport.NegotiateFormat(rec.Capabilities, rec.Quirks, job.InputFormat)
	if err != nil {
		return nil, raster.ProcessResult{}, ipp.JobRequest{}, "", err
	}

	opts := job.Options
	opts.OutputFormat = targetFmt
	opts.SupportsBlack1 = supportsBlack1(rec.Capabilities)
	opts.HardwareDuplex = rec.Capabilities.NativeDuplex
	if opts.HardwareCopiesMax <= 0 {
		if rec.Capabilities.MaxCopies > 0 {
			opts.HardwareCopiesMax = rec.Capabilities.MaxCopies
		} else {
			opts.HardwareCopiesMax = 1
		}
	}
	if opts.SheetBack == "" {
		sb := rec.Quirks.SheetBackOverride
		if sb == "" {
			sb = rec.Capabilities.SheetBack
		}
		opts.SheetBack = raster.ParseSheetBack(sb)
	}
	if opts.Duplex.IsManual() {
		if job.ManualDuplexPass1Done {
			opts.ManualDuplexPass = 2
		} else {
			opts.ManualDuplexPass = 1
		}
	}
	if opts.MediaName == "" && rec.Capabilities.MediaDefault != "" {
		opts.MediaName = rec.Capabilities.MediaDefault
	}
	if opts.Quality < 3 || opts.Quality > 5 {
		opts.Quality = 4
	}

	var buf bytes.Buffer
	if passthrough && !opts.Duplex.IsManual() && opts.NUp <= 1 && opts.PageRanges == "" &&
		(opts.ColorMode == "" || opts.ColorMode == raster.ColorModeAuto || opts.ColorMode == raster.ColorModeColor) {
		if _, decErr := m.payloads.DecryptJob(job.ID, &buf); decErr != nil {
			return nil, raster.ProcessResult{}, ipp.JobRequest{}, "", fmt.Errorf("decrypt spool payload: %w", decErr)
		}
		copies := opts.Copies
		if copies <= 0 {
			copies = 1
		}
		sides := string(opts.Duplex)
		if sides == "" {
			sides = string(raster.DuplexSimplex)
		}
		colorMode := string(opts.ColorMode)
		if colorMode == "" {
			colorMode = "auto"
		}
		req := ipp.JobRequest{
			JobName:            job.Name,
			RequestingUserName: "OpenPrinterDriver",
			DocumentFormat:     targetFmt,
			ColorMode:          colorMode,
			Sides:              sides,
			Copies:             copies,
			NumberUp:           1, // F1 invariant
			Media:              raster.LookupMedia(opts.MediaName).PWGName,
			PrintQuality:       opts.Quality,
		}
		res := raster.ProcessResult{
			OutputFormat:        targetFmt,
			DownstreamNUp:       1,
			DownstreamCopies:    copies,
			DownstreamColorMode: colorMode,
			DownstreamSides:     sides,
		}
		return buf.Bytes(), res, req, targetFmt, nil
	}

	decReader, err := m.payloads.OpenJobReader(job.ID)
	if err != nil {
		return nil, raster.ProcessResult{}, ipp.JobRequest{}, "", fmt.Errorf("open encrypted spool: %w", err)
	}
	defer decReader.Close()

	procRes, err := raster.Process(jobCtx, decReader, job.InputFormat, opts, &buf)
	if err != nil {
		return nil, raster.ProcessResult{}, ipp.JobRequest{}, "", fmt.Errorf("raster pipeline: %w", err)
	}

	req := ipp.JobRequest{
		JobName:            job.Name,
		RequestingUserName: "OpenPrinterDriver",
		DocumentFormat:     procRes.OutputFormat,
		ColorMode:          procRes.DownstreamColorMode,
		Sides:              procRes.DownstreamSides,
		Copies:             procRes.DownstreamCopies,
		NumberUp:           procRes.DownstreamNUp, // Always 1 (F1)
		Media:              raster.LookupMedia(opts.MediaName).PWGName,
		PrintQuality:       opts.Quality,
	}
	return buf.Bytes(), procRes, req, procRes.OutputFormat, nil
}

type transmitOutcome int

const (
	transmitCompleted transmitOutcome = iota
	transmitReconcile
	transmitRetry
	transmitStop
)

func (m *Manager) transmitAndMonitor(
	jobCtx context.Context,
	pw *printerWorker,
	jobID string,
	rec identity.PrinterRecord,
	ep identity.Endpoint,
	ippReq ipp.JobRequest,
	docFormat string,
	payload []byte,
) transmitOutcome {
	// Defense-in-depth CSO-01 guard: never transmit over plaintext when IPPS pin is set.
	if strings.TrimSpace(rec.PinnedSPKI) != "" && ep.Transport != identity.TransportIPPS {
		m.finalizeFailed(jobID, "Refused non-IPPS transmission for TLS-pinned printer")
		return transmitStop
	}

	switch ep.Transport {
	case identity.TransportIPPS, identity.TransportIPP:
		return m.transmitIPP(jobCtx, pw, jobID, rec, ep, ippReq, docFormat, payload)

	case identity.TransportRAW9100:
		m.transitionState(jobID, StateStreaming, "Streaming document over RAW 9100...", 0, "")
		_, err := m.opts.Sender.Send(jobCtx, transport.SendRequest{
			Printer:           rec,
			Endpoint:          ep,
			Job:               ippReq,
			DocumentFormat:    docFormat,
			Body:              bytes.NewReader(payload),
			ContentLength:     int64(len(payload)),
			SkipPreflightUUID: true,
		})
		if err != nil {
			if m.isCanceledOrClosed(jobCtx, jobID) {
				if m.isJobCanceling(jobID) {
					m.finalizeCanceled(jobID, "Canceled by user")
				}
				return transmitStop
			}
			// RAW 9100 has no remote job ID or completion status query -> ask user before retrying!
			m.transitionState(
				jobID,
				StateNeedsUserConfirm,
				"Connection dropped during RAW 9100 print — check printer output and confirm to retry",
				0,
				"",
			)
			return transmitStop
		}
		return transmitCompleted

	case identity.TransportLPR515:
		m.transitionState(jobID, StateStreaming, "Streaming document over LPR 515...", 0, "")
		_, err := m.opts.Sender.Send(jobCtx, transport.SendRequest{
			Printer:           rec,
			Endpoint:          ep,
			Job:               ippReq,
			DocumentFormat:    docFormat,
			Body:              bytes.NewReader(payload),
			ContentLength:     int64(len(payload)),
			SkipPreflightUUID: true,
		})
		if err != nil {
			if m.isCanceledOrClosed(jobCtx, jobID) {
				if m.isJobCanceling(jobID) {
					m.finalizeCanceled(jobID, "Canceled by user")
				}
				return transmitStop
			}
			_ = m.opts.Store.MarkEndpointFailure(rec.ID, ep, time.Now().UTC())
			retryNum := m.incrementRetry(jobID)
			m.transitionState(jobID, StateBackoffWait, fmt.Sprintf("LPR delivery error (%v) — retrying...", err), retryNum, "")
			if !m.waitInterruptible(jobCtx, pw, m.computeBackoff(retryNum)) {
				if m.isJobCanceling(jobID) {
					m.finalizeCanceled(jobID, "Canceled by user")
				}
				return transmitStop
			}
			return transmitRetry
		}
		return transmitCompleted

	default:
		m.finalizeFailed(jobID, fmt.Sprintf("unsupported endpoint transport %q", ep.Transport))
		return transmitStop
	}
}

func (m *Manager) transmitIPP(
	jobCtx context.Context,
	pw *printerWorker,
	jobID string,
	rec identity.PrinterRecord,
	ep identity.Endpoint,
	ippReq ipp.JobRequest,
	docFormat string,
	payload []byte,
) transmitOutcome {
	canCreateJob := !rec.Quirks.DisableCreateJob &&
		(rec.Capabilities.SupportsCreateJob == nil || *rec.Capabilities.SupportsCreateJob)

	var remoteJobID int

	if canCreateJob {
		m.transitionState(jobID, StateSubmitting, "Creating remote print job...", 0, "")
		id, err := m.opts.IPPClient.CreateJob(jobCtx, ep, rec.Quirks, rec.PinnedSPKI, ippReq)
		if err == nil {
			remoteJobID = id
			// Check if canceled right as Create-Job returned!
			if m.isCanceledOrClosed(jobCtx, jobID) {
				if m.isJobCanceling(jobID) {
					m.sendRemoteCancel(rec.ID, remoteJobID, ep, true)
					m.finalizeCanceled(jobID, "Canceled by user")
				}
				return transmitStop
			}

			// WAL checkpoint RemoteJobID BEFORE streaming a single page byte!
			m.bindRemoteJobID(jobID, remoteJobID)

			m.transitionState(jobID, StateStreaming, "Streaming document to printer...", 0, "")
			sendErr := m.opts.IPPClient.SendDocument(
				jobCtx,
				ep,
				rec.Quirks,
				rec.PinnedSPKI,
				remoteJobID,
				docFormat,
				bytes.NewReader(payload),
				int64(len(payload)),
			)
			if sendErr != nil {
				if m.isCanceledOrClosed(jobCtx, jobID) {
					if m.isJobCanceling(jobID) {
						m.sendRemoteCancel(rec.ID, remoteJobID, ep, true)
						m.finalizeCanceled(jobID, "Canceled by user")
					}
					return transmitStop
				}
				if errors.Is(sendErr, security.ErrCertPinMismatch) {
					m.transitionState(
						jobID,
						StateCertMismatchPaused,
						"Security certificate changed — verify the fingerprint before printing",
						0,
						health.ExtractCertMismatchSPKI(sendErr),
					)
					return transmitStop
				}
				// Mid-stream TCP drop after Create-Job -> Reconcile via Get-Job-Attributes (Chaos 5)!
				return transmitReconcile
			}
		} else if errors.Is(err, ipp.ErrCreateJobUnsupported) {
			// Cache 0x0501 quirk and fall back seamlessly to single-call Print-Job (Chaos 4).
			m.cacheCreateJobUnsupported(rec.ID)
			if refreshed, ok := m.opts.Store.Get(rec.ID); ok {
				rec = refreshed
			}
		} else {
			if m.isCanceledOrClosed(jobCtx, jobID) {
				if m.isJobCanceling(jobID) {
					m.finalizeCanceled(jobID, "Canceled by user")
				}
				return transmitStop
			}
			if errors.Is(err, security.ErrCertPinMismatch) {
				m.transitionState(
					jobID,
					StateCertMismatchPaused,
					"Security certificate changed — verify the fingerprint before printing",
					0,
					health.ExtractCertMismatchSPKI(err),
				)
				return transmitStop
			}
			_ = m.opts.Store.MarkEndpointFailure(rec.ID, ep, time.Now().UTC())
			retryNum := m.incrementRetry(jobID)
			m.transitionState(jobID, StateBackoffWait, fmt.Sprintf("Create-Job failed (%v) — retrying...", err), retryNum, "")
			if !m.waitInterruptible(jobCtx, pw, m.computeBackoff(retryNum)) {
				if m.isJobCanceling(jobID) {
					m.finalizeCanceled(jobID, "Canceled by user")
				}
				return transmitStop
			}
			return transmitRetry
		}
	}

	// Single-call Print-Job fallback when Create-Job is unsupported.
	if remoteJobID == 0 {
		m.transitionState(jobID, StateStreaming, "Streaming document via Print-Job...", 0, "")
		id, err := m.opts.IPPClient.PrintJob(
			jobCtx,
			ep,
			rec.Quirks,
			rec.PinnedSPKI,
			ippReq,
			docFormat,
			bytes.NewReader(payload),
			int64(len(payload)),
		)
		if err != nil {
			if m.isCanceledOrClosed(jobCtx, jobID) {
				if m.isJobCanceling(jobID) {
					m.finalizeCanceled(jobID, "Canceled by user")
				}
				return transmitStop
			}
			if errors.Is(err, security.ErrCertPinMismatch) {
				m.transitionState(
					jobID,
					StateCertMismatchPaused,
					"Security certificate changed — verify the fingerprint before printing",
					0,
					health.ExtractCertMismatchSPKI(err),
				)
				return transmitStop
			}
			_ = m.opts.Store.MarkEndpointFailure(rec.ID, ep, time.Now().UTC())
			retryNum := m.incrementRetry(jobID)
			m.transitionState(jobID, StateBackoffWait, fmt.Sprintf("Print-Job failed (%v) — retrying...", err), retryNum, "")
			if !m.waitInterruptible(jobCtx, pw, m.computeBackoff(retryNum)) {
				if m.isJobCanceling(jobID) {
					m.finalizeCanceled(jobID, "Canceled by user")
				}
				return transmitStop
			}
			return transmitRetry
		}
		if id > 0 {
			remoteJobID = id
			m.bindRemoteJobID(jobID, remoteJobID)
		}
	}

	if remoteJobID <= 0 {
		return transmitCompleted
	}

	return m.monitorRemoteJob(jobCtx, pw, jobID, rec, ep, remoteJobID)
}

func (m *Manager) monitorRemoteJob(
	jobCtx context.Context,
	pw *printerWorker,
	jobID string,
	rec identity.PrinterRecord,
	ep identity.Endpoint,
	remoteJobID int,
) transmitOutcome {
	m.transitionState(jobID, StateMonitoring, "Printing — waiting for completion...", 0, "")

	for {
		if m.isCanceledOrClosed(jobCtx, jobID) {
			if m.isJobCanceling(jobID) {
				m.sendRemoteCancel(rec.ID, remoteJobID, ep, true)
				m.finalizeCanceled(jobID, "Canceled by user")
			}
			return transmitStop
		}

		qCtx, qCancel := context.WithTimeout(jobCtx, minDur(m.opts.PreflightTimeout, 8*time.Second))
		js, err := m.opts.IPPClient.GetJobAttributes(qCtx, ep, rec.Quirks, rec.PinnedSPKI, remoteJobID)
		qCancel()

		if err != nil {
			if m.isCanceledOrClosed(jobCtx, jobID) {
				if m.isJobCanceling(jobID) {
					m.sendRemoteCancel(rec.ID, remoteJobID, ep, true)
					m.finalizeCanceled(jobID, "Canceled by user")
				}
				return transmitStop
			}
			var stErr *ipp.StatusError
			if errors.As(err, &stErr) && stErr.Status == goipp.StatusErrorNotFound {
				// Some consumer printers purge finished job history immediately after completion.
				return transmitCompleted
			}
			if errors.Is(err, security.ErrCertPinMismatch) {
				m.transitionState(
					jobID,
					StateCertMismatchPaused,
					"Security certificate changed — verify the fingerprint before printing",
					0,
					health.ExtractCertMismatchSPKI(err),
				)
				return transmitStop
			}
			return transmitReconcile
		}

		if js.ImpressionsCompleted > 0 {
			m.recordPageProgress(jobID, js.ImpressionsCompleted, 0)
		}

		switch js.StateCode {
		case 9: // completed
			return transmitCompleted
		case 7, 8: // canceled or aborted on printer
			if m.isJobCanceling(jobID) {
				m.finalizeCanceled(jobID, "Canceled by user")
				return transmitStop
			}
			m.bindRemoteJobID(jobID, 0)
			retryNum := m.incrementRetry(jobID)
			m.transitionState(jobID, StateBackoffWait, fmt.Sprintf("Printer reported job %s — retrying...", js.State), retryNum, "")
			if !m.waitInterruptible(jobCtx, pw, m.computeBackoff(retryNum)) {
				if m.isJobCanceling(jobID) {
					m.finalizeCanceled(jobID, "Canceled by user")
				}
				return transmitStop
			}
			return transmitRetry
		default: // 3=pending, 4=pending-held, 5=processing, 6=processing-stopped
			if !m.waitInterruptible(jobCtx, pw, m.opts.MonitorPollInterval) {
				if m.isJobCanceling(jobID) {
					m.sendRemoteCancel(rec.ID, remoteJobID, ep, true)
					m.finalizeCanceled(jobID, "Canceled by user")
				}
				return transmitStop
			}
		}
	}
}

// reconcileAndMonitor executes Chaos 5 mid-stream TCP drop reconciliation:
// rebinds if needed, queries Get-Job-Attributes(RemoteJobID), finishes with zero
// duplicate on completed, monitors on processing, or retries cleanly on aborted.
// Returns true if executeJob should stop (completed, canceled, or parked).
func (m *Manager) reconcileAndMonitor(jobCtx context.Context, pw *printerWorker, jobID string) bool {
	cur, ok := m.GetJob(jobID)
	if !ok || cur.State.IsTerminal() {
		return true
	}
	remoteJobID := cur.RemoteJobID
	if remoteJobID <= 0 {
		return false
	}

	m.transitionState(jobID, StateReconciling, "Reconnecting & checking printer progress...", 0, "")

	// Re-verify / rebind a UUID-matched endpoint first.
	ep, rec, action := m.locateEndpointForReconcile(jobCtx, pw, jobID, cur.PrinterID)
	switch action {
	case preflightStop:
		return true
	case preflightRetry:
		return false
	}

	m.mu.Lock()
	m.activeEndpoints[jobID] = ep
	m.mu.Unlock()

	qCtx, qCancel := context.WithTimeout(jobCtx, minDur(m.opts.PreflightTimeout, 8*time.Second))
	js, err := m.opts.IPPClient.GetJobAttributes(qCtx, ep, rec.Quirks, rec.PinnedSPKI, remoteJobID)
	qCancel()

	if err != nil {
		if m.isCanceledOrClosed(jobCtx, jobID) {
			if m.isJobCanceling(jobID) {
				m.sendRemoteCancel(rec.ID, remoteJobID, ep, true)
				m.finalizeCanceled(jobID, "Canceled by user")
			}
			return true
		}
		if errors.Is(err, security.ErrCertPinMismatch) {
			m.transitionState(
				jobID,
				StateCertMismatchPaused,
				"Security certificate changed — verify the fingerprint before printing",
				0,
				health.ExtractCertMismatchSPKI(err),
			)
			return true
		}
		var stErr *ipp.StatusError
		if errors.As(err, &stErr) && stErr.Status == goipp.StatusErrorNotFound {
			// Remote job does not exist anymore -> safe to clear RemoteJobID and retry.
			m.bindRemoteJobID(jobID, 0)
			m.incrementRetry(jobID)
			return false
		}
		// Transient network error while querying job attributes -> backoff and retry reconciliation!
		retryNum := m.incrementRetry(jobID)
		m.transitionState(jobID, StateBackoffWait, "Waiting to reconcile job status...", retryNum, "")
		if !m.waitInterruptible(jobCtx, pw, m.computeBackoff(retryNum)) {
			if m.isJobCanceling(jobID) {
				m.finalizeCanceled(jobID, "Canceled by user")
			}
			return true
		}
		return false
	}

	if js.ImpressionsCompleted > 0 {
		m.recordPageProgress(jobID, js.ImpressionsCompleted, 0)
	}

	switch js.StateCode {
	case 9: // completed -> ZERO duplicate print!
		if cur.Options.Duplex.IsManual() && !cur.ManualDuplexPass1Done {
			m.pauseManualDuplexPass1(jobID, cur.Options.Duplex, cur.ManualDuplexRemoveLastOdd)
			return true
		}
		impr := js.ImpressionsCompleted
		if impr <= 0 {
			impr = cur.TotalPages
		}
		m.finalizeCompleted(jobID, impr, "Completed (verified after reconnect)")
		return true

	case 3, 4, 5, 6: // pending / processing -> keep monitoring!
		outcome := m.monitorRemoteJob(jobCtx, pw, jobID, rec, ep, remoteJobID)
		switch outcome {
		case transmitCompleted:
			if cur.Options.Duplex.IsManual() && !cur.ManualDuplexPass1Done {
				m.pauseManualDuplexPass1(jobID, cur.Options.Duplex, cur.ManualDuplexRemoveLastOdd)
				return true
			}
			m.finalizeCompleted(jobID, cur.TotalPages, "Completed")
			return true
		case transmitStop:
			return true
		default:
			return false
		}

	case 7, 8: // canceled or aborted -> clean retry (or user confirm if partial duplex ambiguity).
		if cur.Options.Duplex.IsHardware() && js.ImpressionsCompleted > 0 && cur.TotalPages > 0 && js.ImpressionsCompleted < cur.TotalPages {
			m.bindRemoteJobID(jobID, 0)
			m.transitionState(
				jobID,
				StateNeedsUserConfirm,
				fmt.Sprintf("Duplex print aborted after %d pages — check output and confirm to retry", js.ImpressionsCompleted),
				0,
				"",
			)
			return true
		}
		m.bindRemoteJobID(jobID, 0)
		m.incrementRetry(jobID)
		return false

	default:
		m.bindRemoteJobID(jobID, 0)
		m.incrementRetry(jobID)
		return false
	}
}

func (m *Manager) locateEndpointForReconcile(
	jobCtx context.Context,
	pw *printerWorker,
	jobID string,
	printerID string,
) (identity.Endpoint, identity.PrinterRecord, preflightResult) {
	rec, ok := m.opts.Store.Get(printerID)
	if !ok {
		m.finalizeFailed(jobID, "Printer record not found")
		return identity.Endpoint{}, identity.PrinterRecord{}, preflightStop
	}

	for _, ep := range allowedEndpointsForRecord(rec) {
		if ep.Transport != identity.TransportIPPS && ep.Transport != identity.TransportIPP {
			continue
		}
		pCtx, pCancel := context.WithTimeout(jobCtx, minDur(m.opts.PreflightTimeout, 8*time.Second))
		st, err := m.opts.IPPClient.GetPrinterAttributes(pCtx, ep, rec.Quirks, rec.PinnedSPKI, nil)
		pCancel()
		if err != nil {
			if m.isCanceledOrClosed(jobCtx, jobID) {
				if m.isJobCanceling(jobID) {
					m.finalizeCanceled(jobID, "Canceled by user")
				}
				return identity.Endpoint{}, identity.PrinterRecord{}, preflightStop
			}
			if errors.Is(err, security.ErrCertPinMismatch) {
				m.transitionState(
					jobID,
					StateCertMismatchPaused,
					"Security certificate changed — verify the fingerprint before printing",
					0,
					health.ExtractCertMismatchSPKI(err),
				)
				return identity.Endpoint{}, identity.PrinterRecord{}, preflightStop
			}
			_ = m.opts.Store.MarkEndpointFailure(printerID, ep, time.Now().UTC())
			continue
		}
		if checkPreflightUUID(rec, st) != nil {
			_ = m.opts.Store.MarkEndpointFailure(printerID, ep, time.Now().UTC())
			continue
		}
		_ = m.opts.Store.MarkEndpointSuccess(printerID, ep, time.Now().UTC())
		rec = m.persistPreflightLearnings(printerID, ep, st, "")
		return ep, rec, preflightOK
	}

	// Attempt Identity Graph relocation before backing off.
	if m.opts.Discovery != nil && !m.isCanceledOrClosed(jobCtx, jobID) {
		relocCtx, relocCancel := context.WithTimeout(jobCtx, m.opts.RelocateTimeout)
		obsList, relocErr := m.opts.Discovery.Relocate(relocCtx, rec)
		relocCancel()
		if relocErr == nil && len(obsList) > 0 {
			for _, obs := range obsList {
				_, _ = m.opts.Store.RecordObservation(obs)
			}
			if m.hasFreshUntriedEndpoint(rec, printerID) {
				return identity.Endpoint{}, identity.PrinterRecord{}, preflightRetry
			}
		}
	}

	retryNum := m.incrementRetry(jobID)
	m.transitionState(jobID, StateBackoffWait, "Reconnecting to check print status...", retryNum, "")
	if !m.waitInterruptible(jobCtx, pw, m.computeBackoff(retryNum)) {
		if m.isJobCanceling(jobID) {
			m.finalizeCanceled(jobID, "Canceled by user")
		}
		return identity.Endpoint{}, identity.PrinterRecord{}, preflightStop
	}
	return identity.Endpoint{}, identity.PrinterRecord{}, preflightRetry
}

// --- WAL & state helpers ---

func (m *Manager) transitionState(jobID string, state JobState, msg string, retryCount int, certSPKI string) {
	now := time.Now().UTC()
	m.mu.Lock()
	j, ok := m.jobs[jobID]
	if !ok || j.State.IsTerminal() {
		m.mu.Unlock()
		return
	}
	if _, fin := m.finalizing[jobID]; fin {
		m.mu.Unlock()
		return
	}
	if j.State == StateCanceling && state != StateCanceled && state != StateCanceling {
		m.mu.Unlock()
		return
	}
	j.State = state
	j.StatusMessage = msg
	if retryCount > 0 {
		j.RetryCount = retryCount
	}
	j.CertMismatchSPKI = certSPKI
	j.UpdatedAt = now
	snap := j.Clone()
	m.mu.Unlock()

	_ = m.wal.Append(WALRecord{
		Timestamp:        now,
		Type:             WALEventStateChanged,
		JobID:            jobID,
		State:            state,
		RetryCount:       snap.RetryCount,
		StatusMessage:    msg,
		CertMismatchSPKI: certSPKI,
	})
	m.emit(snap)
}

func (m *Manager) bindRemoteJobID(jobID string, remoteJobID int) {
	now := time.Now().UTC()
	m.mu.Lock()
	j, ok := m.jobs[jobID]
	if !ok {
		m.mu.Unlock()
		return
	}
	j.RemoteJobID = remoteJobID
	j.UpdatedAt = now
	snap := j.Clone()
	m.mu.Unlock()

	_ = m.wal.Append(WALRecord{
		Timestamp:   now,
		Type:        WALEventRemoteJobBound,
		JobID:       jobID,
		RemoteJobID: remoteJobID,
	})
	m.emit(snap)
}

func (m *Manager) recordPageProgress(jobID string, impressions, totalPages int) {
	now := time.Now().UTC()
	m.mu.Lock()
	j, ok := m.jobs[jobID]
	if !ok {
		m.mu.Unlock()
		return
	}
	if impressions >= 0 {
		j.ImpressionsCompleted = impressions
	}
	if totalPages > 0 {
		j.TotalPages = totalPages
	}
	j.UpdatedAt = now
	snap := j.Clone()
	m.mu.Unlock()

	_ = m.wal.Append(WALRecord{
		Timestamp:   now,
		Type:        WALEventPageProgress,
		JobID:       jobID,
		Impressions: snap.ImpressionsCompleted,
		TotalPages:  snap.TotalPages,
	})
	m.emit(snap)
}

func (m *Manager) pauseManualDuplexPass1(jobID string, mode raster.DuplexMode, removeLastOdd bool) {
	edge := "long edge"
	if mode.IsShortEdge() {
		edge = "short edge"
	}
	msg := fmt.Sprintf("Pass 1 complete — flip the printed stack along the %s, reinsert it in the tray, and click Continue Pass 2", edge)
	if removeLastOdd {
		msg = fmt.Sprintf("Pass 1 complete — set aside the last single-sided sheet, flip the remaining stack along the %s, reinsert it, and click Continue Pass 2", edge)
	}

	now := time.Now().UTC()
	m.mu.Lock()
	j, ok := m.jobs[jobID]
	if !ok || j.State.IsTerminal() {
		m.mu.Unlock()
		return
	}
	if _, fin := m.finalizing[jobID]; fin {
		m.mu.Unlock()
		return
	}
	j.ManualDuplexPass1Done = true
	j.ManualDuplexRemoveLastOdd = removeLastOdd
	j.RemoteJobID = 0
	j.State = StateManualDuplexWait
	j.StatusMessage = msg
	j.UpdatedAt = now
	snap := j.Clone()
	m.mu.Unlock()

	_ = m.wal.Append(WALRecord{
		Timestamp:     now,
		Type:          WALEventManualDuplexPass1Done,
		JobID:         jobID,
		State:         StateManualDuplexWait,
		RemoveLastOdd: removeLastOdd,
		StatusMessage: msg,
	})
	m.emit(snap)
}

func (m *Manager) finalizeCompleted(jobID string, impressions int, msg string) {
	m.finalizeTerminal(jobID, StateCompleted, impressions, msg)
}

func (m *Manager) finalizeCanceled(jobID string, msg string) {
	m.finalizeTerminal(jobID, StateCanceled, -1, msg)
}

func (m *Manager) finalizeFailed(jobID string, msg string) {
	m.finalizeTerminal(jobID, StateFailed, -1, msg)
}

func (m *Manager) finalizeTerminal(jobID string, state JobState, impressions int, msg string) {
	now := time.Now().UTC()
	m.mu.Lock()
	j, ok := m.jobs[jobID]
	if !ok {
		m.mu.Unlock()
		_ = m.payloads.WipeJob(jobID)
		return
	}
	if j.State.IsTerminal() {
		m.mu.Unlock()
		_ = m.payloads.WipeJob(jobID)
		return
	}
	if _, fin := m.finalizing[jobID]; fin {
		m.mu.Unlock()
		return
	}
	m.finalizing[jobID] = struct{}{}
	impr := j.ImpressionsCompleted
	if impressions > 0 {
		impr = impressions
	}
	totalPages := j.TotalPages
	printerID := j.PrinterID
	m.mu.Unlock()

	// Persist terminal WAL record and perform cryptographic erasure BEFORE
	// exposing the terminal state to callers (GetJob/ListJobs/emit) so no
	// observer can ever see a completed/canceled/failed job with lingering
	// .enc/.key files on disk (F7/F10).
	_ = m.wal.Append(WALRecord{
		Timestamp:     now,
		Type:          WALEventJobFinalized,
		JobID:         jobID,
		State:         state,
		Impressions:   impr,
		TotalPages:    totalPages,
		StatusMessage: msg,
	})

	// Cryptographic erasure: zeroize RAM DEK + remove .key and .enc immediately (F7/F10).
	_ = m.payloads.WipeJob(jobID)

	m.mu.Lock()
	delete(m.finalizing, jobID)
	j, ok = m.jobs[jobID]
	if !ok {
		m.mu.Unlock()
		return
	}
	j.State = state
	j.StatusMessage = msg
	if impressions > 0 {
		j.ImpressionsCompleted = impressions
	}
	j.UpdatedAt = now
	snap := j.Clone()
	delete(m.activeEndpoints, jobID)

	anyActive := false
	for _, other := range m.jobs {
		if !other.State.IsTerminal() {
			anyActive = true
			break
		}
	}
	m.mu.Unlock()

	// Automatically compact WAL when active queue empties.
	if !anyActive {
		_ = m.wal.Compact(nil)
	}

	m.notifyWatchdogQueue(printerID, false)
	m.emit(snap)
}

func (m *Manager) incrementRetry(jobID string) int {
	m.mu.Lock()
	defer m.mu.Unlock()
	j, ok := m.jobs[jobID]
	if !ok {
		return 1
	}
	j.RetryCount++
	return j.RetryCount
}

func (m *Manager) cacheCreateJobUnsupported(printerID string) {
	rec, ok := m.opts.Store.Get(printerID)
	if !ok {
		return
	}
	f := false
	rec.Capabilities.SupportsCreateJob = &f
	rec.Quirks.DisableCreateJob = true
	_ = m.opts.Store.Upsert(rec)
}

func (m *Manager) isCanceledOrClosed(jobCtx context.Context, jobID string) bool {
	if jobCtx.Err() != nil {
		return true
	}
	return m.isJobCanceling(jobID)
}

func (m *Manager) isJobCanceling(jobID string) bool {
	m.mu.RLock()
	defer m.mu.RUnlock()
	j, ok := m.jobs[jobID]
	if !ok {
		return true
	}
	return j.State == StateCanceling || j.State == StateCanceled
}

func (m *Manager) waitInterruptible(ctx context.Context, pw *printerWorker, d time.Duration) bool {
	if d <= 0 {
		return ctx.Err() == nil
	}
	timer := time.NewTimer(d)
	defer timer.Stop()

	select {
	case <-ctx.Done():
		return false
	case <-pw.wakeCh:
		return ctx.Err() == nil
	case <-timer.C:
		return ctx.Err() == nil
	}
}

func (m *Manager) computeBackoff(retryCount int) time.Duration {
	idx := retryCount - 1
	if idx < 0 {
		idx = 0
	}
	if idx >= len(m.opts.BackoffSchedule) {
		idx = len(m.opts.BackoffSchedule) - 1
	}
	base := m.opts.BackoffSchedule[idx]
	if m.opts.BackoffJitter <= 0 || base <= 0 {
		return base
	}
	// Apply +/- BackoffJitter using math/rand/v2.
	frac := rand.Float64()*2 - 1 // [-1.0, +1.0)
	adjusted := float64(base) * (1.0 + frac*m.opts.BackoffJitter)
	if adjusted < float64(time.Millisecond) {
		return time.Millisecond
	}
	return time.Duration(adjusted)
}

func (m *Manager) activeJobCountLocked() int {
	count := 0
	for _, j := range m.jobs {
		if !j.State.IsTerminal() {
			count++
		}
	}
	return count
}

func (m *Manager) sweepPendingLocalLocked(now time.Time) {
	for id, pend := range m.pendingLocal {
		if now.Sub(pend.createdAt) >= PendingLocalJobTTL {
			delete(m.pendingLocal, id)
		}
	}
}

func validateCopies(copies int) error {
	if copies < 1 || copies > raster.MaxCopiesPerJob {
		return fmt.Errorf("%w (%w): %d (allowed 1..%d)", ErrInvalidCopies, raster.ErrInvalidCopies, copies, raster.MaxCopiesPerJob)
	}
	return nil
}

// allowedEndpointsForRecord returns ranked endpoints for rec, strictly filtering
// out all non-IPPS transports whenever TLS SPKI pinning is active (CSO-01 / S9).
func allowedEndpointsForRecord(rec identity.PrinterRecord) []identity.Endpoint {
	ranked := rec.RankedEndpoints()
	if strings.TrimSpace(rec.PinnedSPKI) == "" {
		return ranked
	}
	filtered := make([]identity.Endpoint, 0, len(ranked))
	for _, ep := range ranked {
		if ep.Transport == identity.TransportIPPS {
			filtered = append(filtered, ep)
		}
	}
	return filtered
}

func checkPreflightUUID(rec identity.PrinterRecord, st *ipp.PrinterStatus) error {
	if rec.Identity.UUID == "" {
		return nil
	}
	if st.PrinterUUID == "" {
		if rec.Quirks.ForceIPP11 && st.IPPVersion == goipp.MakeVersion(1, 1) {
			return nil
		}
		return fmt.Errorf("%w: expected %s, endpoint omitted printer-uuid", transport.ErrPrinterUUIDMismatch, rec.Identity.UUID)
	}
	if identity.NormalizeUUID(rec.Identity.UUID) != identity.NormalizeUUID(st.PrinterUUID) {
		return fmt.Errorf("%w: expected %s, got %s", transport.ErrPrinterUUIDMismatch, rec.Identity.UUID, st.PrinterUUID)
	}
	return nil
}

func (m *Manager) emit(snap Job) {
	m.mu.RLock()
	subs := make([]func(Job), 0, len(m.subscribers))
	for _, fn := range m.subscribers {
		subs = append(subs, fn)
	}
	m.mu.RUnlock()

	for _, fn := range subs {
		fn(snap.Clone())
	}
}

func (m *Manager) notifyWatchdogQueue(printerID string, active bool) {
	if m.opts.Watchdog == nil {
		return
	}
	m.opts.Watchdog.NotifyJobActivity(printerID, active, m.QueuedCount(printerID))
}

func supportsBlack1(caps identity.Capabilities) bool {
	for _, sp := range caps.PWGRasterSpaces {
		if strings.EqualFold(strings.TrimSpace(sp), "black_1") {
			return true
		}
	}
	return false
}

func generateJobID() string {
	var b [12]byte
	_, _ = crand.Read(b[:])
	return "job_" + hex.EncodeToString(b[:])
}

func minDur(a, b time.Duration) time.Duration {
	if a <= 0 {
		return b
	}
	if b <= 0 {
		return a
	}
	if a < b {
		return a
	}
	return b
}
