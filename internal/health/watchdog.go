package health

import (
	"context"
	"errors"
	"fmt"
	"net"
	"net/netip"
	"slices"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/OpenPrinting/goipp"

	"github.com/David-BOOM/OpenPrinterDriver/internal/discovery"
	"github.com/David-BOOM/OpenPrinterDriver/internal/identity"
	"github.com/David-BOOM/OpenPrinterDriver/internal/ipp"
	"github.com/David-BOOM/OpenPrinterDriver/internal/security"
)

// Compile-time assertion that Watchdog implements ipp.QueueProvider so the
// loopback IPP Everywhere server always reflects live truthful health state.
var _ ipp.QueueProvider = (*Watchdog)(nil)

// Default adaptive polling and grace-window timings from PLAN.md §2.3C.
const (
	DefaultUIPollInterval        = 45 * time.Second
	DefaultActiveJobFastInterval = 2 * time.Second
	DefaultActiveJobSlowInterval = 5 * time.Second
	DefaultActiveJobSlowAfter    = 2 * time.Minute
	DefaultRelocateGraceWindow   = 15 * time.Second
	DefaultSleepLatencyThreshold = 500 * time.Millisecond
	DefaultStaleThreshold        = 60 * time.Second
	DefaultSleepRecentWindow     = 15 * time.Minute
	DefaultProbeTimeout          = 10 * time.Second
	DefaultTickInterval          = 500 * time.Millisecond
)

// HealthSnapshot is a point-in-time truthful health view for a single physical printer.
type HealthSnapshot struct {
	PrinterID        string            `json:"printer_id"`
	State            State             `json:"state"`
	BlockingReasons  []string          `json:"blocking_reasons,omitempty"`
	WarningReasons   []string          `json:"warning_reasons,omitempty"`
	Summary          string            `json:"summary,omitempty"`
	Supplies         []SupplyLevel     `json:"supplies,omitempty"`
	ActiveEndpoint   identity.Endpoint `json:"active_endpoint,omitempty"`
	LastVerified     time.Time         `json:"last_verified,omitempty"`
	LastChanged      time.Time         `json:"last_changed,omitempty"`
	CertMismatchSPKI string            `json:"cert_mismatch_spki,omitempty"`
	ErrorMessage     string            `json:"error_message,omitempty"`
}

// Clone returns a defensive deep copy of HealthSnapshot.
func (s HealthSnapshot) Clone() HealthSnapshot {
	out := s
	if s.BlockingReasons != nil {
		out.BlockingReasons = slices.Clone(s.BlockingReasons)
	}
	if s.WarningReasons != nil {
		out.WarningReasons = slices.Clone(s.WarningReasons)
	}
	if s.Supplies != nil {
		out.Supplies = slices.Clone(s.Supplies)
	}
	return out
}

// PollCadenceInput captures the live signals used to determine the next adaptive
// health poll interval for a printer.
type PollCadenceInput struct {
	UIClients           int
	HasActiveJob        bool
	ActiveJobDuration   time.Duration
	QueuedJobs          int
	State               State
	ConsecutiveFailures int
}

// WatchdogOptions configures Watchdog dependencies, callbacks, and adaptive cadence.
type WatchdogOptions struct {
	Store                 *identity.Store
	IPPClient             *ipp.Client
	Discovery             *discovery.Manager
	OnChange              func(HealthSnapshot)
	QueuedCountFunc       func(printerID string) int
	ActiveJobFunc         func(printerID string) bool
	AllowLoopbackForTests bool
	ExtraAllowedPorts     []uint16
	EnableSNMPFallback    bool

	// Optional adaptive cadence overrides (zero values use production defaults).
	UIPollInterval        time.Duration
	ActiveJobFastInterval time.Duration
	ActiveJobSlowInterval time.Duration
	ActiveJobSlowAfter    time.Duration
	BlockedIntervals      []time.Duration
	RelocateGraceWindow   time.Duration
	SleepLatencyThreshold time.Duration
	StaleThreshold        time.Duration
	SleepRecentWindow     time.Duration
	ProbeTimeout          time.Duration
	TickInterval          time.Duration
	NowFunc               func() time.Time
}

func normalizeWatchdogOptions(opts WatchdogOptions) WatchdogOptions {
	if opts.UIPollInterval <= 0 {
		opts.UIPollInterval = DefaultUIPollInterval
	}
	if opts.ActiveJobFastInterval <= 0 {
		opts.ActiveJobFastInterval = DefaultActiveJobFastInterval
	}
	if opts.ActiveJobSlowInterval <= 0 {
		opts.ActiveJobSlowInterval = DefaultActiveJobSlowInterval
	}
	if opts.ActiveJobSlowAfter <= 0 {
		opts.ActiveJobSlowAfter = DefaultActiveJobSlowAfter
	}
	if len(opts.BlockedIntervals) == 0 {
		opts.BlockedIntervals = []time.Duration{5 * time.Second, 15 * time.Second, 30 * time.Second}
	} else {
		opts.BlockedIntervals = slices.Clone(opts.BlockedIntervals)
	}
	if opts.RelocateGraceWindow <= 0 {
		opts.RelocateGraceWindow = DefaultRelocateGraceWindow
	}
	if opts.SleepLatencyThreshold <= 0 {
		opts.SleepLatencyThreshold = DefaultSleepLatencyThreshold
	}
	if opts.StaleThreshold <= 0 {
		opts.StaleThreshold = DefaultStaleThreshold
	}
	if opts.SleepRecentWindow <= 0 {
		opts.SleepRecentWindow = DefaultSleepRecentWindow
	}
	if opts.ProbeTimeout <= 0 {
		opts.ProbeTimeout = DefaultProbeTimeout
	}
	if opts.TickInterval <= 0 {
		opts.TickInterval = DefaultTickInterval
	}
	if opts.NowFunc == nil {
		opts.NowFunc = func() time.Time { return time.Now().UTC() }
	}
	if opts.IPPClient == nil {
		opts.IPPClient = ipp.NewClient(ipp.ClientOptions{
			AllowLoopbackForTests: opts.AllowLoopbackForTests,
			ExtraAllowedPorts:     opts.ExtraAllowedPorts,
		})
	}
	return opts
}

type printerTrack struct {
	snap                HealthSnapshot
	lastProbeAttempt    time.Time
	relocateStartedAt   time.Time
	lastPassiveSeen     time.Time
	activeJobStartedAt  time.Time
	hasActiveJob        bool
	queuedJobs          int
	consecutiveFailures int
	forceProbe          bool
	goodbyeReceived     bool
}

// Watchdog manages per-printer truthful health state, adaptive sleep-friendly
// polling, relocation grace windows, passive Hello wakeup, and loopback IPP
// QueueProvider projection.
type Watchdog struct {
	opts      WatchdogOptions
	startedAt time.Time

	mu          sync.RWMutex
	tracks      map[string]*printerTrack
	uiClients   int
	subscribers map[int]func(HealthSnapshot)
	nextSubID   int

	wakeCh chan struct{}

	runMu      sync.Mutex
	running    bool
	cancelRun  context.CancelFunc
	unsubHello func()
	wg         sync.WaitGroup
}

// NewWatchdog creates a new Watchdog with the given dependencies and options.
func NewWatchdog(opts WatchdogOptions) *Watchdog {
	norm := normalizeWatchdogOptions(opts)
	return &Watchdog{
		opts:        norm,
		startedAt:   norm.NowFunc(),
		tracks:      make(map[string]*printerTrack),
		subscribers: make(map[int]func(HealthSnapshot)),
		wakeCh:      make(chan struct{}, 1),
	}
}

// NextPollInterval computes the adaptive sleep-friendly polling interval for in.
// A return value of 0 means NO active polling should run (passive mDNS/WSD only
// so sleeping printers are never disturbed).
func (w *Watchdog) NextPollInterval(in PollCadenceInput) time.Duration {
	// 1. Active printing job: 2s fast -> 5s after 2 minutes.
	if in.HasActiveJob {
		if in.ActiveJobDuration >= w.opts.ActiveJobSlowAfter {
			return w.opts.ActiveJobSlowInterval
		}
		return w.opts.ActiveJobFastInterval
	}

	// 2. Queued jobs while blocked, relocating, or offline: 5s -> 15s -> 30s.
	if in.QueuedJobs > 0 {
		switch in.State {
		case StateAttention, StateOffline, StateRelocating:
			idx := in.ConsecutiveFailures
			if idx < 0 {
				idx = 0
			}
			if idx >= len(w.opts.BlockedIntervals) {
				idx = len(w.opts.BlockedIntervals) - 1
			}
			return w.opts.BlockedIntervals[idx]
		default:
			return w.opts.ActiveJobFastInterval
		}
	}

	// 3. Actively relocating: poll quickly until either recovered or grace window expires.
	if in.State == StateRelocating {
		step := w.opts.RelocateGraceWindow / 3
		if step <= 0 {
			step = 100 * time.Millisecond
		}
		if step > 3*time.Second {
			step = 3 * time.Second
		}
		return step
	}

	// 4. Web UI open + idle + queue empty: 45s compact probe.
	if in.UIClients > 0 {
		return w.opts.UIPollInterval
	}

	// 5. Idle + UI closed + queue empty: 0 active polls (passive mDNS/WSD only).
	return 0
}

// Start launches the adaptive polling scheduler and passive discovery Hello
// listener. Safe to call once; subsequent calls while running are no-ops.
func (w *Watchdog) Start(ctx context.Context) {
	w.runMu.Lock()
	if w.running {
		w.runMu.Unlock()
		return
	}
	if ctx == nil {
		ctx = context.Background()
	}
	runCtx, cancel := context.WithCancel(ctx)
	w.cancelRun = cancel
	w.running = true

	var helloCh <-chan identity.Observation
	if w.opts.Discovery != nil {
		ch, unsub := w.opts.Discovery.SubscribeHello()
		helloCh = ch
		w.unsubHello = unsub
	}
	w.runMu.Unlock()

	if helloCh != nil {
		w.wg.Add(1)
		go func() {
			defer w.wg.Done()
			w.runHelloListener(runCtx, helloCh)
		}()
	}

	w.wg.Add(1)
	go func() {
		defer w.wg.Done()
		w.runScheduler(runCtx)
	}()
}

// Stop halts background polling and passive Hello listening cleanly and waits
// for all goroutines to exit. Idempotent.
func (w *Watchdog) Stop() {
	w.runMu.Lock()
	if !w.running {
		w.runMu.Unlock()
		return
	}
	cancel := w.cancelRun
	unsub := w.unsubHello
	w.cancelRun = nil
	w.unsubHello = nil
	w.running = false
	w.runMu.Unlock()

	if cancel != nil {
		cancel()
	}
	if unsub != nil {
		unsub()
	}
	w.wg.Wait()
}

// SetUIClients updates the number of connected Web UI / SSE clients.
// Transitioning from 0 -> >0 immediately triggers a one-shot verification probe
// for tracked printers (per PLAN.md §2.3C), then switches to 45s polling.
func (w *Watchdog) SetUIClients(n int) {
	if n < 0 {
		n = 0
	}
	w.mu.Lock()
	prev := w.uiClients
	w.uiClients = n
	if prev == 0 && n > 0 {
		now := w.opts.NowFunc()
		if w.opts.Store != nil {
			for _, rec := range w.opts.Store.List() {
				tr := w.ensureTrackLocked(rec.ID)
				tr.forceProbe = true
				if !tr.snap.LastVerified.IsZero() && now.Sub(tr.snap.LastVerified) > w.opts.StaleThreshold {
					tr.snap.State = StateChecking
					tr.snap.Summary = "Checking printer status..."
				}
			}
		}
		for _, tr := range w.tracks {
			tr.forceProbe = true
		}
	}
	w.mu.Unlock()

	if prev == 0 && n > 0 {
		w.signalWake()
	}
}

// UIClients returns the current count of connected UI clients.
func (w *Watchdog) UIClients() int {
	w.mu.RLock()
	defer w.mu.RUnlock()
	return w.uiClients
}

// Subscribe registers a listener notified whenever a printer's HealthSnapshot
// changes. Call the returned function to unsubscribe.
func (w *Watchdog) Subscribe(fn func(HealthSnapshot)) func() {
	if fn == nil {
		return func() {}
	}
	w.mu.Lock()
	id := w.nextSubID
	w.nextSubID++
	w.subscribers[id] = fn
	w.mu.Unlock()

	return func() {
		w.mu.Lock()
		delete(w.subscribers, id)
		w.mu.Unlock()
	}
}

// NotifyJobActivity informs Watchdog of local spool job state for printerID so
// adaptive polling and loopback Printing state react immediately.
func (w *Watchdog) NotifyJobActivity(printerID string, active bool, queuedCount int) {
	if printerID == "" {
		return
	}
	if queuedCount < 0 {
		queuedCount = 0
	}

	var emit *HealthSnapshot
	now := w.opts.NowFunc()

	w.mu.Lock()
	tr := w.ensureTrackLocked(printerID)
	prevActive := tr.hasActiveJob
	tr.hasActiveJob = active
	tr.queuedJobs = queuedCount
	if active {
		if !prevActive {
			tr.activeJobStartedAt = now
		}
		if tr.snap.State == StateReady || tr.snap.State == StateSleeping || tr.snap.State == StateChecking {
			tr.snap.State = StatePrinting
			tr.snap.Summary = "Printing"
			tr.snap.LastChanged = now
			cp := tr.snap.Clone()
			emit = &cp
		}
	} else {
		tr.activeJobStartedAt = time.Time{}
		if prevActive && tr.snap.State == StatePrinting {
			tr.snap.State = StateReady
			tr.snap.Summary = "Ready"
			tr.snap.LastChanged = now
			cp := tr.snap.Clone()
			emit = &cp
		}
	}
	w.mu.Unlock()

	if emit != nil {
		w.notify(*emit)
	}
	if active || queuedCount > 0 {
		w.signalWake()
	}
}

// NotifySystemWake marks all tracked printers as Checking (if stale) and triggers
// a verification cycle after host resume from sleep.
func (w *Watchdog) NotifySystemWake() {
	now := w.opts.NowFunc()
	var emitted []HealthSnapshot

	w.mu.Lock()
	for _, tr := range w.tracks {
		if tr.snap.LastVerified.IsZero() || now.Sub(tr.snap.LastVerified) > w.opts.StaleThreshold {
			if tr.snap.State != StateChecking {
				tr.snap.State = StateChecking
				tr.snap.Summary = "Checking printer status..."
				tr.snap.LastChanged = now
				emitted = append(emitted, tr.snap.Clone())
			}
			tr.forceProbe = true
		}
	}
	w.mu.Unlock()

	for _, snap := range emitted {
		w.notify(snap)
	}
	w.signalWake()
}

// MarkGoodbye records an explicit mDNS Goodbye (TTL=0) signal for printerID so
// an immediate failed probe transitions directly to Offline without waiting for
// the full relocation grace window.
func (w *Watchdog) MarkGoodbye(printerID string) {
	if printerID == "" {
		return
	}
	w.mu.Lock()
	tr := w.ensureTrackLocked(printerID)
	tr.goodbyeReceived = true
	tr.forceProbe = true
	w.mu.Unlock()
	w.signalWake()
}

// ClearCertMismatch clears a pinned-certificate mismatch alert after the user
// explicitly re-trusts the new SPKI fingerprint.
func (w *Watchdog) ClearCertMismatch(printerID string) {
	if printerID == "" {
		return
	}
	var emit *HealthSnapshot
	now := w.opts.NowFunc()

	w.mu.Lock()
	tr := w.ensureTrackLocked(printerID)
	if tr.snap.CertMismatchSPKI != "" {
		tr.snap.CertMismatchSPKI = ""
		tr.snap.BlockingReasons = nil
		tr.snap.ErrorMessage = ""
		tr.snap.State = StateChecking
		tr.snap.Summary = "Checking printer status..."
		tr.snap.LastChanged = now
		tr.forceProbe = true
		cp := tr.snap.Clone()
		emit = &cp
	}
	w.mu.Unlock()

	if emit != nil {
		w.notify(*emit)
	}
	w.signalWake()
}

// Snapshot returns the current HealthSnapshot for printerID. Printers that have
// not yet been verified report cold-start StateChecking.
func (w *Watchdog) Snapshot(printerID string) HealthSnapshot {
	w.mu.RLock()
	tr, ok := w.tracks[printerID]
	if !ok {
		w.mu.RUnlock()
		return HealthSnapshot{
			PrinterID: printerID,
			State:     StateChecking,
			Summary:   "Checking printer status...",
		}
	}
	snap := tr.snap.Clone()
	w.mu.RUnlock()
	return snap
}

// Snapshots returns HealthSnapshots for all known printers in the Identity Store.
func (w *Watchdog) Snapshots() []HealthSnapshot {
	if w.opts.Store == nil {
		w.mu.RLock()
		out := make([]HealthSnapshot, 0, len(w.tracks))
		for _, tr := range w.tracks {
			out = append(out, tr.snap.Clone())
		}
		w.mu.RUnlock()
		return out
	}

	recs := w.opts.Store.List()
	out := make([]HealthSnapshot, 0, len(recs))
	for _, rec := range recs {
		out = append(out, w.Snapshot(rec.ID))
	}
	return out
}

// GetQueue implements ipp.QueueProvider, exposing live truthful printer state,
// RFC 8011 printer-state-reasons, and capabilities to the loopback IPP server.
func (w *Watchdog) GetQueue(slug string) (*ipp.QueueInfo, bool) {
	if w.opts.Store == nil {
		return nil, false
	}
	rec, ok := w.opts.Store.Get(slug)
	if !ok {
		for _, cand := range w.opts.Store.List() {
			if strings.EqualFold(cand.ID, slug) || (cand.OSQueueName != "" && strings.EqualFold(cand.OSQueueName, slug)) {
				rec = cand
				ok = true
				break
			}
		}
	}
	if !ok {
		return nil, false
	}

	snap := w.Snapshot(rec.ID)
	ippState, ippReasons, accepting := ToLoopbackIPP(snap)

	queued := 0
	if w.opts.QueuedCountFunc != nil {
		queued = w.opts.QueuedCountFunc(rec.ID)
	} else {
		w.mu.RLock()
		if tr, exists := w.tracks[rec.ID]; exists {
			queued = tr.queuedJobs
		}
		w.mu.RUnlock()
	}

	displayName := rec.DisplayName
	if displayName == "" {
		displayName = rec.Identity.MakeAndModel
	}
	if displayName == "" {
		displayName = rec.ID
	}

	colorSupported := true
	if len(rec.Capabilities.ColorModes) > 0 {
		colorSupported = false
		for _, cm := range rec.Capabilities.ColorModes {
			if strings.EqualFold(strings.TrimSpace(cm), "color") {
				colorSupported = true
				break
			}
		}
	}

	resolutions := slices.Clone(rec.Capabilities.ResolutionsDPI)
	if len(resolutions) == 0 {
		resolutions = []int{300, 600}
	}
	mediaReady := slices.Clone(rec.Capabilities.MediaSupported)
	mediaDefault := rec.Capabilities.MediaDefault
	if mediaDefault == "" {
		mediaDefault = "na_letter_8.5x11in"
	}

	return &ipp.QueueInfo{
		Slug:                rec.ID,
		DisplayName:         displayName,
		UUID:                rec.Identity.UUID,
		MakeAndModel:        rec.Identity.MakeAndModel,
		State:               ippState,
		StateReasons:        ippReasons,
		AcceptingJobs:       accepting,
		QueuedJobCount:      queued,
		ColorSupported:      colorSupported,
		DuplexSupported:     rec.Capabilities.NativeDuplex,
		AllowPDFPassthrough: rec.Capabilities.NativePDF,
		ResolutionsDPI:      resolutions,
		MediaReady:          mediaReady,
		MediaDefault:        mediaDefault,
		StateChangeTime:     snap.LastChanged,
		ConfigChangeTime:    rec.UpdatedAt,
		UpTimeStart:         w.startedAt,
	}, true
}

// ProbeNow performs an immediate on-demand health verification for printerID.
// On endpoint loss, it enters StateRelocating, attempts Identity Graph relocation
// via discovery.Manager.Relocate, and transitions cleanly to StateReady on
// recovery or StateOffline once the relocation grace window expires.
func (w *Watchdog) ProbeNow(ctx context.Context, printerID string) (HealthSnapshot, error) {
	if w.opts.Store == nil {
		return HealthSnapshot{}, errors.New("health: identity store is nil")
	}
	rec, ok := w.opts.Store.Get(printerID)
	if !ok {
		return HealthSnapshot{}, fmt.Errorf("health: printer %q not found", printerID)
	}
	if ctx == nil {
		ctx = context.Background()
	}

	now := w.opts.NowFunc()
	w.mu.Lock()
	tr := w.ensureTrackLocked(printerID)
	tr.lastProbeAttempt = now
	tr.forceProbe = false
	w.mu.Unlock()

	probeCtx, cancel := context.WithTimeout(ctx, w.opts.ProbeTimeout)
	defer cancel()

	// Step 1: Probe ranked known endpoints.
	snap, err, certMismatch := w.probeKnownEndpoints(probeCtx, rec)
	if err == nil {
		return snap, nil
	}
	if certMismatch {
		// Hard-stop on IPPS TOFU mismatch: NEVER relocate or fall back to plaintext!
		return snap, err
	}

	// Step 2: Endpoint lost or UUID mismatch -> enter Relocating grace window.
	goodbye := false
	relocStarted := now
	w.mu.Lock()
	tr = w.ensureTrackLocked(printerID)
	if tr.relocateStartedAt.IsZero() {
		tr.relocateStartedAt = now
	}
	relocStarted = tr.relocateStartedAt
	goodbye = tr.goodbyeReceived
	tr.consecutiveFailures++

	prevState := tr.snap.State
	if !goodbye && now.Sub(relocStarted) < w.opts.RelocateGraceWindow {
		tr.snap.State = StateRelocating
		tr.snap.BlockingReasons = nil
		tr.snap.WarningReasons = nil
		tr.snap.Summary = "Reconnecting to printer..."
		tr.snap.ErrorMessage = err.Error()
		if prevState != StateRelocating {
			tr.snap.LastChanged = now
		}
		relocSnap := tr.snap.Clone()
		w.mu.Unlock()
		if prevState != StateRelocating {
			w.notify(relocSnap)
		}
	} else {
		w.mu.Unlock()
	}

	// Step 3: Attempt Identity Graph relocation via discovery.Manager (if available).
	if w.opts.Discovery != nil && ctx.Err() == nil {
		relocCtx, relocCancel := context.WithTimeout(ctx, minDuration(w.opts.ProbeTimeout, 4*time.Second))
		obsList, relocErr := w.opts.Discovery.Relocate(relocCtx, rec)
		relocCancel()
		if relocErr == nil && len(obsList) > 0 {
			updated := false
			for _, obs := range obsList {
				res, recErr := w.opts.Store.RecordObservation(obs)
				if recErr == nil && res.Record != nil && res.Record.ID == rec.ID {
					updated = true
				}
			}
			if updated {
				if refreshed, found := w.opts.Store.Get(printerID); found {
					retryCtx, retryCancel := context.WithTimeout(ctx, w.opts.ProbeTimeout)
					retrySnap, retryErr, retryMismatch := w.probeKnownEndpoints(retryCtx, refreshed)
					retryCancel()
					if retryErr == nil || retryMismatch {
						return retrySnap, retryErr
					}
					err = retryErr
				}
			}
		}
	}

	// Step 4: Decide Relocating (< grace window) vs Offline (>= grace window or Goodbye).
	after := w.opts.NowFunc()
	w.mu.Lock()
	tr = w.ensureTrackLocked(printerID)
	oldSnap := tr.snap.Clone()
	pastGrace := goodbye || after.Sub(tr.relocateStartedAt) >= w.opts.RelocateGraceWindow
	if pastGrace {
		tr.snap.State = StateOffline
		tr.snap.BlockingReasons = []string{"offline-report"}
		tr.snap.WarningReasons = nil
		tr.snap.Summary = "Printer is offline or unreachable"
		tr.snap.ErrorMessage = err.Error()
		if oldSnap.State != StateOffline {
			tr.snap.LastChanged = after
		}
	} else {
		tr.snap.State = StateRelocating
		tr.snap.BlockingReasons = nil
		tr.snap.WarningReasons = nil
		tr.snap.Summary = "Reconnecting to printer..."
		tr.snap.ErrorMessage = err.Error()
		if oldSnap.State != StateRelocating {
			tr.snap.LastChanged = after
		}
	}
	finalSnap := tr.snap.Clone()
	changed := snapshotChanged(oldSnap, finalSnap)
	w.mu.Unlock()

	if changed {
		w.notify(finalSnap)
	}
	return finalSnap, err
}

// pinnedSafeEndpoints returns rec's ranked endpoints, restricted to IPPS-only
// whenever an IPPS TOFU pin exists (CSO-01): a TCP RST / LAN MitM on the IPPS
// port must never downgrade a pinned printer to plaintext IPP / 9100 / 515.
func pinnedSafeEndpoints(rec identity.PrinterRecord) []identity.Endpoint {
	endpoints := rec.RankedEndpoints()
	if rec.PinnedSPKI == "" {
		return endpoints
	}
	return slices.DeleteFunc(endpoints, func(ep identity.Endpoint) bool {
		return ep.Transport != identity.TransportIPPS
	})
}

func (w *Watchdog) probeKnownEndpoints(ctx context.Context, rec identity.PrinterRecord) (HealthSnapshot, error, bool) {
	endpoints := pinnedSafeEndpoints(rec)
	if len(endpoints) == 0 {
		if rec.PinnedSPKI != "" {
			return w.Snapshot(rec.ID), errors.New("health: IPPS-pinned printer has no IPPS endpoint (plaintext downgrade refused)"), false
		}
		return w.Snapshot(rec.ID), errors.New("health: printer has no known endpoints"), false
	}

	var lastErr error
	for _, ep := range endpoints {
		if ctx.Err() != nil {
			return w.Snapshot(rec.ID), ctx.Err(), false
		}

		switch ep.Transport {
		case identity.TransportIPPS, identity.TransportIPP:
			start := w.opts.NowFunc()
			st, err := w.opts.IPPClient.GetPrinterAttributes(ctx, ep, rec.Quirks, rec.PinnedSPKI, nil)
			latency := w.opts.NowFunc().Sub(start)
			if err != nil {
				// CRITICAL SECURITY INVARIANT: Never silently downgrade IPPS -> IPP on TOFU pin mismatch!
				if errors.Is(err, security.ErrCertPinMismatch) {
					gotSPKI := ExtractCertMismatchSPKI(err)
					snap := w.recordCertMismatch(rec.ID, ep, gotSPKI, err.Error())
					return snap, err, true
				}
				_ = w.opts.Store.MarkEndpointFailure(rec.ID, ep, w.opts.NowFunc())
				lastErr = err
				continue
			}

			// Pre-flight UUID verification: reject IP collisions!
			// A printer that previously reported printer-uuid and suddenly omits it
			// fails closed (DiD #9), except explicit legacy IPP/1.1 quirk mode.
			legacyIPP11 := rec.Quirks.ForceIPP11 && st.IPPVersion == goipp.MakeVersion(1, 1)
			if rec.Identity.UUID != "" && !(st.PrinterUUID == "" && legacyIPP11) {
				if identity.NormalizeUUID(rec.Identity.UUID) != identity.NormalizeUUID(st.PrinterUUID) {
					_ = w.opts.Store.MarkEndpointFailure(rec.ID, ep, w.opts.NowFunc())
					lastErr = fmt.Errorf("health: printer-uuid mismatch on %s (expected %s, got %s)", ep.URI(), rec.Identity.UUID, st.PrinterUUID)
					continue
				}
			}

			now := w.opts.NowFunc()
			_ = w.opts.Store.MarkEndpointSuccess(rec.ID, ep, now)
			w.mergeSuccessfulProbeIntoStore(rec, ep, st)

			var snmpSupplies []discovery.SNMPSupply
			if len(st.Supplies) == 0 && w.opts.EnableSNMPFallback {
				snmpSupplies = w.probeSNMPSupplies(ctx, ep.Host)
			}

			snap := w.recordIPPHealth(rec.ID, ep, st, snmpSupplies, latency, now)
			return snap, nil, false

		case identity.TransportRAW9100, identity.TransportLPR515:
			start := w.opts.NowFunc()
			err := w.probeTCPReachable(ctx, ep)
			latency := w.opts.NowFunc().Sub(start)
			if err != nil {
				_ = w.opts.Store.MarkEndpointFailure(rec.ID, ep, w.opts.NowFunc())
				lastErr = err
				continue
			}
			now := w.opts.NowFunc()
			_ = w.opts.Store.MarkEndpointSuccess(rec.ID, ep, now)
			var snmpRes *discovery.SNMPResult
			if w.opts.EnableSNMPFallback {
				snmpRes = w.probeSNMPFull(ctx, ep.Host)
			}
			snap := w.recordLegacyHealth(rec.ID, ep, snmpRes, latency, now)
			return snap, nil, false
		}
	}

	if lastErr == nil {
		lastErr = errors.New("health: all printer endpoints failed")
	}
	return w.Snapshot(rec.ID), lastErr, false
}

func (w *Watchdog) mergeSuccessfulProbeIntoStore(rec identity.PrinterRecord, ep identity.Endpoint, st *ipp.PrinterStatus) {
	if w.opts.Store == nil || st == nil {
		return
	}
	latest, ok := w.opts.Store.Get(rec.ID)
	if !ok {
		return
	}
	dirty := false
	if ep.Transport == identity.TransportIPPS && latest.PinnedSPKI == "" && st.ObservedSPKI != "" {
		latest.PinnedSPKI = st.ObservedSPKI
		latest.Identity.TLSSPKISHA256 = st.ObservedSPKI
		dirty = true
	}
	if len(st.Capabilities.DocumentFormats) > 0 && len(latest.Capabilities.DocumentFormats) == 0 {
		latest.Capabilities = st.Capabilities
		dirty = true
	}
	if latest.Identity.UUID == "" && st.PrinterUUID != "" {
		latest.Identity.UUID = identity.NormalizeUUID(st.PrinterUUID)
		dirty = true
	}
	if dirty {
		_ = w.opts.Store.Upsert(latest)
	}
}

func (w *Watchdog) recordIPPHealth(
	printerID string,
	ep identity.Endpoint,
	st *ipp.PrinterStatus,
	snmpSupplies []discovery.SNMPSupply,
	latency time.Duration,
	now time.Time,
) HealthSnapshot {
	blocking, warnings, isSleeping, summary := ParseStateReasons(st.StateReasons)
	supplies := NormalizeSupplies(st.Supplies, snmpSupplies)

	hasOfflineReason := false
	for _, r := range blocking {
		if isOfflineReason(r) {
			hasOfflineReason = true
			break
		}
	}

	w.mu.Lock()
	tr := w.ensureTrackLocked(printerID)
	oldSnap := tr.snap.Clone()

	localActive := tr.hasActiveJob
	if w.opts.ActiveJobFunc != nil {
		localActive = localActive || w.opts.ActiveJobFunc(printerID)
	}

	var state State
	switch {
	case hasOfflineReason:
		state = StateOffline
		if summary == "" {
			summary = "Printer is offline"
		}
	case len(blocking) > 0 || st.State == 5:
		state = StateAttention
		if len(blocking) == 0 {
			blocking = []string{"paused"}
		}
		if summary == "" {
			if st.StateMessage != "" {
				summary = st.StateMessage
			} else {
				summary = "Printer requires attention"
			}
		}
	case st.State == 4 || st.QueuedJobCount > 0 || localActive:
		state = StatePrinting
		if summary == "" {
			summary = "Printing"
		}
	case isSleeping || latency >= w.opts.SleepLatencyThreshold:
		state = StateSleeping
		if summary == "" {
			summary = "Printer is sleeping (will wake automatically when printing)"
		}
	case len(warnings) > 0:
		state = StateAttention
	default:
		state = StateReady
		summary = "Ready"
	}

	tr.relocateStartedAt = time.Time{}
	tr.consecutiveFailures = 0
	tr.goodbyeReceived = false

	tr.snap.PrinterID = printerID
	tr.snap.State = state
	tr.snap.BlockingReasons = blocking
	tr.snap.WarningReasons = warnings
	tr.snap.Summary = summary
	tr.snap.Supplies = supplies
	tr.snap.ActiveEndpoint = ep
	tr.snap.LastVerified = now
	tr.snap.CertMismatchSPKI = ""
	tr.snap.ErrorMessage = ""

	changed := snapshotChanged(oldSnap, tr.snap)
	if changed || tr.snap.LastChanged.IsZero() {
		tr.snap.LastChanged = now
	}
	out := tr.snap.Clone()
	w.mu.Unlock()

	if changed {
		w.notify(out)
	}
	return out
}

func (w *Watchdog) recordLegacyHealth(
	printerID string,
	ep identity.Endpoint,
	snmpRes *discovery.SNMPResult,
	latency time.Duration,
	now time.Time,
) HealthSnapshot {
	var blocking, warnings []string
	var supplies []SupplyLevel
	var summary string
	var state State = StateReady

	if snmpRes != nil {
		supplies = NormalizeSupplies(nil, snmpRes.Supplies)
		blocking, warnings, _, summary = ParseStateReasons(snmpRes.ErrorReasons)
		switch {
		case len(blocking) > 0:
			state = StateAttention
		case snmpRes.PrinterStatus == 4:
			state = StatePrinting
			summary = "Printing"
		case len(warnings) > 0:
			state = StateAttention
		case latency >= w.opts.SleepLatencyThreshold:
			state = StateSleeping
			summary = "Printer is sleeping (will wake automatically when printing)"
		default:
			state = StateReady
			summary = "Ready"
		}
	} else if latency >= w.opts.SleepLatencyThreshold {
		state = StateSleeping
		summary = "Printer is sleeping (will wake automatically when printing)"
	} else {
		summary = "Ready"
	}

	w.mu.Lock()
	tr := w.ensureTrackLocked(printerID)
	oldSnap := tr.snap.Clone()

	if tr.hasActiveJob && state == StateReady {
		state = StatePrinting
		summary = "Printing"
	}

	tr.relocateStartedAt = time.Time{}
	tr.consecutiveFailures = 0
	tr.goodbyeReceived = false

	tr.snap.PrinterID = printerID
	tr.snap.State = state
	tr.snap.BlockingReasons = blocking
	tr.snap.WarningReasons = warnings
	tr.snap.Summary = summary
	tr.snap.Supplies = supplies
	tr.snap.ActiveEndpoint = ep
	tr.snap.LastVerified = now
	tr.snap.CertMismatchSPKI = ""
	tr.snap.ErrorMessage = ""

	changed := snapshotChanged(oldSnap, tr.snap)
	if changed || tr.snap.LastChanged.IsZero() {
		tr.snap.LastChanged = now
	}
	out := tr.snap.Clone()
	w.mu.Unlock()

	if changed {
		w.notify(out)
	}
	return out
}

func (w *Watchdog) recordCertMismatch(printerID string, ep identity.Endpoint, gotSPKI, errMsg string) HealthSnapshot {
	now := w.opts.NowFunc()
	w.mu.Lock()
	tr := w.ensureTrackLocked(printerID)
	oldSnap := tr.snap.Clone()

	tr.relocateStartedAt = time.Time{}
	tr.snap.PrinterID = printerID
	tr.snap.State = StateAttention
	tr.snap.BlockingReasons = []string{"certificate-mismatch"}
	tr.snap.WarningReasons = nil
	tr.snap.Summary = "Security certificate changed — verify the fingerprint before printing"
	tr.snap.ActiveEndpoint = ep
	tr.snap.CertMismatchSPKI = gotSPKI
	tr.snap.ErrorMessage = errMsg
	if snapshotChanged(oldSnap, tr.snap) || tr.snap.LastChanged.IsZero() {
		tr.snap.LastChanged = now
	}
	out := tr.snap.Clone()
	changed := snapshotChanged(oldSnap, out)
	w.mu.Unlock()

	if changed {
		w.notify(out)
	}
	return out
}

func (w *Watchdog) probeTCPReachable(ctx context.Context, ep identity.Endpoint) error {
	port := ep.Port
	if port == 0 {
		port = ep.Transport.DefaultPort()
	}
	dialFn := security.SafeDialContext(w.opts.AllowLoopbackForTests, w.opts.ExtraAllowedPorts...)
	conn, err := dialFn(ctx, "tcp", net.JoinHostPort(ep.Host, strconv.Itoa(int(port))))
	if err != nil {
		return err
	}
	_ = conn.Close()
	return nil
}

func (w *Watchdog) probeSNMPSupplies(ctx context.Context, host string) []discovery.SNMPSupply {
	res := w.probeSNMPFull(ctx, host)
	if res == nil {
		return nil
	}
	return res.Supplies
}

func (w *Watchdog) probeSNMPFull(ctx context.Context, host string) *discovery.SNMPResult {
	ip, err := netip.ParseAddr(strings.TrimSpace(host))
	if err != nil {
		return nil
	}
	res, err := discovery.ProbeSNMP(ctx, ip, discovery.SNMPOptions{
		AllowLoopbackForTests: w.opts.AllowLoopbackForTests,
	})
	if err != nil {
		return nil
	}
	return res
}

func (w *Watchdog) runHelloListener(ctx context.Context, ch <-chan identity.Observation) {
	for {
		select {
		case <-ctx.Done():
			return
		case obs, ok := <-ch:
			if !ok {
				return
			}
			w.handlePassiveHello(ctx, obs)
		}
	}
}

func (w *Watchdog) handlePassiveHello(ctx context.Context, obs identity.Observation) {
	if w.opts.Store == nil {
		return
	}
	rec, tier, amb := w.opts.Store.Match(obs)
	if amb || rec == nil || tier == 0 {
		return
	}
	// CSO-01: an unauthenticated mDNS/WSD hello must never attach a plaintext
	// endpoint to an IPPS-pinned printer (LAN endpoint hijack / downgrade).
	if rec.PinnedSPKI != "" && obs.Endpoint.Transport != identity.TransportIPPS {
		return
	}

	_, _ = w.opts.Store.RecordObservation(obs)

	now := w.opts.NowFunc()
	var shouldProbe bool
	w.mu.Lock()
	tr := w.ensureTrackLocked(rec.ID)
	tr.lastPassiveSeen = now
	tr.goodbyeReceived = false
	// Wake immediately if printer was Offline, Relocating, Attention, Checking, or has queued jobs.
	switch tr.snap.State {
	case StateOffline, StateRelocating, StateAttention, StateChecking:
		tr.forceProbe = true
		shouldProbe = true
	default:
		if tr.queuedJobs > 0 || tr.hasActiveJob {
			tr.forceProbe = true
			shouldProbe = true
		}
	}
	w.mu.Unlock()

	if shouldProbe && ctx.Err() == nil {
		_, _ = w.ProbeNow(ctx, rec.ID)
	}
}

func (w *Watchdog) runScheduler(ctx context.Context) {
	ticker := time.NewTicker(w.opts.TickInterval)
	defer ticker.Stop()

	for {
		select {
		case <-ctx.Done():
			return
		case <-w.wakeCh:
			w.pollDuePrinters(ctx)
		case <-ticker.C:
			w.pollDuePrinters(ctx)
		}
	}
}

func (w *Watchdog) pollDuePrinters(ctx context.Context) {
	if w.opts.Store == nil {
		return
	}
	recs := w.opts.Store.List()
	if len(recs) == 0 {
		return
	}

	now := w.opts.NowFunc()
	var due []string

	w.mu.Lock()
	uiClients := w.uiClients
	for _, rec := range recs {
		tr := w.ensureTrackLocked(rec.ID)
		queued := tr.queuedJobs
		if w.opts.QueuedCountFunc != nil {
			queued = w.opts.QueuedCountFunc(rec.ID)
			tr.queuedJobs = queued
		}
		active := tr.hasActiveJob
		if w.opts.ActiveJobFunc != nil {
			active = active || w.opts.ActiveJobFunc(rec.ID)
		}
		var activeDur time.Duration
		if active && !tr.activeJobStartedAt.IsZero() {
			activeDur = now.Sub(tr.activeJobStartedAt)
		}

		if tr.forceProbe {
			due = append(due, rec.ID)
			continue
		}

		interval := w.NextPollInterval(PollCadenceInput{
			UIClients:           uiClients,
			HasActiveJob:        active,
			ActiveJobDuration:   activeDur,
			QueuedJobs:          queued,
			State:               tr.snap.State,
			ConsecutiveFailures: tr.consecutiveFailures,
		})
		if interval <= 0 {
			continue
		}
		if tr.lastProbeAttempt.IsZero() || now.Sub(tr.lastProbeAttempt) >= interval {
			due = append(due, rec.ID)
		}
	}
	w.mu.Unlock()

	for _, id := range due {
		if ctx.Err() != nil {
			return
		}
		_, _ = w.ProbeNow(ctx, id)
	}
}

func (w *Watchdog) ensureTrackLocked(printerID string) *printerTrack {
	tr, ok := w.tracks[printerID]
	if !ok {
		tr = &printerTrack{
			snap: HealthSnapshot{
				PrinterID: printerID,
				State:     StateChecking,
				Summary:   "Checking printer status...",
			},
		}
		w.tracks[printerID] = tr
	}
	return tr
}

func (w *Watchdog) signalWake() {
	select {
	case w.wakeCh <- struct{}{}:
	default:
	}
}

func (w *Watchdog) notify(snap HealthSnapshot) {
	if w.opts.OnChange != nil {
		w.opts.OnChange(snap.Clone())
	}

	w.mu.RLock()
	subs := make([]func(HealthSnapshot), 0, len(w.subscribers))
	for _, fn := range w.subscribers {
		subs = append(subs, fn)
	}
	w.mu.RUnlock()

	for _, fn := range subs {
		fn(snap.Clone())
	}
}

// ExtractCertMismatchSPKI parses the observed leaf SPKI hex digest from a
// wrapped security.ErrCertPinMismatch error string ("... got <hex>, expected <hex>").
func ExtractCertMismatchSPKI(err error) string {
	if err == nil {
		return ""
	}
	msg := err.Error()
	const marker = "got "
	idx := strings.Index(msg, marker)
	if idx < 0 {
		return ""
	}
	rest := msg[idx+len(marker):]
	if comma := strings.IndexByte(rest, ','); comma >= 0 {
		rest = rest[:comma]
	}
	return security.NormalizeSPKIPin(rest)
}

func snapshotChanged(a, b HealthSnapshot) bool {
	if a.State != b.State ||
		a.Summary != b.Summary ||
		a.CertMismatchSPKI != b.CertMismatchSPKI ||
		a.ActiveEndpoint.URI() != b.ActiveEndpoint.URI() {
		return true
	}
	if !slices.Equal(a.BlockingReasons, b.BlockingReasons) {
		return true
	}
	if !slices.Equal(a.WarningReasons, b.WarningReasons) {
		return true
	}
	return !slices.Equal(a.Supplies, b.Supplies)
}

func minDuration(a, b time.Duration) time.Duration {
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
