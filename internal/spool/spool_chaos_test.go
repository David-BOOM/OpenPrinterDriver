package spool

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"image"
	"image/color"
	"net"
	"net/netip"
	"os"
	"path/filepath"
	"sync"
	"testing"
	"time"

	"github.com/David-BOOM/OpenPrinterDriver/internal/discovery"
	"github.com/David-BOOM/OpenPrinterDriver/internal/health"
	"github.com/David-BOOM/OpenPrinterDriver/internal/identity"
	"github.com/David-BOOM/OpenPrinterDriver/internal/ipp"
	"github.com/David-BOOM/OpenPrinterDriver/internal/mockprinter"
	"github.com/David-BOOM/OpenPrinterDriver/internal/raster"
	"github.com/OpenPrinting/goipp"
)

// makeTestPWGRaster generates a deterministic multi-page PWG Raster stream in memory.
func makeTestPWGRaster(t *testing.T, numPages int) []byte {
	t.Helper()
	pages := make([]raster.PageCanvas, numPages)
	for i := 0; i < numPages; i++ {
		img := image.NewNRGBA(image.Rect(0, 0, 64, 64))
		fill := color.NRGBA{R: uint8(40 + i*50), G: uint8(100 + i*30), B: 200, A: 255}
		for y := 0; y < 64; y++ {
			for x := 0; x < 64; x++ {
				if (x+y)%4 == 0 {
					img.SetNRGBA(x, y, fill)
				} else {
					img.SetNRGBA(x, y, color.NRGBA{R: 255, G: 255, B: 255, A: 255})
				}
			}
		}
		pages[i] = raster.PageCanvas{
			Image:              img,
			DPI:                300,
			MediaName:          "na_letter_8.5x11in",
			CrossFeedTransform: 1,
			FeedTransform:      1,
		}
	}
	var buf bytes.Buffer
	err := raster.EncodePWG(&buf, pages, raster.JobOptions{
		ColorMode:    raster.ColorModeColor,
		TargetDPI:    300,
		MediaName:    "na_letter_8.5x11in",
		OutputFormat: raster.FormatPWGRaster,
		Quality:      4,
	})
	if err != nil {
		t.Fatalf("EncodePWG: %v", err)
	}
	return buf.Bytes()
}

type chaosHarness struct {
	stateDir  string
	store     *identity.Store
	disc      *discovery.Manager
	ippClient *ipp.Client
	watchdog  *health.Watchdog
	mgr       *Manager
	printerID string
}

func newChaosHarness(t *testing.T, mp *mockprinter.MockPrinter, pinSPKI bool, extraProbers ...discovery.Prober) *chaosHarness {
	t.Helper()

	stateDir := t.TempDir()
	store := identity.NewStore(filepath.Join(stateDir, "printers.json"))

	res, err := store.RecordObservation(mp.Observation())
	if err != nil {
		t.Fatalf("RecordObservation: %v", err)
	}
	printerID := res.Record.ID
	if pinSPKI && mp.SPKI() != "" {
		rec, _ := store.Get(printerID)
		rec.PinnedSPKI = mp.SPKI()
		rec.Identity.TLSSPKISHA256 = mp.SPKI()
		if err := store.Upsert(rec); err != nil {
			t.Fatalf("Upsert pinned SPKI: %v", err)
		}
	}

	disc := discovery.NewManager()
	disc.AllowLoopbackForTests = true
	disc.SubnetMinInterval = -1
	disc.BrowseMDNSFunc = func(context.Context, discovery.MDNSOptions) ([]identity.Observation, error) { return nil, nil }
	disc.DiscoverWSDFunc = func(context.Context, discovery.WSDOptions) ([]identity.Observation, error) { return nil, nil }
	disc.LookupIPByMACFunc = func(string) ([]netip.Addr, error) { return nil, nil }
	if len(extraProbers) > 0 {
		disc.ExtraProbers = extraProbers
	} else {
		disc.ExtraProbers = []discovery.Prober{
			discovery.ProberFunc(func(context.Context) ([]identity.Observation, error) {
				if !mp.IsOnline() {
					return nil, nil
				}
				return mp.Observations(), nil
			}),
		}
	}

	ippClient := ipp.NewClient(ipp.ClientOptions{
		AllowLoopbackForTests: true,
		RequestTimeout:        10 * time.Second,
		InitialConnectTimeout: 3 * time.Second,
		RetryConnectTimeout:   3 * time.Second,
	})

	wd := health.NewWatchdog(health.WatchdogOptions{
		Store:                 store,
		IPPClient:             ippClient,
		Discovery:             disc,
		AllowLoopbackForTests: true,
		RelocateGraceWindow:   100 * time.Millisecond,
		SleepLatencyThreshold: 80 * time.Millisecond,
		TickInterval:          20 * time.Millisecond,
	})

	mgr, err := NewManager(ManagerOptions{
		StateDir:              stateDir,
		Store:                 store,
		IPPClient:             ippClient,
		Discovery:             disc,
		Watchdog:              wd,
		AllowLoopbackForTests: true,
		BackoffSchedule:       []time.Duration{20 * time.Millisecond, 30 * time.Millisecond, 50 * time.Millisecond},
		BackoffJitter:         -1,
		BlockedPollInterval:   25 * time.Millisecond,
		MonitorPollInterval:   20 * time.Millisecond,
		CancelTimeout:         2 * time.Second,
		PreflightTimeout:      4 * time.Second,
		RelocateTimeout:       1 * time.Second,
	})
	if err != nil {
		t.Fatalf("NewManager: %v", err)
	}
	t.Cleanup(func() {
		wd.Stop()
		_ = mgr.Close()
	})

	return &chaosHarness{
		stateDir:  stateDir,
		store:     store,
		disc:      disc,
		ippClient: ippClient,
		watchdog:  wd,
		mgr:       mgr,
		printerID: printerID,
	}
}

func waitForJobState(t *testing.T, mgr *Manager, jobID string, want JobState, timeout time.Duration) Job {
	t.Helper()
	deadline := time.Now().Add(timeout)
	for time.Now().Before(deadline) {
		j, ok := mgr.GetJob(jobID)
		if ok && j.State == want {
			return j
		}
		time.Sleep(15 * time.Millisecond)
	}
	j, _ := mgr.GetJob(jobID)
	t.Fatalf("timed out waiting for job %s state %s; last state=%s msg=%q", jobID, want, j.State, j.StatusMessage)
	return j
}

func TestPayloadStoreQuotasAndOrphanGC(t *testing.T) {
	dir := t.TempDir()
	// Small quotas for fast deterministic testing: 1 KiB per-job, 2 KiB total spool.
	ps, err := NewPayloadStore(dir, 1024, 2048)
	if err != nil {
		t.Fatalf("NewPayloadStore: %v", err)
	}
	defer ps.Close()

	// Exceed per-job limit -> ErrJobTooLarge, zero files left behind.
	_, _, err = ps.WriteJob("job_toolarge", bytes.NewReader(bytes.Repeat([]byte("A"), 2048)))
	if !errors.Is(err, ErrJobTooLarge) {
		t.Fatalf("expected ErrJobTooLarge, got %v", err)
	}
	if ps.HasJobFiles("job_toolarge") {
		t.Fatal("oversized job left files on disk")
	}

	// Write valid job 1 (700B plaintext -> ~800B enc + key).
	if _, _, err := ps.WriteJob("job_ok1", bytes.NewReader(bytes.Repeat([]byte("B"), 700))); err != nil {
		t.Fatalf("WriteJob job_ok1: %v", err)
	}
	// Exceed total spool quota -> ErrSpoolQuotaExceeded.
	_, _, err = ps.WriteJob("job_quota", bytes.NewReader(bytes.Repeat([]byte("C"), 1000)))
	if !errors.Is(err, ErrSpoolQuotaExceeded) {
		// Might fit depending on DPAPI key blob size; add one more if it fit.
		if err != nil {
			t.Fatalf("expected ErrSpoolQuotaExceeded, got %v", err)
		}
		_, _, err = ps.WriteJob("job_quota2", bytes.NewReader(bytes.Repeat([]byte("D"), 1000)))
		if !errors.Is(err, ErrSpoolQuotaExceeded) {
			t.Fatalf("expected ErrSpoolQuotaExceeded on second write, got %v", err)
		}
	}

	// Backdate job_ok1 files by 25 hours and verify 24h orphan TTL GC wipes them cleanly.
	oldTime := time.Now().UTC().Add(-25 * time.Hour)
	_ = os.Chtimes(ps.EncPath("job_ok1"), oldTime, oldTime)
	_ = os.Chtimes(ps.KeyPath("job_ok1"), oldTime, oldTime)

	wiped, err := ps.GarbageCollect(func(id string) bool { return false }, DefaultOrphanTTL, time.Now().UTC())
	if err != nil {
		t.Fatalf("GarbageCollect: %v", err)
	}
	if wiped < 1 || ps.HasJobFiles("job_ok1") {
		t.Fatalf("expected orphan job_ok1 wiped by 24h GC; wiped=%d hasFiles=%v", wiped, ps.HasJobFiles("job_ok1"))
	}
}

// Chaos 1: DHCP IP/Port shift mid-queue -> rebinds via printer-uuid with zero lost pages.
func TestChaos1_DHCPIPPortShiftRebind(t *testing.T) {
	mp, err := mockprinter.Start(mockprinter.ProfileHPSmartTank())
	if err != nil {
		t.Fatalf("Start mockprinter: %v", err)
	}
	defer mp.Close()

	h := newChaosHarness(t, mp, true)

	// Shift port BEFORE job submission (simulating DHCP port/IP change while idle).
	oldPort := mp.PrimaryPort()
	newPort, err := mp.MoveToNewPort()
	if err != nil {
		t.Fatalf("MoveToNewPort: %v", err)
	}
	if newPort == oldPort {
		t.Fatalf("expected new port != old port %d", oldPort)
	}

	pwg := makeTestPWGRaster(t, 2)
	job, err := h.mgr.Submit(context.Background(), h.printerID, "Chaos1 Shift Doc", raster.FormatPWGRaster, raster.JobOptions{
		ColorMode: raster.ColorModeColor,
		Copies:    1,
	}, bytes.NewReader(pwg))
	if err != nil {
		t.Fatalf("Submit: %v", err)
	}

	doneJob := waitForJobState(t, h.mgr, job.ID, StateCompleted, 8*time.Second)
	if doneJob.State != StateCompleted {
		t.Fatalf("expected Completed, got %s", doneJob.State)
	}
	if h.mgr.PayloadStore().HasJobFiles(job.ID) {
		t.Fatal("expected cryptographic wipe after completion")
	}

	captured := mp.CapturedJobs()
	if len(captured) != 1 {
		t.Fatalf("expected 1 captured job after port shift, got %d", len(captured))
	}
	if len(captured[0].DecodedPages) != 2 {
		t.Fatalf("expected 2 decoded pages (zero lost pages), got %d", len(captured[0].DecodedPages))
	}
}

// Chaos 2: DHCP IP collision (wrong printer-uuid) -> pre-flight aborts; zero pages leaked.
func TestChaos2_DHCPIPCollisionAbortsPreflight(t *testing.T) {
	mp, err := mockprinter.Start(mockprinter.ProfileHPSmartTank())
	if err != nil {
		t.Fatalf("Start mockprinter: %v", err)
	}
	defer mp.Close()

	// Disable discovery prober during collision phase so imposter stays the only endpoint.
	var (
		mu             sync.Mutex
		allowDiscovery bool
	)
	prober := discovery.ProberFunc(func(context.Context) ([]identity.Observation, error) {
		mu.Lock()
		ok := allowDiscovery
		mu.Unlock()
		if !ok || !mp.IsOnline() {
			return nil, nil
		}
		return mp.Observations(), nil
	})
	h := newChaosHarness(t, mp, true, prober)

	// Imposter answers at the paired IP with a completely different printer-uuid.
	mp.SetOverrideUUID("99999999-8888-4777-8666-555555555555")

	pwg := makeTestPWGRaster(t, 1)
	job, err := h.mgr.Submit(context.Background(), h.printerID, "Confidential Payroll", raster.FormatPWGRaster, raster.JobOptions{
		ColorMode: raster.ColorModeColor,
		Copies:    1,
	}, bytes.NewReader(pwg))
	if err != nil {
		t.Fatalf("Submit: %v", err)
	}

	// Wait until job enters BackoffWait (having aborted pre-flight on UUID mismatch).
	waitForJobState(t, h.mgr, job.ID, StateBackoffWait, 5*time.Second)

	// CRITICAL INVARIANT: Zero pages leaked to imposter!
	if got := len(mp.CapturedJobs()); got != 0 {
		t.Fatalf("CONFIDENTIAL LEAK: imposter received %d jobs, expected 0", got)
	}

	// Now real printer moves to a new port with its authentic UUID and becomes discoverable.
	mp.SetOverrideUUID("")
	if _, err := mp.MoveToNewPort(); err != nil {
		t.Fatalf("MoveToNewPort: %v", err)
	}
	mu.Lock()
	allowDiscovery = true
	mu.Unlock()
	h.disc.PublishHello(mp.Observation())

	waitForJobState(t, h.mgr, job.ID, StateCompleted, 8*time.Second)
	if got := len(mp.CapturedJobs()); got != 1 {
		t.Fatalf("expected 1 job printed on real printer after recovery, got %d", got)
	}
}

// Chaos 3: Wi-Fi deep sleep (SleepDelay) -> Watchdog reports Sleeping, wakes & prints cleanly.
func TestChaos3_WiFiDeepSleepWakesAndPrints(t *testing.T) {
	mp, err := mockprinter.Start(mockprinter.ProfileHPSmartTank())
	if err != nil {
		t.Fatalf("Start mockprinter: %v", err)
	}
	defer mp.Close()

	h := newChaosHarness(t, mp, true)

	mp.SetPrinterState(mockprinter.PrinterStateIdle, "sleep")
	mp.SetSleepDelay(150 * time.Millisecond)

	snap, err := h.watchdog.ProbeNow(context.Background(), h.printerID)
	if err != nil {
		t.Fatalf("ProbeNow sleeping printer: %v", err)
	}
	if snap.State != health.StateSleeping {
		t.Fatalf("expected health.StateSleeping, got %s", snap.State)
	}

	pwg := makeTestPWGRaster(t, 1)
	job, err := h.mgr.Submit(context.Background(), h.printerID, "Wake Print", raster.FormatPWGRaster, raster.JobOptions{
		ColorMode: raster.ColorModeColor,
		Copies:    1,
	}, bytes.NewReader(pwg))
	if err != nil {
		t.Fatalf("Submit: %v", err)
	}

	waitForJobState(t, h.mgr, job.ID, StateCompleted, 8*time.Second)
	if len(mp.CapturedJobs()) != 1 {
		t.Fatalf("expected 1 captured job after wake, got %d", len(mp.CapturedJobs()))
	}
}

// Chaos 4: HP Smart Tank quirks (RejectChunked, FailExpect100, CloseKeepAliveEarly,
// DisableCreateJob 0x0501 fallback, media-empty-error BlockedWait cycle).
func TestChaos4_HPSmartTankQuirksAndMediaEmptyRecovery(t *testing.T) {
	mp, err := mockprinter.Start(mockprinter.ProfileHPSmartTank())
	if err != nil {
		t.Fatalf("Start mockprinter: %v", err)
	}
	defer mp.Close()

	mp.SetRejectChunked(true)
	mp.SetFailExpect100(true)
	mp.SetCloseKeepAliveEarly(true)
	mp.SetDisableCreateJob(true)
	mp.SetPrinterState(mockprinter.PrinterStateStopped, "media-empty-error")

	h := newChaosHarness(t, mp, true)

	pwg := makeTestPWGRaster(t, 1)
	job, err := h.mgr.Submit(context.Background(), h.printerID, "HP Quirk Doc", raster.FormatPWGRaster, raster.JobOptions{
		ColorMode: raster.ColorModeColor,
		Copies:    1,
	}, bytes.NewReader(pwg))
	if err != nil {
		t.Fatalf("Submit: %v", err)
	}

	// Must hold safely in BlockedWait while out of paper, keeping encrypted payload intact.
	blocked := waitForJobState(t, h.mgr, job.ID, StateBlockedWait, 5*time.Second)
	if blocked.StatusMessage == "" {
		t.Fatal("expected actionable status message in BlockedWait")
	}
	if !h.mgr.PayloadStore().HasJobFiles(job.ID) {
		t.Fatal("encrypted spool payload must remain intact during BlockedWait")
	}

	// User loads paper -> auto-resumes, falls back from Create-Job 0x0501 to Print-Job!
	mp.SetPrinterState(mockprinter.PrinterStateIdle, "none")

	waitForJobState(t, h.mgr, job.ID, StateCompleted, 8*time.Second)

	captured := mp.CapturedJobs()
	if len(captured) != 1 {
		t.Fatalf("expected 1 captured job, got %d", len(captured))
	}
	if captured[0].ChunkedRequest {
		t.Fatal("HP Smart Tank MUST NOT receive chunked Transfer-Encoding")
	}
	if captured[0].HadExpect100 {
		t.Fatal("HP Smart Tank MUST NOT receive Expect: 100-continue")
	}
	if mp.RequestCount(goipp.OpPrintJob) < 1 {
		t.Fatal("expected automatic fallback to Print-Job on 0x0501")
	}
}

// Chaos 5: Mid-stream TCP drop reconciliation (drop_after_complete => zero duplicate;
// drop_after_abort => clean retry; RAW 9100 mid-stream error => NeedsUserConfirm).
func TestChaos5_MidStreamTCPDropReconciliation(t *testing.T) {
	t.Run("DropAfterCompleteZeroDuplicate", func(t *testing.T) {
		mp, err := mockprinter.Start(mockprinter.ProfileHPSmartTank())
		if err != nil {
			t.Fatalf("Start mockprinter: %v", err)
		}
		defer mp.Close()

		mp.SetMidStreamDropOnce(mockprinter.MidStreamDropAfterComplete)
		h := newChaosHarness(t, mp, true)

		pwg := makeTestPWGRaster(t, 1)
		job, err := h.mgr.Submit(context.Background(), h.printerID, "Reconcile Complete", raster.FormatPWGRaster, raster.JobOptions{
			ColorMode: raster.ColorModeColor,
			Copies:    1,
		}, bytes.NewReader(pwg))
		if err != nil {
			t.Fatalf("Submit: %v", err)
		}

		waitForJobState(t, h.mgr, job.ID, StateCompleted, 8*time.Second)

		if got := mp.RequestCount(goipp.OpCreateJob); got != 1 {
			t.Fatalf("DUPLICATE PRINT DETECTED: Create-Job called %d times, want 1", got)
		}
		if got := len(mp.CapturedJobs()); got != 1 {
			t.Fatalf("expected exactly 1 captured job (zero duplicate), got %d", got)
		}
	})

	t.Run("DropAfterAbortCleanRetry", func(t *testing.T) {
		mp, err := mockprinter.Start(mockprinter.ProfileHPSmartTank())
		if err != nil {
			t.Fatalf("Start mockprinter: %v", err)
		}
		defer mp.Close()

		mp.SetMidStreamDropOnce(mockprinter.MidStreamDropAfterAbort)
		h := newChaosHarness(t, mp, true)

		pwg := makeTestPWGRaster(t, 1)
		job, err := h.mgr.Submit(context.Background(), h.printerID, "Reconcile Abort Retry", raster.FormatPWGRaster, raster.JobOptions{
			ColorMode: raster.ColorModeColor,
			Copies:    1,
		}, bytes.NewReader(pwg))
		if err != nil {
			t.Fatalf("Submit: %v", err)
		}

		waitForJobState(t, h.mgr, job.ID, StateCompleted, 8*time.Second)

		if got := mp.RequestCount(goipp.OpCreateJob); got < 2 {
			t.Fatalf("expected retry Create-Job after drop_after_abort, count=%d", got)
		}
		if got := len(mp.CapturedJobs()); got != 1 {
			t.Fatalf("expected 1 successful captured job after clean retry, got %d", got)
		}
	})

	t.Run("RAW9100DropNeedsUserConfirmAndConfirmRetry", func(t *testing.T) {
		// Create a listener that accepts preflight TCP check #1 and immediately drops
		// before RAW 9100 stream #2 so the job pauses in StateNeedsUserConfirm.
		ln, err := net.Listen("tcp4", "127.0.0.1:0")
		if err != nil {
			t.Fatalf("listen: %v", err)
		}
		dropPort := uint16(ln.Addr().(*net.TCPAddr).Port)
		go func() {
			c, acceptErr := ln.Accept()
			if acceptErr == nil {
				_ = c.Close()
			}
			_ = ln.Close()
		}()

		mp, err := mockprinter.Start(mockprinter.ProfileLegacyRAW9100())
		if err != nil {
			t.Fatalf("Start legacy RAW 9100 mock: %v", err)
		}
		defer mp.Close()

		stateDir := t.TempDir()
		store := identity.NewStore(filepath.Join(stateDir, "printers.json"))
		obs := mp.Observation()
		obs.Endpoint = identity.Endpoint{
			Transport: identity.TransportRAW9100,
			Host:      "127.0.0.1",
			Port:      dropPort,
		}
		res, err := store.RecordObservation(obs)
		if err != nil {
			t.Fatalf("RecordObservation: %v", err)
		}
		printerID := res.Record.ID

		mgr, err := NewManager(ManagerOptions{
			StateDir:              stateDir,
			Store:                 store,
			AllowLoopbackForTests: true,
			ExtraAllowedPorts:     []uint16{dropPort, mp.RAWPort()},
			BackoffSchedule:       []time.Duration{20 * time.Millisecond},
			BackoffJitter:         -1,
		})
		if err != nil {
			t.Fatalf("NewManager: %v", err)
		}
		defer mgr.Close()

		pwg := makeTestPWGRaster(t, 1)
		job, err := mgr.Submit(context.Background(), printerID, "RAW 9100 Drop Doc", raster.FormatPWGRaster, raster.JobOptions{
			ColorMode: raster.ColorModeGrayscale,
			Copies:    1,
		}, bytes.NewReader(pwg))
		if err != nil {
			t.Fatalf("Submit: %v", err)
		}

		waitForJobState(t, mgr, job.ID, StateNeedsUserConfirm, 5*time.Second)

		// Point printer at live mock RAW 9100 port and confirm retry!
		rec, _ := store.Get(printerID)
		rec.Endpoints = []identity.Endpoint{{
			Transport: identity.TransportRAW9100,
			Host:      "127.0.0.1",
			Port:      mp.RAWPort(),
		}}
		if err := store.Upsert(rec); err != nil {
			t.Fatalf("Upsert live RAW endpoint: %v", err)
		}

		if err := mgr.ConfirmRetry(context.Background(), job.ID); err != nil {
			t.Fatalf("ConfirmRetry: %v", err)
		}
		waitForJobState(t, mgr, job.ID, StateCompleted, 8*time.Second)
		if got := len(mp.CapturedJobs()); got != 1 {
			t.Fatalf("expected 1 RAW 9100 job captured after ConfirmRetry, got %d", got)
		}
	})
}

// Chaos 6: Truthful Offline & recovery (Offline=true -> 5/offline-report;
// RestartOnNewPort() -> Ready + automatically drains queued WAL job).
func TestChaos6_TruthfulOfflineAndAutoDrainRecovery(t *testing.T) {
	mp, err := mockprinter.Start(mockprinter.ProfileHPSmartTank())
	if err != nil {
		t.Fatalf("Start mockprinter: %v", err)
	}
	defer mp.Close()

	h := newChaosHarness(t, mp, true)
	h.watchdog.Start(context.Background())

	// Verify initial Ready.
	snap, err := h.watchdog.ProbeNow(context.Background(), h.printerID)
	if err != nil || snap.State != health.StateReady {
		t.Fatalf("initial Ready expected, got %+v err=%v", snap, err)
	}

	// Power off mock printer -> Relocating -> Offline (5/offline-report).
	if err := mp.SetOffline(true); err != nil {
		t.Fatalf("SetOffline(true): %v", err)
	}
	_, _ = h.watchdog.ProbeNow(context.Background(), h.printerID)
	time.Sleep(130 * time.Millisecond)
	snap, _ = h.watchdog.ProbeNow(context.Background(), h.printerID)
	if snap.State != health.StateOffline {
		t.Fatalf("expected StateOffline past grace window, got %s", snap.State)
	}
	ippState, ippReasons, accepting := health.ToLoopbackIPP(snap)
	if ippState != 5 || len(ippReasons) != 1 || ippReasons[0] != "offline-report" || !accepting {
		t.Fatalf("expected loopback 5/offline-report accepting=true, got %d %v %v", ippState, ippReasons, accepting)
	}

	// Spool job via ipp.JobSink while printer is offline (must accept cleanly into WAL!).
	pwg := makeTestPWGRaster(t, 1)
	localID, err := h.mgr.CreateLocalJob(context.Background(), ipp.IncomingJob{
		PrinterSlug:    h.printerID,
		JobName:        "Offline Queued Doc",
		DocumentFormat: raster.FormatPWGRaster,
		ColorMode:      "color",
		NumberUp:       1,
		Copies:         1,
	})
	if err != nil {
		t.Fatalf("CreateLocalJob while offline: %v", err)
	}
	if err := h.mgr.SubmitJobDocument(context.Background(), h.printerID, localID, raster.FormatPWGRaster, bytes.NewReader(pwg)); err != nil {
		t.Fatalf("SubmitJobDocument while offline: %v", err)
	}

	jobs := h.mgr.ListJobs(h.printerID)
	if len(jobs) != 1 {
		t.Fatalf("expected 1 queued job, got %d", len(jobs))
	}
	waitForJobState(t, h.mgr, jobs[0].ID, StateBackoffWait, 5*time.Second)

	// Printer comes back online on a brand-new port!
	if _, err := mp.RestartOnNewPort(); err != nil {
		t.Fatalf("RestartOnNewPort: %v", err)
	}
	h.disc.PublishHello(mp.Observation())

	// Both Watchdog -> Ready AND WAL drains automatically!
	waitForJobState(t, h.mgr, jobs[0].ID, StateCompleted, 8*time.Second)

	deadline := time.Now().Add(3 * time.Second)
	for time.Now().Before(deadline) {
		if h.watchdog.Snapshot(h.printerID).State == health.StateReady {
			break
		}
		time.Sleep(20 * time.Millisecond)
	}
	if st := h.watchdog.Snapshot(h.printerID).State; st != health.StateReady {
		t.Fatalf("expected Watchdog Ready after RestartOnNewPort, got %s", st)
	}
	if len(mp.CapturedJobs()) != 1 {
		t.Fatalf("expected 1 drained job on mock printer, got %d", len(mp.CapturedJobs()))
	}
}

// Chaos 7: Double-imposition guard (number-up=1 vs number-up=4 -> DownstreamNUp=1),
// copy unrolling on CP1, and Guided Manual Duplex Pass 1 -> ManualDuplexWait -> Pass 2.
func TestChaos7_DoubleImpositionCopyUnrollAndManualDuplex(t *testing.T) {
	t.Run("DoubleImpositionGuard", func(t *testing.T) {
		mp, err := mockprinter.Start(mockprinter.ProfileHPSmartTank())
		if err != nil {
			t.Fatalf("Start mockprinter: %v", err)
		}
		defer mp.Close()
		h := newChaosHarness(t, mp, true)

		pwg4 := makeTestPWGRaster(t, 4)

		// number-up=1: skip imposition -> 4 pages, downstream number-up=1.
		j1, err := h.mgr.Submit(context.Background(), h.printerID, "NUp1", raster.FormatPWGRaster, raster.JobOptions{
			ColorMode: raster.ColorModeColor,
			NUp:       1,
			Copies:    1,
		}, bytes.NewReader(pwg4))
		if err != nil {
			t.Fatalf("Submit NUp1: %v", err)
		}
		waitForJobState(t, h.mgr, j1.ID, StateCompleted, 8*time.Second)

		// number-up=4: impose ONCE onto 1 sheet AND send downstream number-up=1 (F1!).
		j4, err := h.mgr.Submit(context.Background(), h.printerID, "NUp4", raster.FormatPWGRaster, raster.JobOptions{
			ColorMode: raster.ColorModeColor,
			NUp:       4,
			Copies:    1,
		}, bytes.NewReader(pwg4))
		if err != nil {
			t.Fatalf("Submit NUp4: %v", err)
		}
		waitForJobState(t, h.mgr, j4.ID, StateCompleted, 8*time.Second)

		caps := mp.CapturedJobs()
		if len(caps) != 2 {
			t.Fatalf("expected 2 captured jobs, got %d", len(caps))
		}
		if len(caps[0].DecodedPages) != 4 {
			t.Fatalf("NUp=1 expected 4 decoded pages, got %d", len(caps[0].DecodedPages))
		}
		if len(caps[1].DecodedPages) != 1 {
			t.Fatalf("NUp=4 expected 1 imposed sheet, got %d", len(caps[1].DecodedPages))
		}
		if gotNUp, ok := caps[1].IPPAttrs["number-up"]; !ok || fmt.Sprint(gotNUp) != "1" {
			t.Fatalf("F1 VIOLATION: downstream number-up must be 1, got %v (ok=%v)", gotNUp, ok)
		}
	})

	t.Run("CopyUnrollingOnCP1", func(t *testing.T) {
		mp, err := mockprinter.Start(mockprinter.ProfileAirPrintURF())
		if err != nil {
			t.Fatalf("Start mockprinter: %v", err)
		}
		defer mp.Close()
		h := newChaosHarness(t, mp, true)

		pwg2 := makeTestPWGRaster(t, 2)
		job, err := h.mgr.Submit(context.Background(), h.printerID, "CP1 Copies 3", raster.FormatPWGRaster, raster.JobOptions{
			ColorMode: raster.ColorModeColor,
			Copies:    3,
			Collate:   true,
		}, bytes.NewReader(pwg2))
		if err != nil {
			t.Fatalf("Submit: %v", err)
		}
		waitForJobState(t, h.mgr, job.ID, StateCompleted, 8*time.Second)

		caps := mp.CapturedJobs()
		if len(caps) != 1 {
			t.Fatalf("expected 1 captured job, got %d", len(caps))
		}
		if caps[0].DocumentFormat != raster.FormatURF {
			t.Fatalf("expected AirPrint URF format, got %s", caps[0].DocumentFormat)
		}
		if len(caps[0].DecodedPages) != 6 {
			t.Fatalf("F5 copy unrolling expected 2*3=6 pages, got %d", len(caps[0].DecodedPages))
		}
		if gotCopies, ok := caps[0].IPPAttrs["copies"]; !ok || fmt.Sprint(gotCopies) != "1" {
			t.Fatalf("F5 VIOLATION: downstream IPP copies must be 1 after software unrolling, got %v", gotCopies)
		}
	})

	t.Run("GuidedManualDuplexPass1AndPass2", func(t *testing.T) {
		mp, err := mockprinter.Start(mockprinter.ProfileHPSmartTank())
		if err != nil {
			t.Fatalf("Start mockprinter: %v", err)
		}
		defer mp.Close()
		h := newChaosHarness(t, mp, true)

		pwg3 := makeTestPWGRaster(t, 3)
		job, err := h.mgr.Submit(context.Background(), h.printerID, "Manual Duplex 3p", raster.FormatPWGRaster, raster.JobOptions{
			ColorMode: raster.ColorModeColor,
			Duplex:    raster.DuplexManualLongEdge,
			Copies:    1,
		}, bytes.NewReader(pwg3))
		if err != nil {
			t.Fatalf("Submit manual duplex: %v", err)
		}

		// Pass 1 prints odd pages (pages 1 & 3 = 2 pages) and pauses in ManualDuplexWait.
		paused := waitForJobState(t, h.mgr, job.ID, StateManualDuplexWait, 8*time.Second)
		if !paused.ManualDuplexRemoveLastOdd {
			t.Fatal("expected ManualDuplexRemoveLastOdd=true for 3-page document")
		}
		if !h.mgr.PayloadStore().HasJobFiles(job.ID) {
			t.Fatal("encrypted spool payload must remain intact between Pass 1 and Pass 2")
		}
		caps := mp.CapturedJobs()
		if len(caps) != 1 || len(caps[0].DecodedPages) != 2 {
			t.Fatalf("Pass 1 expected 1 job with 2 odd pages, got %d jobs", len(caps))
		}

		// User flips stack and triggers Pass 2 (fresh pre-flight + even page 2 = 1 page).
		if err := h.mgr.ResumeManualDuplex(context.Background(), job.ID); err != nil {
			t.Fatalf("ResumeManualDuplex: %v", err)
		}
		waitForJobState(t, h.mgr, job.ID, StateCompleted, 8*time.Second)

		caps = mp.CapturedJobs()
		if len(caps) != 2 || len(caps[1].DecodedPages) != 1 {
			t.Fatalf("Pass 2 expected 2 total jobs with 1 even page in Pass 2, got %d jobs", len(caps))
		}
		if h.mgr.PayloadStore().HasJobFiles(job.ID) {
			t.Fatal("expected cryptographic wipe after Pass 2 completion")
		}
	})
}

// Chaos 8: Cancel-during-stream (Cancel-Job + crypto wipe), WAL truncated-tail
// crash recovery, IPPS TOFU RotateCert() hard-pause + RetrustCertAndResume,
// and plaintext-absence assertion on encrypted .enc disk file.
func TestChaos8_CancelStreamWALRecoveryTOFUAndNoPlaintext(t *testing.T) {
	t.Run("CancelDuringStreamAndCryptoWipe", func(t *testing.T) {
		mp, err := mockprinter.Start(mockprinter.ProfileHPSmartTank())
		if err != nil {
			t.Fatalf("Start mockprinter: %v", err)
		}
		defer mp.Close()

		// Delay Send-Document response enough for us to cancel cleanly mid-stream right after Create-Job!
		mp.SetSleepDelay(250 * time.Millisecond)
		h := newChaosHarness(t, mp, true)

		streamStarted := make(chan int, 1)
		unsub := h.mgr.Subscribe(func(j Job) {
			if j.State == StateStreaming && j.RemoteJobID > 0 {
				select {
				case streamStarted <- j.RemoteJobID:
				default:
				}
			}
		})
		defer unsub()

		pwg := makeTestPWGRaster(t, 2)
		job, err := h.mgr.Submit(context.Background(), h.printerID, "Cancel Mid Stream", raster.FormatPWGRaster, raster.JobOptions{
			ColorMode: raster.ColorModeColor,
			Copies:    1,
		}, bytes.NewReader(pwg))
		if err != nil {
			t.Fatalf("Submit: %v", err)
		}

		var remoteID int
		select {
		case remoteID = <-streamStarted:
		case <-time.After(5 * time.Second):
			t.Fatal("timed out waiting for job to reach StateStreaming with RemoteJobID")
		}

		// Clear SleepDelay so Cancel-Job executes swiftly.
		mp.SetSleepDelay(0)
		if err := h.mgr.Cancel(context.Background(), job.ID); err != nil {
			t.Fatalf("Cancel: %v", err)
		}

		waitForJobState(t, h.mgr, job.ID, StateCanceled, 5*time.Second)

		if h.mgr.PayloadStore().HasJobFiles(job.ID) {
			t.Fatal("cancel MUST cryptographically wipe .enc and .key files (zero leftovers)")
		}
		canceledIDs := mp.CanceledJobIDs()
		found := false
		for _, id := range canceledIDs {
			if id == remoteID {
				found = true
				break
			}
		}
		if !found {
			t.Fatalf("expected IPP Cancel-Job for remoteID=%d, mock canceled=%v", remoteID, canceledIDs)
		}
	})

	t.Run("WALTruncatedTailCrashRecovery", func(t *testing.T) {
		mp, err := mockprinter.Start(mockprinter.ProfileHPSmartTank())
		if err != nil {
			t.Fatalf("Start mockprinter: %v", err)
		}
		defer mp.Close()

		// Keep printer offline while writing WAL record so job stays spooled on disk.
		if err := mp.SetOffline(true); err != nil {
			t.Fatalf("SetOffline: %v", err)
		}

		stateDir := t.TempDir()
		store := identity.NewStore(filepath.Join(stateDir, "printers.json"))
		res, err := store.RecordObservation(mp.Observation())
		if err != nil {
			t.Fatalf("RecordObservation: %v", err)
		}
		printerID := res.Record.ID
		rec, _ := store.Get(printerID)
		rec.PinnedSPKI = mp.SPKI()
		_ = store.Upsert(rec)

		disc := discovery.NewManager()
		disc.AllowLoopbackForTests = true
		disc.SubnetMinInterval = -1
		disc.BrowseMDNSFunc = func(context.Context, discovery.MDNSOptions) ([]identity.Observation, error) { return nil, nil }
		disc.DiscoverWSDFunc = func(context.Context, discovery.WSDOptions) ([]identity.Observation, error) { return nil, nil }
		disc.LookupIPByMACFunc = func(string) ([]netip.Addr, error) { return nil, nil }
		disc.ExtraProbers = []discovery.Prober{
			discovery.ProberFunc(func(context.Context) ([]identity.Observation, error) {
				if !mp.IsOnline() {
					return nil, nil
				}
				return mp.Observations(), nil
			}),
		}

		mgr1, err := NewManager(ManagerOptions{
			StateDir:              stateDir,
			Store:                 store,
			Discovery:             disc,
			AllowLoopbackForTests: true,
			BackoffSchedule:       []time.Duration{50 * time.Millisecond},
			BackoffJitter:         -1,
		})
		if err != nil {
			t.Fatalf("NewManager #1: %v", err)
		}

		pwg := makeTestPWGRaster(t, 1)
		job, err := mgr1.Submit(context.Background(), printerID, "Crash Recovery Doc", raster.FormatPWGRaster, raster.JobOptions{
			ColorMode: raster.ColorModeColor,
			Copies:    1,
		}, bytes.NewReader(pwg))
		if err != nil {
			t.Fatalf("Submit: %v", err)
		}
		waitForJobState(t, mgr1, job.ID, StateBackoffWait, 5*time.Second)

		// Simulate power-loss shutdown and append a truncated incomplete JSON line to wal.ndjson.
		if err := mgr1.Close(); err != nil {
			t.Fatalf("mgr1.Close: %v", err)
		}
		walPath := filepath.Join(stateDir, "spool", "wal.ndjson")
		wf, err := os.OpenFile(walPath, os.O_WRONLY|os.O_APPEND, 0o600)
		if err != nil {
			t.Fatalf("open wal for corruption: %v", err)
		}
		_, _ = wf.WriteString(`{"schema_version":1,"type":"StateCha`)
		_ = wf.Close()

		// Bring printer online and restart Manager -> must recover cleanly without wedging!
		if _, err := mp.RestartOnNewPort(); err != nil {
			t.Fatalf("RestartOnNewPort: %v", err)
		}

		mgr2, err := NewManager(ManagerOptions{
			StateDir:              stateDir,
			Store:                 store,
			Discovery:             disc,
			AllowLoopbackForTests: true,
			BackoffSchedule:       []time.Duration{25 * time.Millisecond},
			BackoffJitter:         -1,
			MonitorPollInterval:   20 * time.Millisecond,
		})
		if err != nil {
			t.Fatalf("NewManager #2 after truncated tail failed: %v", err)
		}
		defer mgr2.Close()

		if !mgr2.WALRecoveredTail() {
			t.Fatal("expected WALRecoveredTail()==true after crash-safe truncation")
		}

		waitForJobState(t, mgr2, job.ID, StateCompleted, 8*time.Second)
		if len(mp.CapturedJobs()) != 1 {
			t.Fatalf("expected recovered job to drain cleanly, captured=%d", len(mp.CapturedJobs()))
		}
	})

	t.Run("IPPSTOFURotateCertHardPauseAndRetrust", func(t *testing.T) {
		mp, err := mockprinter.Start(mockprinter.ProfileHPSmartTank())
		if err != nil {
			t.Fatalf("Start mockprinter: %v", err)
		}
		defer mp.Close()

		h := newChaosHarness(t, mp, true)

		// Rotate TLS certificate to simulate MitM or firmware factory reset.
		newSPKI, err := mp.RotateCert()
		if err != nil {
			t.Fatalf("RotateCert: %v", err)
		}

		pwg := makeTestPWGRaster(t, 1)
		job, err := h.mgr.Submit(context.Background(), h.printerID, "TOFU Protected Doc", raster.FormatPWGRaster, raster.JobOptions{
			ColorMode: raster.ColorModeColor,
			Copies:    1,
		}, bytes.NewReader(pwg))
		if err != nil {
			t.Fatalf("Submit: %v", err)
		}

		paused := waitForJobState(t, h.mgr, job.ID, StateCertMismatchPaused, 5*time.Second)
		if paused.CertMismatchSPKI != newSPKI {
			t.Fatalf("expected CertMismatchSPKI=%s, got %s", newSPKI, paused.CertMismatchSPKI)
		}
		// ZERO silent downgrade to plaintext HTTP IPP!
		if len(mp.CapturedJobs()) != 0 {
			t.Fatalf("SECURITY VIOLATION: cert mismatch must NOT downgrade to plaintext; captured=%d", len(mp.CapturedJobs()))
		}

		// Reject wrong SPKI on re-trust.
		if err := h.mgr.RetrustCertAndResume(context.Background(), h.printerID, "0000000000000000000000000000000000000000000000000000000000000000"); err == nil {
			t.Fatal("expected RetrustCertAndResume to reject mismatched expectedSPKI")
		}

		// Explicit user confirmation with exact new SPKI resumes and prints securely over IPPS!
		if err := h.mgr.RetrustCertAndResume(context.Background(), h.printerID, newSPKI); err != nil {
			t.Fatalf("RetrustCertAndResume: %v", err)
		}
		waitForJobState(t, h.mgr, job.ID, StateCompleted, 8*time.Second)

		caps := mp.CapturedJobs()
		if len(caps) != 1 || caps[0].Transport != "ipps" {
			t.Fatalf("expected 1 job printed over IPPS after re-trust, got %+v", caps)
		}
	})

	t.Run("PlaintextAbsenceOnEncryptedDiskSpool", func(t *testing.T) {
		mp, err := mockprinter.Start(mockprinter.ProfileHPSmartTank())
		if err != nil {
			t.Fatalf("Start mockprinter: %v", err)
		}
		defer mp.Close()

		// Hold job in BlockedWait so we can inspect the on-disk .enc file while queued.
		mp.SetPrinterState(mockprinter.PrinterStateStopped, "door-open")
		h := newChaosHarness(t, mp, true)

		const secretSentinel = "TOP-SECRET-PAYROLL-SSN-987-65-4321-CONFIDENTIAL"
		job, err := h.mgr.Submit(context.Background(), h.printerID, "Secret Memo", raster.FormatTextPlain, raster.JobOptions{
			ColorMode: raster.ColorModeGrayscale,
			Copies:    1,
		}, bytes.NewBufferString(secretSentinel+"\nConfidential line 2\n"))
		if err != nil {
			t.Fatalf("Submit: %v", err)
		}

		waitForJobState(t, h.mgr, job.ID, StateBlockedWait, 5*time.Second)

		encBytes, err := os.ReadFile(h.mgr.PayloadStore().EncPath(job.ID))
		if err != nil {
			t.Fatalf("ReadFile(.enc): %v", err)
		}
		if len(encBytes) == 0 {
			t.Fatal("expected non-empty encrypted .enc file")
		}
		if bytes.Contains(encBytes, []byte(secretSentinel)) {
			t.Fatal("F7 VIOLATION: plaintext document sentinel found in .enc spool file!")
		}

		// Clear door-open -> prints and cryptographically wipes .enc/.key!
		mp.SetPrinterState(mockprinter.PrinterStateIdle, "none")
		waitForJobState(t, h.mgr, job.ID, StateCompleted, 8*time.Second)
		if h.mgr.PayloadStore().HasJobFiles(job.ID) {
			t.Fatal("expected cryptographic erasure of .enc and .key after completion")
		}
	})
}

func TestConcurrencyInvariantPerPrinterSerialization(t *testing.T) {
	mp1, err := mockprinter.Start(mockprinter.ProfileHPSmartTank())
	if err != nil {
		t.Fatalf("Start mp1: %v", err)
	}
	defer mp1.Close()

	prof2 := mockprinter.ProfileAirPrintURF()
	mp2, err := mockprinter.Start(prof2)
	if err != nil {
		t.Fatalf("Start mp2: %v", err)
	}
	defer mp2.Close()

	h := newChaosHarness(t, mp1, true)
	res2, err := h.store.RecordObservation(mp2.Observation())
	if err != nil {
		t.Fatalf("RecordObservation mp2: %v", err)
	}
	p2ID := res2.Record.ID
	rec2, _ := h.store.Get(p2ID)
	rec2.PinnedSPKI = mp2.SPKI()
	_ = h.store.Upsert(rec2)

	pwg := makeTestPWGRaster(t, 1)

	// Submit 3 jobs to printer 1 and 2 jobs to printer 2 concurrently.
	var ids1, ids2 []string
	for i := 0; i < 3; i++ {
		j, err := h.mgr.Submit(context.Background(), h.printerID, fmt.Sprintf("P1-Job-%d", i+1), raster.FormatPWGRaster, raster.JobOptions{
			ColorMode: raster.ColorModeColor,
			Copies:    1,
		}, bytes.NewReader(pwg))
		if err != nil {
			t.Fatalf("Submit P1-%d: %v", i, err)
		}
		ids1 = append(ids1, j.ID)
	}
	for i := 0; i < 2; i++ {
		j, err := h.mgr.Submit(context.Background(), p2ID, fmt.Sprintf("P2-Job-%d", i+1), raster.FormatPWGRaster, raster.JobOptions{
			ColorMode: raster.ColorModeColor,
			Copies:    1,
		}, bytes.NewReader(pwg))
		if err != nil {
			t.Fatalf("Submit P2-%d: %v", i, err)
		}
		ids2 = append(ids2, j.ID)
	}

	for _, id := range ids1 {
		waitForJobState(t, h.mgr, id, StateCompleted, 10*time.Second)
	}
	for _, id := range ids2 {
		waitForJobState(t, h.mgr, id, StateCompleted, 10*time.Second)
	}

	caps1 := mp1.CapturedJobs()
	if len(caps1) != 3 {
		t.Fatalf("expected 3 serialized jobs on mp1, got %d", len(caps1))
	}
	// FIFO serialization invariant on same physical printer.
	for i, wantName := range []string{"P1-Job-1", "P1-Job-2", "P1-Job-3"} {
		if caps1[i].JobName != wantName {
			t.Fatalf("mp1 job[%d] name=%q, want FIFO order %q", i, caps1[i].JobName, wantName)
		}
	}
	if len(mp2.CapturedJobs()) != 2 {
		t.Fatalf("expected 2 concurrent jobs on mp2, got %d", len(mp2.CapturedJobs()))
	}
}
