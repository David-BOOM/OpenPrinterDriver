package health

import (
	"context"
	"net"
	"net/netip"
	"sync"
	"testing"
	"time"

	"github.com/David-BOOM/OpenPrinterDriver/internal/discovery"
	"github.com/David-BOOM/OpenPrinterDriver/internal/identity"
	"github.com/David-BOOM/OpenPrinterDriver/internal/ipp"
	"github.com/David-BOOM/OpenPrinterDriver/internal/mockprinter"
)

func TestParseStateReasonsAndLoopbackTruthTable(t *testing.T) {
	t.Run("BlockingReasons", func(t *testing.T) {
		blocking, warnings, sleeping, summary := ParseStateReasons([]string{
			"media-empty-error",
			"door-open",
			"marker-supply-low-warning",
		})
		if len(blocking) != 2 {
			t.Fatalf("expected 2 blocking reasons, got %v", blocking)
		}
		if len(warnings) != 1 || warnings[0] != "marker-supply-low-warning" {
			t.Fatalf("expected 1 warning, got %v", warnings)
		}
		if sleeping {
			t.Fatal("expected isSleeping=false")
		}
		if summary == "" {
			t.Fatal("expected non-empty actionable summary")
		}
	})

	t.Run("SleepReasons", func(t *testing.T) {
		blocking, warnings, sleeping, summary := ParseStateReasons([]string{"sleep"})
		if len(blocking) != 0 || len(warnings) != 0 {
			t.Fatalf("sleep should not produce blocking/warning: %v %v", blocking, warnings)
		}
		if !sleeping {
			t.Fatal("expected isSleeping=true for sleep keyword")
		}
		if summary == "" {
			t.Fatal("expected sleep summary")
		}
	})

	t.Run("SixStateLoopbackTruthTable", func(t *testing.T) {
		cases := []struct {
			name        string
			snap        HealthSnapshot
			wantState   int
			wantReasons []string
		}{
			{
				name:        "Checking",
				snap:        HealthSnapshot{State: StateChecking},
				wantState:   3,
				wantReasons: []string{"none"},
			},
			{
				name:        "Ready",
				snap:        HealthSnapshot{State: StateReady},
				wantState:   3,
				wantReasons: []string{"none"},
			},
			{
				name:        "Printing",
				snap:        HealthSnapshot{State: StatePrinting},
				wantState:   4,
				wantReasons: []string{"none"},
			},
			{
				name:        "Sleeping",
				snap:        HealthSnapshot{State: StateSleeping},
				wantState:   3,
				wantReasons: []string{"none"},
			},
			{
				name: "AttentionWarning",
				snap: HealthSnapshot{
					State:          StateAttention,
					WarningReasons: []string{"marker-supply-low-warning"},
				},
				wantState:   3,
				wantReasons: []string{"marker-supply-low-warning"},
			},
			{
				name: "AttentionBlocking",
				snap: HealthSnapshot{
					State:           StateAttention,
					BlockingReasons: []string{"media-empty-error", "media-jam-error"},
				},
				wantState:   5,
				wantReasons: []string{"media-empty-error", "media-jam-error"},
			},
			{
				name:        "Relocating",
				snap:        HealthSnapshot{State: StateRelocating},
				wantState:   3,
				wantReasons: []string{"connecting-to-device"},
			},
			{
				name:        "Offline",
				snap:        HealthSnapshot{State: StateOffline},
				wantState:   5,
				wantReasons: []string{"offline-report"},
			},
		}

		for _, tc := range cases {
			t.Run(tc.name, func(t *testing.T) {
				st, reasons, accepting := ToLoopbackIPP(tc.snap)
				if !accepting {
					t.Fatalf("acceptingJobs MUST always be true so OS spools into WAL cleanly")
				}
				if st != tc.wantState {
					t.Fatalf("ippState=%d, want %d", st, tc.wantState)
				}
				if len(reasons) != len(tc.wantReasons) {
					t.Fatalf("ippReasons=%v, want %v", reasons, tc.wantReasons)
				}
				for i := range reasons {
					if reasons[i] != tc.wantReasons[i] {
						t.Fatalf("ippReasons[%d]=%q, want %q", i, reasons[i], tc.wantReasons[i])
					}
				}
			})
		}
	})
}

func TestNormalizeSuppliesSpecialCodesAndColors(t *testing.T) {
	ippSup := []ipp.SupplyInfo{
		{Name: "Black Ink", Type: "ink", Color: "", Level: 75, LowLevel: 10, HighLevel: 100},
		{Name: "Cyan Ink", Type: "ink", Color: "#00ffff", Level: 8, LowLevel: 10, HighLevel: 100},
		{Name: "Magenta Ink", Type: "ink", Level: 0, LowLevel: 10, HighLevel: 100},
		{Name: "Yellow Ink", Type: "ink", Level: -1, HighLevel: 100},
		{Name: "Tri-color Cartridge", Type: "ink", Level: -2, HighLevel: 100},
		{Name: "Photo Black", Type: "ink", Level: -3, HighLevel: 100},
	}

	got := NormalizeSupplies(ippSup, nil)
	if len(got) != 6 {
		t.Fatalf("expected 6 supplies, got %d", len(got))
	}

	if got[0].Level != 75 || got[0].Status != "ok" || got[0].ColorHex != "#000000" {
		t.Fatalf("unexpected Black Ink: %+v", got[0])
	}
	if got[1].Level != 8 || got[1].Status != "low" || got[1].ColorHex != "#00FFFF" {
		t.Fatalf("unexpected Cyan Ink: %+v", got[1])
	}
	if got[2].Level != 0 || got[2].Status != "empty" || got[2].ColorHex != "#FF00FF" {
		t.Fatalf("unexpected Magenta Ink: %+v", got[2])
	}
	if got[3].Level != -1 || got[3].Status != "na" || got[3].ColorHex != "#FFFF00" {
		t.Fatalf("unexpected Yellow N/A (-1): %+v", got[3])
	}
	if got[4].Level != -2 || got[4].Status != "unknown" || got[4].ColorHex != "#6366F1" {
		t.Fatalf("unexpected Tri-color Unknown (-2): %+v", got[4])
	}
	if got[5].Level != -3 || got[5].Status != "ok" || got[5].ColorHex != "#000000" {
		t.Fatalf("unexpected Photo Black OK (-3): %+v", got[5])
	}

	// SNMP fallback when IPP supplies are empty.
	snmpGot := NormalizeSupplies(nil, []discovery.SNMPSupply{
		{Index: 1, Description: "Black Toner Cartridge", Level: 500, MaxCapacity: 1000},
		{Index: 2, Description: "Waste Toner Box", Level: -3, MaxCapacity: -2},
		{Index: 3, Description: "Cyan Toner", Level: -2, MaxCapacity: 100},
		{Index: 4, Description: "Maintenance Kit", Level: -1, MaxCapacity: 100},
	})
	if len(snmpGot) != 4 {
		t.Fatalf("expected 4 SNMP supplies, got %d", len(snmpGot))
	}
	if snmpGot[0].Level != 50 || snmpGot[0].Status != "ok" || snmpGot[0].Type != "toner" || snmpGot[0].ColorHex != "#000000" {
		t.Fatalf("unexpected SNMP scaled Black Toner: %+v", snmpGot[0])
	}
	if snmpGot[1].Level != -3 || snmpGot[1].Status != "ok" || snmpGot[1].Type != "waste-toner" {
		t.Fatalf("unexpected SNMP -3 OK: %+v", snmpGot[1])
	}
	if snmpGot[2].Level != -2 || snmpGot[2].Status != "unknown" || snmpGot[2].ColorHex != "#00FFFF" {
		t.Fatalf("unexpected SNMP -2 Unknown: %+v", snmpGot[2])
	}
	if snmpGot[3].Level != -1 || snmpGot[3].Status != "na" {
		t.Fatalf("unexpected SNMP -1 N/A: %+v", snmpGot[3])
	}
}

func TestAdaptivePollingCadence(t *testing.T) {
	w := NewWatchdog(WatchdogOptions{})

	// Idle + UI closed + queue empty => 0 active polls (printer sleeps undisturbed).
	if d := w.NextPollInterval(PollCadenceInput{State: StateReady}); d != 0 {
		t.Fatalf("idle+closed UI+empty queue must return 0, got %v", d)
	}

	// Web UI open + queue empty => 45s.
	if d := w.NextPollInterval(PollCadenceInput{UIClients: 1, State: StateReady}); d != 45*time.Second {
		t.Fatalf("UI open idle expected 45s, got %v", d)
	}

	// Active job: 2s initially, 5s after 2 minutes.
	if d := w.NextPollInterval(PollCadenceInput{HasActiveJob: true, ActiveJobDuration: 10 * time.Second}); d != 2*time.Second {
		t.Fatalf("active job fast expected 2s, got %v", d)
	}
	if d := w.NextPollInterval(PollCadenceInput{HasActiveJob: true, ActiveJobDuration: 3 * time.Minute}); d != 5*time.Second {
		t.Fatalf("active job slow expected 5s, got %v", d)
	}

	// Blocked / Offline with queued jobs: 5s -> 15s -> 30s.
	for i, want := range []time.Duration{5 * time.Second, 15 * time.Second, 30 * time.Second, 30 * time.Second} {
		got := w.NextPollInterval(PollCadenceInput{
			QueuedJobs:          1,
			State:               StateOffline,
			ConsecutiveFailures: i,
		})
		if got != want {
			t.Fatalf("blocked failure %d: got %v, want %v", i, got, want)
		}
	}
}

func TestWatchdogLiveProbeSleepOfflineAndRelocate(t *testing.T) {
	mp, err := mockprinter.Start(mockprinter.ProfileHPSmartTank())
	if err != nil {
		t.Fatalf("start mockprinter: %v", err)
	}
	defer mp.Close()

	store := identity.NewStore("")
	res, err := store.RecordObservation(mp.Observation())
	if err != nil {
		t.Fatalf("record observation: %v", err)
	}
	printerID := res.Record.ID
	// Pin initial IPPS cert for TOFU verification.
	rec, _ := store.Get(printerID)
	rec.PinnedSPKI = mp.SPKI()
	if err := store.Upsert(rec); err != nil {
		t.Fatalf("upsert pinned SPKI: %v", err)
	}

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

	var (
		mu       sync.Mutex
		observed []State
	)

	w := NewWatchdog(WatchdogOptions{
		Store:                 store,
		Discovery:             disc,
		AllowLoopbackForTests: true,
		RelocateGraceWindow:   120 * time.Millisecond,
		// Wide margin so a cold TLS+IPP probe under full parallel `go test ./...`
		// CPU load never crosses the sleep-latency threshold.
		SleepLatencyThreshold: 250 * time.Millisecond,
		TickInterval:          20 * time.Millisecond,
		OnChange: func(s HealthSnapshot) {
			mu.Lock()
			observed = append(observed, s.State)
			mu.Unlock()
		},
	})

	// Cold-start must report Checking before first probe.
	if initSnap := w.Snapshot(printerID); initSnap.State != StateChecking {
		t.Fatalf("cold-start expected Checking, got %s", initSnap.State)
	}

	ctx := context.Background()

	// 1. Live Ready probe + supplies + QueueProvider.
	snap, err := w.ProbeNow(ctx, printerID)
	if err != nil {
		t.Fatalf("initial ProbeNow failed: %v", err)
	}
	if snap.State != StateReady {
		t.Fatalf("expected Ready, got %s (%s)", snap.State, snap.Summary)
	}
	if len(snap.Supplies) != 4 {
		t.Fatalf("expected 4 CMYK supplies from HP Smart Tank, got %d", len(snap.Supplies))
	}
	q, ok := w.GetQueue(printerID)
	if !ok || q.State != 3 || !q.AcceptingJobs {
		t.Fatalf("unexpected QueueInfo when Ready: %+v ok=%v", q, ok)
	}

	// 2. Sleep vs Offline: sleep reason + wake latency => StateSleeping (loopback 3/none).
	mp.SetPrinterState(mockprinter.PrinterStateIdle, "sleep")
	mp.SetSleepDelay(300 * time.Millisecond)
	snap, err = w.ProbeNow(ctx, printerID)
	if err != nil {
		t.Fatalf("sleep ProbeNow failed: %v", err)
	}
	if snap.State != StateSleeping {
		t.Fatalf("expected Sleeping, got %s", snap.State)
	}
	q, _ = w.GetQueue(printerID)
	if q.State != 3 || len(q.StateReasons) != 1 || q.StateReasons[0] != "none" {
		t.Fatalf("Sleeping must project to loopback 3/none, got %d %v", q.State, q.StateReasons)
	}

	// Clear sleep and test Attention (Blocking) on media-empty-error.
	mp.SetSleepDelay(0)
	mp.SetPrinterState(mockprinter.PrinterStateStopped, "media-empty-error")
	snap, err = w.ProbeNow(ctx, printerID)
	if err != nil {
		t.Fatalf("attention ProbeNow failed: %v", err)
	}
	if snap.State != StateAttention || len(snap.BlockingReasons) != 1 {
		t.Fatalf("expected Attention blocking, got %+v", snap)
	}
	q, _ = w.GetQueue(printerID)
	if q.State != 5 || len(q.StateReasons) != 1 || q.StateReasons[0] != "media-empty-error" {
		t.Fatalf("Blocking Attention must project to 5/media-empty-error, got %d %v", q.State, q.StateReasons)
	}

	// Restore Ready.
	mp.SetPrinterState(mockprinter.PrinterStateIdle, "none")
	snap, err = w.ProbeNow(ctx, printerID)
	if err != nil || snap.State != StateReady {
		t.Fatalf("expected Ready after clearing fault, got %+v err=%v", snap, err)
	}

	// 3. Relocating -> Ready after MoveToNewPort().
	oldPort := mp.PrimaryPort()
	newPort, err := mp.MoveToNewPort()
	if err != nil {
		t.Fatalf("MoveToNewPort failed: %v", err)
	}
	if newPort == oldPort {
		t.Fatalf("expected new port != old port (%d)", oldPort)
	}
	snap, err = w.ProbeNow(ctx, printerID)
	if err != nil {
		t.Fatalf("ProbeNow after MoveToNewPort failed: %v", err)
	}
	if snap.State != StateReady {
		t.Fatalf("expected Ready after MoveToNewPort relocation, got %s", snap.State)
	}
	if snap.ActiveEndpoint.Port != newPort {
		t.Fatalf("expected ActiveEndpoint port %d, got %d", newPort, snap.ActiveEndpoint.Port)
	}

	// Verify Relocating was emitted before Ready.
	mu.Lock()
	sawRelocating := false
	for _, st := range observed {
		if st == StateRelocating {
			sawRelocating = true
			break
		}
	}
	mu.Unlock()
	if !sawRelocating {
		t.Fatalf("expected transient StateRelocating event during port shift, observed: %v", observed)
	}

	// 4. Offline past grace window -> StateOffline (loopback 5/offline-report), then Hello wakeup -> Ready!
	if err := mp.SetOffline(true); err != nil {
		t.Fatalf("SetOffline(true): %v", err)
	}
	// First probe within grace window -> Relocating.
	snap, err = w.ProbeNow(ctx, printerID)
	if err == nil {
		t.Fatal("expected error probing offline printer")
	}
	if snap.State != StateRelocating && snap.State != StateOffline {
		t.Fatalf("expected Relocating or Offline, got %s", snap.State)
	}
	// Wait past grace window -> Offline!
	time.Sleep(150 * time.Millisecond)
	snap, _ = w.ProbeNow(ctx, printerID)
	if snap.State != StateOffline {
		t.Fatalf("expected StateOffline past grace window, got %s", snap.State)
	}
	q, _ = w.GetQueue(printerID)
	if q.State != 5 || len(q.StateReasons) != 1 || q.StateReasons[0] != "offline-report" || !q.AcceptingJobs {
		t.Fatalf("Offline must project to 5/offline-report accepting=true, got %+v", q)
	}

	// Start watchdog background loop + passive Hello instant wake on RestartOnNewPort().
	w.Start(ctx)
	defer w.Stop()

	if _, err := mp.RestartOnNewPort(); err != nil {
		t.Fatalf("RestartOnNewPort: %v", err)
	}
	disc.PublishHello(mp.Observation())

	deadline := time.Now().Add(3 * time.Second)
	for time.Now().Before(deadline) {
		if w.Snapshot(printerID).State == StateReady {
			break
		}
		time.Sleep(20 * time.Millisecond)
	}
	if st := w.Snapshot(printerID).State; st != StateReady {
		t.Fatalf("expected passive Hello to wake Offline -> Ready, got %s", st)
	}
}

func TestWatchdogCertPinMismatchHardAlert(t *testing.T) {
	mp, err := mockprinter.Start(mockprinter.ProfileHPSmartTank())
	if err != nil {
		t.Fatalf("start mockprinter: %v", err)
	}
	defer mp.Close()

	store := identity.NewStore("")
	// Record BOTH IPPS and plaintext IPP observations so we prove zero silent downgrade!
	for _, obs := range mp.Observations() {
		if _, err := store.RecordObservation(obs); err != nil {
			t.Fatalf("record observation: %v", err)
		}
	}
	recs := store.List()
	if len(recs) != 1 {
		t.Fatalf("expected 1 merged printer record, got %d", len(recs))
	}
	printerID := recs[0].ID
	rec := recs[0]
	rec.PinnedSPKI = mp.SPKI()
	if err := store.Upsert(rec); err != nil {
		t.Fatalf("upsert pinned SPKI: %v", err)
	}

	w := NewWatchdog(WatchdogOptions{
		Store:                 store,
		AllowLoopbackForTests: true,
	})

	snap, err := w.ProbeNow(context.Background(), printerID)
	if err != nil || snap.State != StateReady {
		t.Fatalf("initial IPPS probe expected Ready, got %+v err=%v", snap, err)
	}

	// Rotate cert: Watchdog MUST hard-alert with CertMismatchSPKI and NEVER fall back to HTTP IPP!
	newSPKI, err := mp.RotateCert()
	if err != nil {
		t.Fatalf("RotateCert: %v", err)
	}

	snap, err = w.ProbeNow(context.Background(), printerID)
	if err == nil {
		t.Fatal("expected ErrCertPinMismatch error after RotateCert")
	}
	if snap.State != StateAttention {
		t.Fatalf("expected StateAttention on cert mismatch, got %s", snap.State)
	}
	if snap.CertMismatchSPKI != newSPKI {
		t.Fatalf("expected CertMismatchSPKI=%s, got %s", newSPKI, snap.CertMismatchSPKI)
	}
	ippState, _, accepting := ToLoopbackIPP(snap)
	if ippState != 5 || !accepting {
		t.Fatalf("cert mismatch must project to stopped(5) accepting=true, got %d %v", ippState, accepting)
	}

	// Re-trust cert and clear mismatch -> recovers to Ready over IPPS!
	rec, _ = store.Get(printerID)
	rec.PinnedSPKI = newSPKI
	_ = store.Upsert(rec)
	w.ClearCertMismatch(printerID)

	snap, err = w.ProbeNow(context.Background(), printerID)
	if err != nil || snap.State != StateReady || snap.CertMismatchSPKI != "" {
		t.Fatalf("expected Ready after re-trust, got %+v err=%v", snap, err)
	}
}

func TestWatchdogPinnedIPPSNeverDowngradesToPlaintext(t *testing.T) {
	mp, err := mockprinter.Start(mockprinter.ProfileHPSmartTank())
	if err != nil {
		t.Fatalf("start mockprinter: %v", err)
	}
	defer mp.Close()

	ippEP, ok := mp.Endpoint(identity.TransportIPP)
	if !ok {
		t.Fatal("mock printer must expose plaintext IPP")
	}
	// Simulate the IPPS port being RST/closed by a LAN MitM: point the IPPS
	// endpoint at a loopback port that refuses connections.
	ln, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("reserve dead port: %v", err)
	}
	deadPort := uint16(ln.Addr().(*net.TCPAddr).Port)
	_ = ln.Close()

	base := mp.Observation()
	store := identity.NewStore("")
	plainObs := base
	plainObs.Endpoint = ippEP
	res, err := store.RecordObservation(plainObs)
	if err != nil {
		t.Fatalf("record IPP observation: %v", err)
	}
	printerID := res.Record.ID
	ippsObs := base
	ippsObs.Endpoint = identity.Endpoint{Transport: identity.TransportIPPS, Host: "127.0.0.1", Port: deadPort, ResourcePath: ippEP.ResourcePath}
	if _, err := store.RecordObservation(ippsObs); err != nil {
		t.Fatalf("record IPPS observation: %v", err)
	}

	w := NewWatchdog(WatchdogOptions{
		Store:                 store,
		AllowLoopbackForTests: true,
		RelocateGraceWindow:   time.Millisecond,
		ProbeTimeout:          2 * time.Second,
	})
	ctx := context.Background()

	// Control: unpinned, the plaintext IPP endpoint is reachable and healthy.
	snap, err := w.ProbeNow(ctx, printerID)
	if err != nil || snap.State != StateReady || snap.ActiveEndpoint.Transport != identity.TransportIPP {
		t.Fatalf("unpinned control expected Ready via IPP, got %+v err=%v", snap, err)
	}

	// Pin IPPS: the closed IPPS port must NEVER fall back to plaintext IPP.
	rec, _ := store.Get(printerID)
	rec.PinnedSPKI = mp.SPKI()
	if err := store.Upsert(rec); err != nil {
		t.Fatalf("upsert pinned SPKI: %v", err)
	}
	for i := 0; i < 3; i++ {
		snap, err = w.ProbeNow(ctx, printerID)
		if err == nil {
			t.Fatalf("probe %d: pinned IPPS printer with closed IPPS port must fail, got %+v", i, snap)
		}
		if snap.State == StateReady {
			t.Fatalf("probe %d: silently downgraded to plaintext: %+v", i, snap)
		}
	}

	// Passive plaintext hello (spoofable mDNS) must not attach a new endpoint.
	before, _ := store.Get(printerID)
	spoof := base
	spoof.Endpoint = identity.Endpoint{Transport: identity.TransportRAW9100, Host: "127.0.0.1", Port: 40999}
	w.handlePassiveHello(ctx, spoof)
	after, _ := store.Get(printerID)
	if len(after.Endpoints) != len(before.Endpoints) {
		t.Fatalf("plaintext hello attached endpoint to pinned record: before=%d after=%d", len(before.Endpoints), len(after.Endpoints))
	}
	for _, ep := range after.Endpoints {
		if ep.Transport == identity.TransportRAW9100 {
			t.Fatalf("plaintext RAW9100 endpoint merged onto pinned record: %+v", ep)
		}
	}
}

func TestWatchdogOmittedUUIDFailsClosed(t *testing.T) {
	prof := mockprinter.ProfileHPSmartTank()
	prof.UUID = "" // Simulate a printer that suddenly omits printer-uuid on IPP 2.0
	mp, err := mockprinter.Start(prof)
	if err != nil {
		t.Fatalf("start mockprinter: %v", err)
	}
	defer mp.Close()

	store := identity.NewStore("")
	obs := mp.Observation()
	obs.Identity.UUID = "58f93a40-6700-4a1b-9c2d-001122334455"
	res, err := store.RecordObservation(obs)
	if err != nil {
		t.Fatalf("record observation: %v", err)
	}
	rec := *res.Record
	rec.PinnedSPKI = mp.SPKI()
	if err := store.Upsert(rec); err != nil {
		t.Fatalf("upsert: %v", err)
	}
	w := NewWatchdog(WatchdogOptions{Store: store, AllowLoopbackForTests: true, RelocateGraceWindow: time.Millisecond})
	if snap, err := w.ProbeNow(context.Background(), rec.ID); err == nil || snap.State == StateReady {
		t.Fatalf("omitted printer-uuid must fail closed when expected UUID is recorded, got %+v err=%v", snap, err)
	}
}
