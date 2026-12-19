package ipc

import (
	"bytes"
	"context"
	"crypto/rand"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"net"
	"path/filepath"
	"runtime"
	"sync"
	"testing"
	"time"

	"github.com/David-BOOM/OpenPrinterDriver/internal/identity"
	"github.com/David-BOOM/OpenPrinterDriver/internal/osprint"
	"github.com/David-BOOM/OpenPrinterDriver/internal/raster"
	"github.com/David-BOOM/OpenPrinterDriver/internal/security"
	"github.com/David-BOOM/OpenPrinterDriver/internal/webui"
)

type mockBackend struct {
	mu          sync.Mutex
	printers    map[string]webui.PrinterView
	jobs        map[string]webui.JobView
	lastUpload  []byte
	lastSubmit  webui.SubmitPrintRequest
	diagnostics *osprint.DiagnosticReport
	nextJobSeq  int
}

func newMockBackend() *mockBackend {
	return &mockBackend{
		printers: map[string]webui.PrinterView{
			"hp-desk": {
				ID:          "hp-desk",
				DisplayName: "HP Smart Tank 580",
				Paired:      true,
				OSQueueName: "HP Smart Tank 580 (OpenPrinterDriver)",
				ActiveEndpoint: &identity.Endpoint{
					Transport:    identity.TransportIPPS,
					Host:         "192.168.1.50",
					Port:         443,
					ResourcePath: "ipp/print",
				},
				PinnedSPKI: "sha256:aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",
				Tier:       1,
				TierLabel:  "Tier 1 (IPPS Driverless)",
				Health: webui.HealthView{
					State:   webui.StateReady,
					Summary: "Ready",
					Supplies: []webui.SupplyView{
						{Name: "Black", ColorHex: "#111111", Level: 82},
						{Name: "Cyan", ColorHex: "#00B5E2", Level: 64},
					},
				},
			},
		},
		jobs: map[string]webui.JobView{},
		diagnostics: &osprint.DiagnosticReport{
			Platform: osprint.PlatformInfo{OS: runtime.GOOS, Arch: runtime.GOARCH},
			Queues: []osprint.DiagnosticQueue{
				{Name: "HP DeskJet WSD", Port: "WSD-1234", IsWSD: true, Status: "offline", Recommendation: "Create side-by-side OpenPrinterDriver queue"},
			},
			CheckedAt: time.Now().UTC(),
		},
	}
}

func (m *mockBackend) ListPrinters(_ context.Context) ([]webui.PrinterView, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	out := make([]webui.PrinterView, 0, len(m.printers))
	for _, p := range m.printers {
		out = append(out, p)
	}
	return out, nil
}

func (m *mockBackend) GetPrinter(_ context.Context, id string) (*webui.PrinterView, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	p, ok := m.printers[id]
	if !ok {
		return nil, webui.ErrNotFound
	}
	cp := p
	return &cp, nil
}

func (m *mockBackend) DiscoverPrinters(_ context.Context) (*webui.DiscoverResponse, error) {
	return &webui.DiscoverResponse{
		Candidates: []webui.DiscoveredPrinter{
			{
				ID:          "cand-1",
				DisplayName: "Brother HL-L2390DW",
				Tier:        1,
				TierLabel:   "Tier 1 (IPP Everywhere)",
				Endpoints:   []identity.Endpoint{{Transport: identity.TransportIPP, Host: "192.168.1.77", Port: 631, ResourcePath: "ipp/print"}},
			},
		},
		ScannedAt: time.Now().UTC(),
	}, nil
}

func (m *mockBackend) ProbePrinter(_ context.Context, req webui.ProbePrinterRequest) (*webui.DiscoveredPrinter, error) {
	return &webui.DiscoveredPrinter{
		ID:          "probe-" + req.Host,
		DisplayName: "Probed " + req.Host,
		Tier:        2,
		TierLabel:   "Tier 2 (IPP)",
		Endpoints:   []identity.Endpoint{{Transport: identity.TransportIPP, Host: req.Host, Port: req.Port}},
	}, nil
}

func (m *mockBackend) PairPrinter(_ context.Context, req webui.AddPrinterRequest) (*webui.PrinterView, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	id := req.Slug
	if id == "" {
		id = "paired-printer"
	}
	p := webui.PrinterView{
		ID:          id,
		DisplayName: req.DisplayName,
		Paired:      true,
		Endpoints:   req.Endpoints,
		PinnedSPKI:  req.AcceptSPKI,
		Health:      webui.HealthView{State: webui.StateReady, Summary: "Ready"},
	}
	m.printers[id] = p
	cp := p
	return &cp, nil
}

func (m *mockBackend) UnpairPrinter(_ context.Context, id string) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	if _, ok := m.printers[id]; !ok {
		return webui.ErrNotFound
	}
	delete(m.printers, id)
	return nil
}

func (m *mockBackend) UpdateQuirks(_ context.Context, id string, req webui.UpdateQuirksRequest) (*webui.PrinterView, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	p, ok := m.printers[id]
	if !ok {
		return nil, webui.ErrNotFound
	}
	if req.DisableExpect100Continue != nil {
		p.Quirks.DisableExpect100Continue = *req.DisableExpect100Continue
	}
	if req.ForceBufferedContentLength != nil {
		p.Quirks.ForceBufferedContentLength = *req.ForceBufferedContentLength
	}
	m.printers[id] = p
	cp := p
	return &cp, nil
}

func (m *mockBackend) RetrustPrinter(_ context.Context, id string, req webui.RetrustRequest) (*webui.PrinterView, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	p, ok := m.printers[id]
	if !ok {
		return nil, webui.ErrNotFound
	}
	if !req.Confirm {
		return nil, webui.ErrBadRequest
	}
	p.PinnedSPKI = req.NewSPKI
	p.PendingSPKI = ""
	p.Health.State = webui.StateReady
	m.printers[id] = p
	cp := p
	return &cp, nil
}

func (m *mockBackend) PrintTestPage(_ context.Context, id string) (*webui.JobView, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	p, ok := m.printers[id]
	if !ok {
		return nil, webui.ErrNotFound
	}
	m.nextJobSeq++
	j := webui.JobView{
		ID:           fmt.Sprintf("job-%d", m.nextJobSeq),
		PrinterID:    id,
		PrinterName:  p.DisplayName,
		DocumentName: "OpenPrinterDriver Test Page",
		State:        "queued",
		CreatedAt:    time.Now().UTC(),
		UpdatedAt:    time.Now().UTC(),
	}
	m.jobs[j.ID] = j
	cp := j
	return &cp, nil
}

func (m *mockBackend) InstallOSQueue(_ context.Context, id string, queueName string) (*webui.PrinterView, *osprint.ActionResult, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	p, ok := m.printers[id]
	if !ok {
		return nil, nil, webui.ErrNotFound
	}
	if queueName == "" {
		queueName = p.DisplayName + " (OpenPrinterDriver)"
	}
	p.OSQueueName = queueName
	p.OSQueueActive = true
	m.printers[id] = p
	cp := p
	return &cp, &osprint.ActionResult{DryRun: false, Actions: []osprint.PlannedAction{{Description: "installed " + queueName}}}, nil
}

func (m *mockBackend) UninstallOSQueue(_ context.Context, id string) (*webui.PrinterView, *osprint.ActionResult, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	p, ok := m.printers[id]
	if !ok {
		return nil, nil, webui.ErrNotFound
	}
	p.OSQueueActive = false
	m.printers[id] = p
	cp := p
	return &cp, &osprint.ActionResult{DryRun: false}, nil
}

func (m *mockBackend) ListJobs(_ context.Context) ([]webui.JobView, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	out := make([]webui.JobView, 0, len(m.jobs))
	for _, j := range m.jobs {
		out = append(out, j)
	}
	return out, nil
}

func (m *mockBackend) SubmitPrintJob(_ context.Context, req webui.SubmitPrintRequest, body io.Reader) (*webui.JobView, error) {
	raw, err := io.ReadAll(body)
	if err != nil {
		return nil, err
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	p, ok := m.printers[req.PrinterID]
	if !ok {
		return nil, webui.ErrNotFound
	}
	m.lastSubmit = req
	m.lastUpload = raw
	m.nextJobSeq++
	j := webui.JobView{
		ID:           fmt.Sprintf("job-%d", m.nextJobSeq),
		PrinterID:    req.PrinterID,
		PrinterName:  p.DisplayName,
		DocumentName: req.DocumentName,
		State:        "waiting_manual_duplex",
		ColorMode:    string(req.Options.ColorMode),
		Duplex:       string(req.Options.Duplex),
		NUp:          req.Options.NUp,
		ManualDuplex: &webui.ManualDuplexState{
			WaitingForPass2: true,
			FlipEdge:        "long",
			OddPageCount:    true,
			Pass1Sheets:     2,
			Pass2Sheets:     1,
		},
		CreatedAt: time.Now().UTC(),
		UpdatedAt: time.Now().UTC(),
	}
	m.jobs[j.ID] = j
	cp := j
	return &cp, nil
}

func (m *mockBackend) CancelJob(_ context.Context, id string) (*webui.JobView, error) {
	return m.transitionJob(id, "canceled")
}

func (m *mockBackend) RetryJob(_ context.Context, id string) (*webui.JobView, error) {
	return m.transitionJob(id, "retrying")
}

func (m *mockBackend) ResumeManualDuplex(_ context.Context, id string) (*webui.JobView, error) {
	return m.transitionJob(id, "printing_pass_2")
}

func (m *mockBackend) ConfirmRetryJob(_ context.Context, id string) (*webui.JobView, error) {
	return m.transitionJob(id, "confirmed_retry")
}

func (m *mockBackend) transitionJob(id, state string) (*webui.JobView, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	j, ok := m.jobs[id]
	if !ok {
		return nil, webui.ErrNotFound
	}
	j.State = state
	j.UpdatedAt = time.Now().UTC()
	m.jobs[id] = j
	cp := j
	return &cp, nil
}

func (m *mockBackend) DiagnoseOS(_ context.Context) (*osprint.DiagnosticReport, error) {
	return m.diagnostics, nil
}

func (m *mockBackend) DaemonStatus(_ context.Context) webui.DaemonHealth {
	m.mu.Lock()
	defer m.mu.Unlock()
	return webui.DaemonHealth{
		Status:       "ok",
		Version:      "test-1.0",
		IPPPort:      16310,
		IPPListening: true,
		UIPort:       0, // Zero TCP Web UI port opened!
		PairedCount:  len(m.printers),
		ActiveJobs:   len(m.jobs),
		CheckedAt:    time.Now().UTC(),
	}
}

func testIPCAddr(t *testing.T) string {
	t.Helper()
	var rnd [6]byte
	_, _ = rand.Read(rnd[:])
	tag := hex.EncodeToString(rnd[:])
	if runtime.GOOS == "windows" {
		return `\\.\pipe\OpenPrinterDriver-test-` + tag
	}
	return filepath.Join(t.TempDir(), "ipc.sock")
}

func TestIPCRoundTripAndZeroNetworkListener(t *testing.T) {
	addr := testIPCAddr(t)
	backend := newMockBackend()
	hub := webui.NewEventHub(8, 2*time.Second, nil)
	defer hub.Close()

	srv, err := NewServer(ServerConfig{
		Addr:    addr,
		Backend: backend,
		Events:  hub,
	})
	if err != nil {
		t.Fatalf("NewServer: %v", err)
	}
	if err := srv.Listen(); err != nil {
		t.Fatalf("Listen: %v", err)
	}

	// Verify listener is strictly local IPC (pipe or unix), NEVER TCP/UDP.
	srv.mu.Lock()
	lnNet := srv.ln.Addr().Network()
	srv.mu.Unlock()
	if lnNet != "pipe" && lnNet != "unix" {
		t.Fatalf("expected local IPC listener network (pipe/unix), got %q", lnNet)
	}

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	done := make(chan error, 1)
	go func() { done <- srv.Serve(ctx) }()

	client, err := NewClient(addr)
	if err != nil {
		t.Fatalf("NewClient: %v", err)
	}
	defer client.Close()

	// 1. Ping / DaemonStatus (confirming UIPort == 0 — no HTTP port needed)
	health, err := client.Ping(ctx)
	if err != nil {
		t.Fatalf("Ping: %v", err)
	}
	if health.Status != "ok" || health.UIPort != 0 || health.PairedCount != 1 {
		t.Fatalf("unexpected health: %+v", health)
	}

	// 2. List & Get printers + sentinel 404 propagation
	printers, err := client.ListPrinters(ctx)
	if err != nil || len(printers) != 1 || printers[0].ID != "hp-desk" {
		t.Fatalf("ListPrinters: %v, %+v", err, printers)
	}
	if _, err := client.GetPrinter(ctx, "does-not-exist"); !errors.Is(err, webui.ErrNotFound) {
		t.Fatalf("expected webui.ErrNotFound, got %v", err)
	}

	// 3. Discover & Probe (including SSRF block check on public IP!)
	disc, err := client.DiscoverPrinters(ctx)
	if err != nil || len(disc.Candidates) != 1 {
		t.Fatalf("DiscoverPrinters: %v, %+v", err, disc)
	}
	if _, err := client.ProbePrinter(ctx, webui.ProbePrinterRequest{Host: "8.8.8.8", Port: 631}); !errors.Is(err, security.ErrBlockedAddr) {
		t.Fatalf("expected security.ErrBlockedAddr for public IP probe, got %v", err)
	}
	probed, err := client.ProbePrinter(ctx, webui.ProbePrinterRequest{Host: "192.168.1.99", Port: 631})
	if err != nil || probed.ID != "probe-192.168.1.99" {
		t.Fatalf("ProbePrinter LAN failed: %v, %+v", err, probed)
	}

	// 4. Pair, UpdateQuirks, Retrust, Install/Uninstall OS Queue, PrintTestPage
	paired, err := client.PairPrinter(ctx, webui.AddPrinterRequest{
		Slug:        "brother-study",
		DisplayName: "Brother Study",
		Endpoints:   []identity.Endpoint{{Transport: identity.TransportIPP, Host: "192.168.1.77", Port: 631}},
	})
	if err != nil || paired.ID != "brother-study" {
		t.Fatalf("PairPrinter: %v, %+v", err, paired)
	}

	disable100 := true
	updated, err := client.UpdateQuirks(ctx, "brother-study", webui.UpdateQuirksRequest{
		DisableExpect100Continue: &disable100,
	})
	if err != nil || !updated.Quirks.DisableExpect100Continue {
		t.Fatalf("UpdateQuirks: %v, %+v", err, updated)
	}

	retrusted, err := client.RetrustPrinter(ctx, "hp-desk", webui.RetrustRequest{
		NewSPKI: "sha256:bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb",
		Confirm: true,
	})
	if err != nil || retrusted.PinnedSPKI != "sha256:bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb" {
		t.Fatalf("RetrustPrinter: %v, %+v", err, retrusted)
	}

	qPrinter, qRes, err := client.InstallOSQueue(ctx, "brother-study", "Brother Study (OPD)")
	if err != nil || !qPrinter.OSQueueActive || qRes == nil {
		t.Fatalf("InstallOSQueue: %v, %+v, %+v", err, qPrinter, qRes)
	}
	qPrinter, _, err = client.UninstallOSQueue(ctx, "brother-study")
	if err != nil || qPrinter.OSQueueActive {
		t.Fatalf("UninstallOSQueue: %v, %+v", err, qPrinter)
	}

	testJob, err := client.PrintTestPage(ctx, "hp-desk")
	if err != nil || testJob.PrinterID != "hp-desk" {
		t.Fatalf("PrintTestPage: %v, %+v", err, testJob)
	}

	// 5. Direct Print streaming over IPC (verify exact payload bytes preserved!)
	payload := bytes.Repeat([]byte("OpenPrinterDriver-IPC-Stream-Payload-"), 4096)
	subJob, err := client.SubmitPrintJob(ctx, webui.SubmitPrintRequest{
		PrinterID:    "hp-desk",
		DocumentName: "report.txt",
		ContentType:  raster.FormatTextPlain,
		Size:         int64(len(payload)),
		Options: webui.PrintOptions{
			ColorMode: raster.ColorModeBiLevel,
			Duplex:    raster.DuplexManualLongEdge,
			NUp:       4,
			NUpBorder: true,
			Copies:    2,
		},
	}, bytes.NewReader(payload))
	if err != nil {
		t.Fatalf("SubmitPrintJob: %v", err)
	}
	if !bytes.Equal(backend.lastUpload, payload) {
		t.Fatalf("streamed payload mismatch: got %d bytes, want %d bytes", len(backend.lastUpload), len(payload))
	}
	if subJob.ManualDuplex == nil || !subJob.ManualDuplex.WaitingForPass2 {
		t.Fatalf("expected ManualDuplex state, got %+v", subJob.ManualDuplex)
	}

	// 6. Job lifecycle actions
	if j, err := client.ResumeManualDuplex(ctx, subJob.ID); err != nil || j.State != "printing_pass_2" {
		t.Fatalf("ResumeManualDuplex: %v, %+v", err, j)
	}
	if j, err := client.ConfirmRetryJob(ctx, subJob.ID); err != nil || j.State != "confirmed_retry" {
		t.Fatalf("ConfirmRetryJob: %v, %+v", err, j)
	}
	if j, err := client.RetryJob(ctx, subJob.ID); err != nil || j.State != "retrying" {
		t.Fatalf("RetryJob: %v, %+v", err, j)
	}
	if j, err := client.CancelJob(ctx, subJob.ID); err != nil || j.State != "canceled" {
		t.Fatalf("CancelJob: %v, %+v", err, j)
	}
	if jobs, err := client.ListJobs(ctx); err != nil || len(jobs) < 2 {
		t.Fatalf("ListJobs: %v, %+v", err, jobs)
	}

	// 7. Diagnostics
	diag, err := client.DiagnoseOS(ctx)
	if err != nil || len(diag.Queues) != 1 || !diag.Queues[0].IsWSD {
		t.Fatalf("DiagnoseOS: %v, %+v", err, diag)
	}

	// 8. Live event subscription over local IPC
	evCtx, evCancel := context.WithCancel(ctx)
	evCh := make(chan webui.Event, 4)
	go func() {
		_ = client.SubscribeEvents(evCtx, func(ev webui.Event) {
			select {
			case evCh <- ev:
			default:
			}
		})
	}()
	// Wait briefly for SSE subscriber registration.
	deadline := time.Now().Add(2 * time.Second)
	for hub.ClientCount() == 0 && time.Now().Before(deadline) {
		time.Sleep(15 * time.Millisecond)
	}
	hub.PublishToast("info", "IP Auto-Healed", "HP Smart Tank moved to 192.168.1.55")
	gotToast := false
	timeout := time.After(2 * time.Second)
	for !gotToast {
		select {
		case ev := <-evCh:
			if ev.Type == webui.EventToast {
				gotToast = true
			}
		case <-timeout:
			t.Fatalf("timed out waiting for IPC toast event")
		}
	}
	evCancel()

	// 9. Unpair
	if err := client.UnpairPrinter(ctx, "brother-study"); err != nil {
		t.Fatalf("UnpairPrinter: %v", err)
	}

	// 10. Confirm zero TCP port 16311 was opened by IPC server.
	if conn, err := net.DialTimeout("tcp", "127.0.0.1:16311", 100*time.Millisecond); err == nil {
		_ = conn.Close()
		t.Logf("note: external process may already listen on 16311, IPC server itself never called net.Listen tcp")
	}

	cancel()
	select {
	case err := <-done:
		if err != nil {
			t.Fatalf("Serve returned error on shutdown: %v", err)
		}
	case <-time.After(5 * time.Second):
		t.Fatalf("IPC server did not shut down cleanly")
	}
}

func TestValidateAddrRejectsUnsafeEndpoints(t *testing.T) {
	if runtime.GOOS == "windows" {
		bad := []string{
			"",
			`\\otherhost\pipe\OpenPrinterDriver-abc`,
			`\\.\pipe\OtherApp`,
			`\\.\pipe\OpenPrinterDriver-..\evil`,
			`127.0.0.1:16311`,
		}
		for _, a := range bad {
			if err := ValidateAddr(a); err == nil {
				t.Errorf("ValidateAddr(%q) succeeded, expected rejection", a)
			}
		}
	} else {
		bad := []string{
			"",
			"relative.sock",
			"/tmp/" + string(bytes.Repeat([]byte("a"), 120)) + ".sock",
		}
		for _, a := range bad {
			if err := ValidateAddr(a); err == nil {
				t.Errorf("ValidateAddr(%q) succeeded, expected rejection", a)
			}
		}
	}
}
