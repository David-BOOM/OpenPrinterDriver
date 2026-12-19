package nativeui

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"image"
	"image/color"
	"image/png"
	"io"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/David-BOOM/OpenPrinterDriver/internal/identity"
	"github.com/David-BOOM/OpenPrinterDriver/internal/ipc"
	"github.com/David-BOOM/OpenPrinterDriver/internal/osprint"
	"github.com/David-BOOM/OpenPrinterDriver/internal/raster"
	"github.com/David-BOOM/OpenPrinterDriver/internal/security"
	"github.com/David-BOOM/OpenPrinterDriver/internal/webui"
)

type mockBackend struct {
	mu           sync.Mutex
	printers     map[string]webui.PrinterView
	jobs         map[string]webui.JobView
	lastUpload   []byte
	lastSubmit   webui.SubmitPrintRequest
	nextJobID    int
	diagCalls    int
	retrustCalls int
}

func newMockBackend() *mockBackend {
	return &mockBackend{
		printers: map[string]webui.PrinterView{
			"hp-smart-tank": {
				ID:            "hp-smart-tank",
				DisplayName:   "HP Smart Tank 580",
				Paired:        true,
				OSQueueName:   "HP Smart Tank 580 (OpenPrinterDriver)",
				OSQueueActive: true,
				ActiveEndpoint: &identity.Endpoint{
					Transport:    identity.TransportIPPS,
					Host:         "192.168.1.50",
					Port:         443,
					ResourcePath: "ipp/print",
				},
				PinnedSPKI: "sha256:1111111111111111111111111111111111111111111111111111111111111111",
				Tier:       1,
				TierLabel:  "Tier 1 (IPPS Driverless)",
				Health: webui.HealthView{
					State:        webui.StateReady,
					Summary:      "Ready",
					IPAutoHealed: true,
					PreviousHost: "192.168.1.44",
					CurrentHost:  "192.168.1.50",
					Supplies: []webui.SupplyView{
						{Name: "Black", ColorHex: "#111111", Level: 75},
						{Name: "Cyan", ColorHex: "#00B5E2", Level: -3},
						{Name: "Magenta", ColorHex: "#E6007E", Level: -2},
						{Name: "Yellow", ColorHex: "#FFD100", Level: -1},
					},
				},
			},
		},
		jobs: map[string]webui.JobView{},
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
	return &p, nil
}

func (m *mockBackend) DiscoverPrinters(_ context.Context) (*webui.DiscoverResponse, error) {
	return &webui.DiscoverResponse{
		Candidates: []webui.DiscoveredPrinter{
			{
				ID:              "cand-raw",
				DisplayName:     "Legacy LaserJet 1020",
				Tier:            3,
				TierLabel:       "Tier 3 (RAW 9100 Best-Effort)",
				TierWarning:     "Unencrypted RAW 9100 — limited job feedback and no TLS pinning.",
				SPKIFingerprint: "",
				Endpoints:       []identity.Endpoint{{Transport: identity.TransportRAW9100, Host: "192.168.1.88", Port: 9100}},
			},
			{
				ID:              "cand-ipps",
				DisplayName:     "Brother MFC-L2750DW",
				Tier:            1,
				TierLabel:       "Tier 1 (IPPS Everywhere)",
				SPKIFingerprint: "sha256:2222222222222222222222222222222222222222222222222222222222222222",
				Endpoints:       []identity.Endpoint{{Transport: identity.TransportIPPS, Host: "192.168.1.90", Port: 443, ResourcePath: "ipp/print"}},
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
		id = req.CandidateID
	}
	if id == "" {
		id = "paired-1"
	}
	p := webui.PrinterView{
		ID:            id,
		DisplayName:   req.DisplayName,
		Paired:        true,
		OSQueueActive: req.CreateOSQueue,
		Endpoints:     req.Endpoints,
		PinnedSPKI:    req.AcceptSPKI,
		Health:        webui.HealthView{State: webui.StateReady, Summary: "Ready"},
	}
	m.printers[id] = p
	return &p, nil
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
	if req.PreferredFormat != nil {
		p.Quirks.PreferredFormat = *req.PreferredFormat
	}
	m.printers[id] = p
	return &p, nil
}

func (m *mockBackend) RetrustPrinter(_ context.Context, id string, req webui.RetrustRequest) (*webui.PrinterView, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	p, ok := m.printers[id]
	if !ok {
		return nil, webui.ErrNotFound
	}
	m.retrustCalls++
	p.PinnedSPKI = req.NewSPKI
	p.PendingSPKI = ""
	p.Health.State = webui.StateReady
	m.printers[id] = p
	return &p, nil
}

func (m *mockBackend) PrintTestPage(_ context.Context, id string) (*webui.JobView, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	p, ok := m.printers[id]
	if !ok {
		return nil, webui.ErrNotFound
	}
	m.nextJobID++
	j := webui.JobView{
		ID:           fmt.Sprintf("job-%d", m.nextJobID),
		PrinterID:    id,
		PrinterName:  p.DisplayName,
		DocumentName: "Test Page",
		State:        "queued",
		CreatedAt:    time.Now().UTC(),
		UpdatedAt:    time.Now().UTC(),
	}
	m.jobs[j.ID] = j
	return &j, nil
}

func (m *mockBackend) InstallOSQueue(_ context.Context, id, queueName string) (*webui.PrinterView, *osprint.ActionResult, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	p, ok := m.printers[id]
	if !ok {
		return nil, nil, webui.ErrNotFound
	}
	p.OSQueueActive = true
	if queueName != "" {
		p.OSQueueName = queueName
	} else {
		p.OSQueueName = p.DisplayName + " (OpenPrinterDriver)"
	}
	m.printers[id] = p
	return &p, &osprint.ActionResult{}, nil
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
	return &p, &osprint.ActionResult{}, nil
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
	m.nextJobID++
	j := webui.JobView{
		ID:           fmt.Sprintf("job-%d", m.nextJobID),
		PrinterID:    req.PrinterID,
		PrinterName:  p.DisplayName,
		DocumentName: req.DocumentName,
		State:        "waiting_manual_duplex",
		ManualDuplex: &webui.ManualDuplexState{
			WaitingForPass2: true,
			FlipEdge:        "long",
			OddPageCount:    true,
			Pass1Sheets:     3,
			Pass2Sheets:     2,
		},
		CreatedAt: time.Now().UTC(),
		UpdatedAt: time.Now().UTC(),
	}
	m.jobs[j.ID] = j
	return &j, nil
}

func (m *mockBackend) CancelJob(_ context.Context, id string) (*webui.JobView, error) {
	return m.setJobState(id, "canceled")
}
func (m *mockBackend) RetryJob(_ context.Context, id string) (*webui.JobView, error) {
	return m.setJobState(id, "retrying")
}
func (m *mockBackend) ResumeManualDuplex(_ context.Context, id string) (*webui.JobView, error) {
	return m.setJobState(id, "printing_pass_2")
}
func (m *mockBackend) ConfirmRetryJob(_ context.Context, id string) (*webui.JobView, error) {
	return m.setJobState(id, "confirmed_retry")
}

func (m *mockBackend) setJobState(id, st string) (*webui.JobView, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	j, ok := m.jobs[id]
	if !ok {
		return nil, webui.ErrNotFound
	}
	j.State = st
	m.jobs[id] = j
	return &j, nil
}

func (m *mockBackend) DiagnoseOS(_ context.Context) (*osprint.DiagnosticReport, error) {
	m.mu.Lock()
	m.diagCalls++
	m.mu.Unlock()
	return &osprint.DiagnosticReport{
		Platform: osprint.PlatformInfo{OS: runtime.GOOS, Arch: runtime.GOARCH},
		Queues: []osprint.DiagnosticQueue{
			{Name: "HP WSD Brittle Queue", Driver: "Microsoft IPP", Port: "WSD-deadbeef", IsWSD: true, Status: "offline", Recommendation: "Create side-by-side OpenPrinterDriver queue"},
		},
		CheckedAt: time.Now().UTC(),
	}, nil
}

func (m *mockBackend) DaemonStatus(_ context.Context) webui.DaemonHealth {
	m.mu.Lock()
	defer m.mu.Unlock()
	return webui.DaemonHealth{
		Status:       "ok",
		Version:      "1.0.0-test",
		IPPPort:      16310,
		IPPListening: true,
		UIPort:       0,
		PairedCount:  len(m.printers),
		ActiveJobs:   len(m.jobs),
	}
}

func writeTestPNG(t *testing.T, dir string) string {
	t.Helper()
	img := image.NewNRGBA(image.Rect(0, 0, 120, 160))
	for y := 0; y < 160; y++ {
		for x := 0; x < 120; x++ {
			img.SetNRGBA(x, y, color.NRGBA{
				R: uint8((x * 2) % 256),
				G: uint8((y * 2) % 256),
				B: 200,
				A: 255,
			})
		}
	}
	p := filepath.Join(dir, "sample.png")
	f, err := os.Create(p)
	if err != nil {
		t.Fatalf("create sample png: %v", err)
	}
	defer f.Close()
	if err := png.Encode(f, img); err != nil {
		t.Fatalf("encode png: %v", err)
	}
	return p
}

func TestControllerEndToEndAndSSRFGuard(t *testing.T) {
	ctx := context.Background()
	mb := newMockBackend()
	hub := webui.NewEventHub(8, time.Second, nil)
	defer hub.Close()

	ctrl := NewController(mb, hub, "1.0.0-test", 16310)
	if err := ctrl.RefreshAll(ctx); err != nil {
		t.Fatalf("RefreshAll: %v", err)
	}
	snap := ctrl.Snapshot()
	if len(snap.Printers) != 1 || snap.Printers[0].ID != "hp-smart-tank" {
		t.Fatalf("unexpected initial printers: %+v", snap.Printers)
	}

	// Verify truthful supplies formatting handles 0..100, -3 (OK), -2 (?), -1 (N/A)
	supStr := FormatSuppliesSummary(snap.Printers[0].Health.Supplies)
	for _, want := range []string{"Black 75%", "Cyan OK", "Magenta ?", "Yellow N/A"} {
		if !strings.Contains(supStr, want) {
			t.Errorf("FormatSuppliesSummary = %q, missing %q", supStr, want)
		}
	}
	if notice := FormatAutoHealNotice(snap.Printers[0]); !strings.Contains(notice, "192.168.1.44 -> 192.168.1.50") {
		t.Errorf("unexpected auto-heal notice: %q", notice)
	}

	// Discovery + SSRF manual probe blocking
	disc, err := ctrl.DiscoverPrinters(ctx)
	if err != nil || len(disc.Candidates) != 2 {
		t.Fatalf("DiscoverPrinters: %v, %+v", err, disc)
	}
	// SSRF block: public IP, cloud metadata IP, loopback, blocked port
	for _, bad := range []struct {
		host string
		port uint16
	}{
		{"8.8.8.8", 631},
		{"169.254.169.254", 80},
		{"127.0.0.1", 631},
		{"192.168.1.50", 22},
	} {
		if _, err := ctrl.ProbePrinter(ctx, bad.host, bad.port, ""); err == nil {
			t.Errorf("expected SSRF block for %s:%d, got nil", bad.host, bad.port)
		}
	}
	probed, err := ctrl.ProbePrinter(ctx, "192.168.1.99", 631, "ipp")
	if err != nil || probed.ID != "probe-192.168.1.99" {
		t.Fatalf("valid LAN ProbePrinter failed: %v, %+v", err, probed)
	}

	// Explicit Pair + Quirks + Direct Print + Jobs + Retrust + Diagnostics + Unpair
	paired, err := ctrl.PairCandidate(ctx, disc.Candidates[1], true)
	if err != nil || paired.ID != "cand-ipps" || !paired.OSQueueActive {
		t.Fatalf("PairCandidate: %v, %+v", err, paired)
	}

	d100 := true
	pref := raster.FormatPWGRaster
	qUpdated, err := ctrl.UpdateQuirks(ctx, paired.ID, webui.UpdateQuirksRequest{
		DisableExpect100Continue: &d100,
		PreferredFormat:          &pref,
	})
	if err != nil || !qUpdated.Quirks.DisableExpect100Continue || qUpdated.Quirks.PreferredFormat != raster.FormatPWGRaster {
		t.Fatalf("UpdateQuirks: %v, %+v", err, qUpdated)
	}

	pngPath := writeTestPNG(t, t.TempDir())
	opts := DefaultPrintOptions()
	opts.ColorMode = raster.ColorModeBiLevel
	opts.DitherMode = raster.DitherFloydSteinberg
	opts.Duplex = raster.DuplexManualLongEdge
	opts.NUp = 4
	opts.NUpBorder = true
	opts.Copies = 2
	job, err := ctrl.SubmitDirectPrintFile(ctx, "hp-smart-tank", pngPath, opts)
	if err != nil {
		t.Fatalf("SubmitDirectPrintFile: %v", err)
	}
	if mb.lastSubmit.ContentType != raster.FormatPNG || len(mb.lastUpload) == 0 {
		t.Fatalf("unexpected direct print upload: type=%q bytes=%d", mb.lastSubmit.ContentType, len(mb.lastUpload))
	}

	// Verify Manual Duplex prompt text (long edge + odd page removal AND short edge)
	title, body := ManualDuplexPrompt(*job)
	if !strings.Contains(title, "Pass 1") || !strings.Contains(body, "LONG-EDGE FLIP") || !strings.Contains(body, "ODD PAGE COUNT") {
		t.Errorf("unexpected long-edge manual duplex prompt:\n%s\n%s", title, body)
	}
	shortJob := *job
	shortJob.ManualDuplex = &webui.ManualDuplexState{WaitingForPass2: true, FlipEdge: "short", OddPageCount: false, Pass1Sheets: 2, Pass2Sheets: 2}
	_, sBody := ManualDuplexPrompt(shortJob)
	if !strings.Contains(sBody, "SHORT-EDGE FLIP") || strings.Contains(sBody, "ODD PAGE COUNT") {
		t.Errorf("unexpected short-edge manual duplex prompt:\n%s", sBody)
	}

	if j, err := ctrl.ResumeManualDuplex(ctx, job.ID); err != nil || j.State != "printing_pass_2" {
		t.Fatalf("ResumeManualDuplex: %v, %+v", err, j)
	}

	// Cert mismatch prompt + explicit confirmation enforcement
	cTitle, cBody := CertMismatchPrompt("HP Smart Tank 580", "sha256:oldpin", "sha256:newpin", "192.168.1.50:443")
	if !strings.Contains(cTitle, "Certificate Changed") || !strings.Contains(cBody, "sha256:oldpin") || !strings.Contains(cBody, "sha256:newpin") {
		t.Errorf("unexpected CertMismatchPrompt:\n%s\n%s", cTitle, cBody)
	}
	if _, err := ctrl.RetrustPrinter(ctx, "hp-smart-tank", webui.RetrustRequest{NewSPKI: "sha256:new", Confirm: false}); !errors.Is(err, webui.ErrBadRequest) {
		t.Fatalf("expected ErrBadRequest when Confirm=false, got %v", err)
	}
	if _, err := ctrl.RetrustPrinter(ctx, "hp-smart-tank", webui.RetrustRequest{NewSPKI: "sha256:new", Confirm: true}); err != nil {
		t.Fatalf("RetrustPrinter(Confirm=true): %v", err)
	}

	// Diagnostics
	rep, err := ctrl.RefreshDiagnostics(ctx)
	if err != nil || len(rep.Queues) != 1 || !rep.Queues[0].IsWSD {
		t.Fatalf("RefreshDiagnostics: %v, %+v", err, rep)
	}

	// In-process EventHub live subscription (zero TCP sockets!)
	evCtx, evCancel := context.WithCancel(ctx)
	gotEv := make(chan webui.Event, 4)
	go func() {
		_ = ctrl.WatchEvents(evCtx, func(ev webui.Event) {
			select {
			case gotEv <- ev:
			default:
			}
		})
	}()
	deadline := time.Now().Add(2 * time.Second)
	for hub.ClientCount() == 0 && time.Now().Before(deadline) {
		time.Sleep(10 * time.Millisecond)
	}
	if hub.ClientCount() == 0 {
		t.Fatalf("expected WatchEvents to register with local EventHub")
	}
	hub.PublishToast("info", "Healed", "IP rotated")
	select {
	case ev := <-gotEv:
		if ev.Type != webui.EventReady && ev.Type != webui.EventToast {
			t.Errorf("unexpected event type %q", ev.Type)
		}
	case <-time.After(2 * time.Second):
		t.Fatalf("timed out waiting for in-process EventHub event")
	}
	evCancel()

	// Unpair
	if err := ctrl.UnpairPrinter(ctx, paired.ID); err != nil {
		t.Fatalf("UnpairPrinter: %v", err)
	}
}

func TestRenderPreviewImageColorGrayscaleBiLevelAndNUp4(t *testing.T) {
	ctrl := NewController(newMockBackend(), nil, "test", 16310)
	pngPath := writeTestPNG(t, t.TempDir())

	// 1. Color PNG preview
	optsColor := DefaultPrintOptions()
	optsColor.ColorMode = raster.ColorModeColor
	imgColor := ctrl.RenderPreviewImage(pngPath, optsColor, 240, 320)
	if imgColor == nil || imgColor.Bounds().Dx() != 240 || imgColor.Bounds().Dy() != 320 {
		t.Fatalf("unexpected color preview bounds: %v", imgColor)
	}
	if !hasChromaticPixels(imgColor) {
		t.Errorf("expected chromatic pixels in color preview")
	}

	// 2. Grayscale PNG preview -> all sheet pixels must have R==G==B (outside neutral gray backdrop which also has R~=G~=B)
	optsGray := DefaultPrintOptions()
	optsGray.ColorMode = raster.ColorModeGrayscale
	imgGray := ctrl.RenderPreviewImage(pngPath, optsGray, 240, 320)
	if !isAchromaticCenter(imgGray) {
		t.Errorf("expected grayscale preview interior to be achromatic (R==G==B)")
	}

	// 3. B&W Floyd-Steinberg, Threshold, and Bayer previews
	for _, dither := range []raster.DitherMode{raster.DitherFloydSteinberg, raster.DitherThreshold, raster.DitherOrderedBayer} {
		optsBW := DefaultPrintOptions()
		optsBW.ColorMode = raster.ColorModeBiLevel
		optsBW.DitherMode = dither
		imgBW := ctrl.RenderPreviewImage(pngPath, optsBW, 240, 320)
		if imgBW == nil || imgBW.Bounds().Dx() != 240 || imgBW.Bounds().Dy() != 320 {
			t.Fatalf("unexpected B&W (%s) preview bounds", dither)
		}
		if !isAchromaticCenter(imgBW) {
			t.Errorf("expected B&W (%s) preview interior to be achromatic", dither)
		}
	}

	// 4. Synthetic 4-up N-up with cell borders (when filePath == "")
	optsNUp := DefaultPrintOptions()
	optsNUp.NUp = 4
	optsNUp.NUpBorder = true
	optsNUp.NUpOrder = raster.OrderLRTD
	optsNUp.Media = "A4"
	img4Up := ctrl.RenderPreviewImage("", optsNUp, 300, 400)
	if img4Up == nil || img4Up.Bounds().Dx() != 300 || img4Up.Bounds().Dy() != 400 {
		t.Fatalf("unexpected 4-up preview bounds: %v", img4Up)
	}
	// Verify 4-up differs visually from 1-up
	opts1Up := optsNUp
	opts1Up.NUp = 1
	img1Up := ctrl.RenderPreviewImage("", opts1Up, 300, 400)
	if bytes.Equal(img4Up.Pix, img1Up.Pix) {
		t.Errorf("expected 4-up preview pixels to differ from 1-up preview")
	}
}

func TestRunTUIInteractiveFlow(t *testing.T) {
	mb := newMockBackend()
	ctrl := NewController(mb, nil, "1.0.0-tui", 16310)
	// Script: [1] Refresh, [5] Diagnostics, "n" (skip create queue), [q] Quit.
	in := strings.NewReader("1\n5\nn\nq\n")
	var out bytes.Buffer
	if err := RunTUIWithIO(context.Background(), ctrl, in, &out, nil); err != nil {
		t.Fatalf("RunTUIWithIO: %v", err)
	}
	rendered := out.String()
	for _, want := range []string{"HP Smart Tank 580", "OS Print Queue Diagnostics", "BRITTLE WSD", "Closing OpenPrinterDriver Native UI"} {
		if !strings.Contains(rendered, want) {
			t.Errorf("TUI output missing %q:\n%s", want, rendered)
		}
	}
}

func TestNativeUIOverLocalIPCZeroHTTPPort(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	var addr string
	if runtime.GOOS == "windows" {
		addr = fmt.Sprintf(`\\.\pipe\OpenPrinterDriver-uitest-%d`, time.Now().UnixNano())
	} else {
		addr = filepath.Join(t.TempDir(), "ui.sock")
	}

	srv, err := ipc.NewServer(ipc.ServerConfig{
		Addr:    addr,
		Backend: newMockBackend(),
	})
	if err != nil {
		t.Fatalf("ipc.NewServer: %v", err)
	}
	if err := srv.Listen(); err != nil {
		t.Fatalf("ipc.Listen: %v", err)
	}
	srvDone := make(chan error, 1)
	go func() { srvDone <- srv.Serve(ctx) }()

	client, err := ipc.NewClient(addr)
	if err != nil {
		t.Fatalf("ipc.NewClient: %v", err)
	}
	defer client.Close()

	app, err := New(Config{
		Backend:    client,
		DaemonAddr: addr,
		AppVersion: "1.0.0-ipc",
		IPPPort:    16310,
	})
	if err != nil {
		t.Fatalf("nativeui.New over IPC: %v", err)
	}

	ctrl := app.Controller()
	if err := ctrl.RefreshAll(ctx); err != nil {
		t.Fatalf("ctrl.RefreshAll over IPC: %v", err)
	}
	snap := ctrl.Snapshot()
	if len(snap.Printers) != 1 || snap.Health.UIPort != 0 || snap.DaemonAddr != addr {
		t.Fatalf("unexpected IPC snapshot: printers=%d ui_port=%d addr=%q", len(snap.Printers), snap.Health.UIPort, snap.DaemonAddr)
	}
	job, err := ctrl.PrintTestPage(ctx, "hp-smart-tank")
	if err != nil || job.PrinterID != "hp-smart-tank" {
		t.Fatalf("ctrl.PrintTestPage over IPC: %v, %+v", err, job)
	}

	cancel()
	select {
	case err := <-srvDone:
		if err != nil {
			t.Fatalf("ipc Serve shutdown: %v", err)
		}
	case <-time.After(5 * time.Second):
		t.Fatalf("ipc Serve shutdown timed out")
	}
}

func hasChromaticPixels(img *image.NRGBA) bool {
	b := img.Bounds()
	for y := b.Min.Y + 20; y < b.Max.Y-20; y++ {
		for x := b.Min.X + 20; x < b.Max.X-20; x++ {
			c := img.NRGBAAt(x, y)
			dr := absDiff(c.R, c.G)
			db := absDiff(c.G, c.B)
			if dr > 15 || db > 15 {
				return true
			}
		}
	}
	return false
}

func isAchromaticCenter(img *image.NRGBA) bool {
	b := img.Bounds()
	for y := b.Min.Y + 24; y < b.Max.Y-24; y++ {
		for x := b.Min.X + 24; x < b.Max.X-24; x++ {
			c := img.NRGBAAt(x, y)
			if c.R != c.G || c.G != c.B {
				return false
			}
		}
	}
	return true
}

func absDiff(a, b uint8) int {
	if a > b {
		return int(a - b)
	}
	return int(b - a)
}

var _ = security.ErrBlockedAddr
