package main

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"image"
	"image/color"
	"image/png"
	"io"
	"math"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"runtime"
	"slices"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/OpenPrinting/goipp"

	"github.com/David-BOOM/OpenPrinterDriver/internal/health"
	"github.com/David-BOOM/OpenPrinterDriver/internal/identity"
	"github.com/David-BOOM/OpenPrinterDriver/internal/ipc"
	"github.com/David-BOOM/OpenPrinterDriver/internal/ipp"
	"github.com/David-BOOM/OpenPrinterDriver/internal/mockprinter"
	"github.com/David-BOOM/OpenPrinterDriver/internal/osprint"
	"github.com/David-BOOM/OpenPrinterDriver/internal/raster"
	"github.com/David-BOOM/OpenPrinterDriver/internal/security"
	"github.com/David-BOOM/OpenPrinterDriver/internal/spool"
	"github.com/David-BOOM/OpenPrinterDriver/internal/transport"
	"github.com/David-BOOM/OpenPrinterDriver/internal/webui"
)

var testIPCSeq atomic.Uint64

func testIPCAddr(t *testing.T) string {
	t.Helper()
	seq := testIPCSeq.Add(1)
	if runtime.GOOS == "windows" {
		return fmt.Sprintf(`\\.\pipe\OpenPrinterDriver-test-%d-%d`, os.Getpid(), seq)
	}
	return filepath.Join(t.TempDir(), fmt.Sprintf("opd-%d.sock", seq))
}

func startTestDaemon(t *testing.T, cfg Config) *Daemon {
	t.Helper()
	if cfg.StateDir == "" {
		cfg.StateDir = t.TempDir()
	}
	if cfg.IPCAddr == "" {
		cfg.IPCAddr = testIPCAddr(t)
	}
	if cfg.IPPPort == 0 {
		cfg.EphemeralIPPPort = true
	}
	cfg.DryRunOS = true

	d, err := StartDaemon(context.Background(), DaemonOptions{
		Config:               cfg,
		DisableLiveDiscovery: true,
		WatchdogOptions: func(wo *health.WatchdogOptions) {
			wo.TickInterval = 50 * time.Millisecond
			wo.RelocateGraceWindow = 2 * time.Second
			wo.BlockedIntervals = []time.Duration{80 * time.Millisecond, 150 * time.Millisecond}
			wo.ActiveJobFastInterval = 80 * time.Millisecond
		},
		SpoolOptions: func(so *spool.ManagerOptions) {
			so.BackoffSchedule = []time.Duration{50 * time.Millisecond, 100 * time.Millisecond, 200 * time.Millisecond}
			so.BackoffJitter = -1
			so.BlockedPollInterval = 80 * time.Millisecond
			so.MonitorPollInterval = 50 * time.Millisecond
			so.RelocateTimeout = 2 * time.Second
			so.PreflightTimeout = 2 * time.Second
		},
	})
	if err != nil {
		t.Fatalf("StartDaemon failed: %v", err)
	}
	t.Cleanup(func() {
		shutCtx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cancel()
		if err := d.Shutdown(shutCtx); err != nil {
			t.Errorf("Daemon.Shutdown error: %v", err)
		}
	})
	return d
}

func buildMultiPageColoredPWG(t *testing.T, numPages int) []byte {
	t.Helper()
	pages := make([]raster.PageCanvas, numPages)
	for i := 0; i < numPages; i++ {
		img := image.NewNRGBA(image.Rect(0, 0, 120, 160))
		// White background + saturated colored banner so color -> grayscale conversion is unambiguous.
		for y := 0; y < 160; y++ {
			for x := 0; x < 120; x++ {
				if y >= 20 && y < 60 && x >= 15 && x < 105 {
					img.SetNRGBA(x, y, color.NRGBA{R: 220, G: 30, B: 60, A: 255})
				} else {
					img.SetNRGBA(x, y, color.NRGBA{R: 255, G: 255, B: 255, A: 255})
				}
			}
		}
		pages[i] = raster.PageCanvas{
			Image:     img,
			DPI:       300,
			MediaName: "na_letter_8.5x11in",
		}
	}
	var buf bytes.Buffer
	err := raster.EncodePWG(&buf, pages, raster.JobOptions{
		ColorMode: raster.ColorModeColor,
		TargetDPI: 300,
		MediaName: "na_letter_8.5x11in",
		Quality:   4,
	})
	if err != nil {
		t.Fatalf("EncodePWG test input: %v", err)
	}
	return buf.Bytes()
}

func sendRawLoopbackIPP(t *testing.T, url string, reqMsg *goipp.Message, docBody []byte) (*http.Response, *goipp.Message) {
	t.Helper()
	hdrBytes, err := reqMsg.EncodeBytes()
	if err != nil {
		t.Fatalf("goipp encode: %v", err)
	}
	payload := append(hdrBytes, docBody...)
	req, err := http.NewRequest(http.MethodPost, url, bytes.NewReader(payload))
	if err != nil {
		t.Fatalf("NewRequest: %v", err)
	}
	req.Header.Set("Content-Type", "application/ipp")

	client := &http.Client{Timeout: 10 * time.Second}
	resp, err := client.Do(req)
	if err != nil {
		t.Fatalf("POST %s: %v", url, err)
	}
	rawResp, err := io.ReadAll(resp.Body)
	_ = resp.Body.Close()
	if err != nil {
		t.Fatalf("read IPP response: %v", err)
	}
	if resp.StatusCode != http.StatusOK {
		return resp, nil
	}
	msg, err := ipp.DecodeMessageBounded(bytes.NewReader(rawResp))
	if err != nil {
		t.Fatalf("decode IPP response: %v", err)
	}
	return resp, msg
}

func waitUntil(t *testing.T, timeout time.Duration, desc string, fn func() bool) {
	t.Helper()
	deadline := time.Now().Add(timeout)
	for time.Now().Before(deadline) {
		if fn() {
			return
		}
		time.Sleep(25 * time.Millisecond)
	}
	t.Fatalf("timed out waiting for %s after %s", desc, timeout)
}

func pairMockViaIPC(t *testing.T, ctx context.Context, client *ipc.Client) webui.PrinterView {
	t.Helper()
	disc, err := client.DiscoverPrinters(ctx)
	if err != nil {
		t.Fatalf("IPC DiscoverPrinters: %v", err)
	}
	if len(disc.Candidates) != 1 {
		t.Fatalf("expected 1 mock candidate, got %d", len(disc.Candidates))
	}
	cand := disc.Candidates[0]
	if cand.AlreadyPaired {
		t.Fatalf("candidate should not be auto-paired (S8 invariant)")
	}
	pv, err := client.PairPrinter(ctx, webui.AddPrinterRequest{
		CandidateID:  cand.ID,
		DisplayName:  cand.DisplayName,
		Identity:     cand.Identity,
		Endpoints:    cand.Endpoints,
		Capabilities: cand.Capabilities,
		AcceptSPKI:   cand.SPKIFingerprint,
	})
	if err != nil {
		t.Fatalf("IPC PairPrinter: %v", err)
	}
	return *pv
}

// Test 1: Full Daemon + Loopback IPP (:0) + Local IPC + --mock-printer (ProfileHPSmartTank) E2E.
func TestE2E_DaemonLoopbackIPP_MockHPSmartTank(t *testing.T) {
	ctx := context.Background()
	d := startTestDaemon(t, Config{
		MockPrinter: true,
		EnableWebUI: false,
	})
	if d.MockPrinter() == nil {
		t.Fatal("expected MockPrinter to be started when MockPrinter=true")
	}

	client, err := ipc.NewClient(d.IPCAddr())
	if err != nil {
		t.Fatalf("ipc.NewClient: %v", err)
	}
	defer client.Close()

	// 1. Discover -> Pair via Local IPC.
	paired := pairMockViaIPC(t, ctx, client)
	if paired.Health.State != webui.StateReady {
		t.Fatalf("expected live health Ready after pairing, got %q (%s)", paired.Health.State, paired.Health.Summary)
	}
	if paired.PinnedSPKI == "" {
		t.Fatal("expected IPPS SPKI fingerprint to be pinned on pair")
	}

	// Verify discovery now reports AlreadyPaired=true.
	discAfter, err := client.DiscoverPrinters(ctx)
	if err != nil {
		t.Fatalf("DiscoverPrinters after pair: %v", err)
	}
	if len(discAfter.Candidates) != 1 || !discAfter.Candidates[0].AlreadyPaired {
		t.Fatalf("expected AlreadyPaired=true after pairing, got %+v", discAfter.Candidates)
	}

	// 2. Loopback IPP Get-Printer-Attributes verification.
	ippURL := fmt.Sprintf("http://127.0.0.1:%d/ipp/printers/%s", d.IPPPort(), paired.ID)
	ippURI := fmt.Sprintf("ipp://127.0.0.1:%d/ipp/printers/%s", d.IPPPort(), paired.ID)

	getAttrsReq := ipp.NewRequest(goipp.DefaultVersion, goipp.OpGetPrinterAttributes, 1, ippURI)
	resp, attrsMsg := sendRawLoopbackIPP(t, ippURL, getAttrsReq, nil)
	if resp.StatusCode != http.StatusOK || goipp.Status(attrsMsg.Code) != goipp.StatusOk {
		t.Fatalf("Get-Printer-Attributes failed: http=%d ipp=%v", resp.StatusCode, goipp.Status(attrsMsg.Code))
	}

	colorModes := ipp.GetStrings(attrsMsg.Printer, "print-color-mode-supported")
	for _, want := range []string{"color", "monochrome", "bi-level"} {
		if !slices.Contains(colorModes, want) {
			t.Errorf("print-color-mode-supported=%v missing %q", colorModes, want)
		}
	}
	sides := ipp.GetStrings(attrsMsg.Printer, "sides-supported")
	for _, want := range []string{"one-sided", "two-sided-long-edge", "two-sided-short-edge"} {
		if !slices.Contains(sides, want) {
			t.Errorf("sides-supported=%v missing %q", sides, want)
		}
	}
	nups := ipp.GetInts(attrsMsg.Printer, "number-up-supported")
	for _, want := range []int{1, 2, 4, 6, 9, 16} {
		if !slices.Contains(nups, want) {
			t.Errorf("number-up-supported=%v missing %d", nups, want)
		}
	}
	if a, ok := ipp.FindAttr(attrsMsg.Printer, "media-col-database"); !ok || len(a.Values) == 0 {
		t.Errorf("media-col-database missing or empty")
	}
	comp := ipp.GetStrings(attrsMsg.Printer, "compression-supported")
	if !slices.Equal(comp, []string{"none"}) {
		t.Errorf("compression-supported=%v, want strictly [none]", comp)
	}

	// Verify CSO S3 browser-header rejection & S2 DNS rebinding protection on loopback IPP port.
	browserReq, _ := http.NewRequest(http.MethodPost, ippURL, bytes.NewReader([]byte{0x02, 0x00}))
	browserReq.Header.Set("Content-Type", "application/ipp")
	browserReq.Header.Set("Origin", "https://evil.example")
	bResp, err := http.DefaultClient.Do(browserReq)
	if err != nil {
		t.Fatalf("browser header test: %v", err)
	}
	_ = bResp.Body.Close()
	if bResp.StatusCode != http.StatusForbidden {
		t.Errorf("CSO S3: expected 403 for Origin header on IPP port, got %d", bResp.StatusCode)
	}

	rebindReq, _ := http.NewRequest(http.MethodPost, ippURL, bytes.NewReader([]byte{0x02, 0x00}))
	rebindReq.Host = fmt.Sprintf("evil.example:%d", d.IPPPort())
	rebindReq.Header.Set("Content-Type", "application/ipp")
	rResp, err := http.DefaultClient.Do(rebindReq)
	if err != nil {
		t.Fatalf("DNS rebinding test: %v", err)
	}
	_ = rResp.Body.Close()
	if rResp.StatusCode != http.StatusMisdirectedRequest {
		t.Errorf("CSO S2: expected 421 for evil Host on IPP port, got %d", rResp.StatusCode)
	}

	// 3. Submit real PWG Raster print job via loopback IPP with color=monochrome, duplex=long, nup=4, copies=2.
	pwgPayload := buildMultiPageColoredPWG(t, 5)
	printReq := ipp.NewRequest(goipp.DefaultVersion, goipp.OpPrintJob, 2, ippURI)
	printReq.Operation.Add(goipp.MakeAttribute("job-name", goipp.TagName, goipp.String("E2E Monochrome 4-Up Duplex")))
	printReq.Operation.Add(goipp.MakeAttribute("document-format", goipp.TagMimeType, goipp.String("image/pwg-raster")))
	printReq.Job.Add(goipp.MakeAttribute("print-color-mode", goipp.TagKeyword, goipp.String("monochrome")))
	printReq.Job.Add(goipp.MakeAttribute("sides", goipp.TagKeyword, goipp.String("two-sided-long-edge")))
	printReq.Job.Add(goipp.MakeAttribute("number-up", goipp.TagInteger, goipp.Integer(4)))
	printReq.Job.Add(goipp.MakeAttribute("copies", goipp.TagInteger, goipp.Integer(2)))
	printReq.Job.Add(goipp.MakeAttribute("media", goipp.TagKeyword, goipp.String("na_letter_8.5x11in")))

	pResp, printMsg := sendRawLoopbackIPP(t, ippURL, printReq, pwgPayload)
	if pResp.StatusCode != http.StatusOK || goipp.Status(printMsg.Code) != goipp.StatusOk {
		t.Fatalf("loopback Print-Job failed: http=%d ipp=%v", pResp.StatusCode, goipp.Status(printMsg.Code))
	}

	// Wait for MockPrinter to receive the job and spool job to reach Completed.
	var captured mockprinter.CapturedJob
	waitUntil(t, 10*time.Second, "MockPrinter to capture completed E2E job", func() bool {
		jobs := d.MockPrinter().CapturedJobs()
		if len(jobs) == 0 {
			return false
		}
		spJobs := d.Spool().ListJobs(paired.ID)
		if len(spJobs) == 0 || spJobs[0].State != spool.StateCompleted {
			return false
		}
		captured = jobs[0]
		return true
	})

	if captured.DecodeErr != nil {
		t.Fatalf("MockPrinter DecodeErr: %v", captured.DecodeErr)
	}
	if captured.ChunkedRequest {
		t.Errorf("HP Smart Tank quirk violated: received chunked transfer encoding")
	}
	if captured.HadExpect100 {
		t.Errorf("HP Smart Tank quirk violated: received Expect: 100-continue")
	}
	if captured.DocumentFormat != raster.FormatPWGRaster {
		t.Errorf("expected downstream format image/pwg-raster, got %q", captured.DocumentFormat)
	}

	// Verify F1 (DownstreamNUp=1), F3 (print-color-mode=monochrome), and sides.
	if nupVal, ok := captured.IPPAttrs["number-up"]; !ok || fmt.Sprint(nupVal) != "1" {
		t.Errorf("F1 invariant violated: downstream IPP number-up=%v (ok=%v), want 1", nupVal, ok)
	}
	if cmVal, ok := captured.IPPAttrs["print-color-mode"]; !ok || fmt.Sprint(cmVal) != "monochrome" {
		t.Errorf("F3 invariant violated: downstream IPP print-color-mode=%v (ok=%v), want monochrome", cmVal, ok)
	}
	if sidesVal, ok := captured.IPPAttrs["sides"]; !ok || fmt.Sprint(sidesVal) != "two-sided-long-edge" {
		t.Errorf("expected downstream IPP sides=two-sided-long-edge, got %v (ok=%v)", sidesVal, ok)
	}

	// Decode PWG headers and verify F3 (sgray_8), F4 (5 pages @ 4-up = 2 sheets, even for duplex), F5 (NumCopies=1).
	pwgPages, err := raster.DecodePWGWithHeaders(bytes.NewReader(captured.RawBytes))
	if err != nil {
		t.Fatalf("DecodePWGWithHeaders on captured job: %v", err)
	}
	if len(pwgPages) != 2 {
		t.Errorf("expected 2 imposed sheets (5 source pages @ 4-up -> 2 sheets, already even for duplex), got %d", len(pwgPages))
	}
	for idx, pg := range pwgPages {
		if pg.Header.NumCopies != 1 {
			t.Errorf("F5 invariant violated on page %d: NumCopies=%d, want 1", idx+1, pg.Header.NumCopies)
		}
		if pg.Header.ColorSpace != raster.PWGColorSpaceSGray || pg.Header.BitsPerColor != 8 || pg.Header.NumColors != 1 {
			t.Errorf("F3 invariant violated on page %d: ColorSpace=%d BPC=%d NumColors=%d, want sgray_8 (18/8/1)",
				idx+1, pg.Header.ColorSpace, pg.Header.BitsPerColor, pg.Header.NumColors)
		}
	}

	// Verify F7 cryptographic spool erasure (.enc and .key wiped immediately on completion).
	spJobs := d.Spool().ListJobs(paired.ID)
	if len(spJobs) == 0 {
		t.Fatal("expected completed job record in spool")
	}
	if d.Spool().PayloadStore().HasJobFiles(spJobs[0].ID) {
		t.Errorf("F7 invariant violated: encrypted spool files still present for completed job %s", spJobs[0].ID)
	}
	entries, _ := os.ReadDir(filepath.Join(d.stateDir, "spool"))
	for _, ent := range entries {
		if strings.HasSuffix(ent.Name(), ".enc") || strings.HasSuffix(ent.Name(), ".key") {
			t.Errorf("F7 invariant violated: leftover spool artifact %q", ent.Name())
		}
	}
}

// Test 2: Mid-daemon mock.MoveToNewPort() DHCP IP/port shift E2E auto-heal.
func TestE2E_DHCPPortShiftAutoHeal(t *testing.T) {
	ctx := context.Background()
	d := startTestDaemon(t, Config{
		MockPrinter: true,
		EnableWebUI: false,
	})

	client, err := ipc.NewClient(d.IPCAddr())
	if err != nil {
		t.Fatalf("ipc.NewClient: %v", err)
	}
	defer client.Close()

	paired := pairMockViaIPC(t, ctx, client)
	oldIPPSPort := d.MockPrinter().IPPSPort()
	oldIPPPort := d.MockPrinter().IPPPort()

	// Simulate DHCP IP / port change mid-daemon.
	newPrimaryPort, err := d.MockPrinter().MoveToNewPort()
	if err != nil {
		t.Fatalf("MockPrinter.MoveToNewPort: %v", err)
	}
	if newPrimaryPort == oldIPPSPort && d.MockPrinter().IPPPort() == oldIPPPort {
		t.Fatalf("expected MoveToNewPort to bind new ports")
	}

	// Submit next print job with ZERO manual intervention.
	job, err := client.PrintTestPage(ctx, paired.ID)
	if err != nil {
		t.Fatalf("PrintTestPage after MoveToNewPort: %v", err)
	}

	waitUntil(t, 12*time.Second, "auto-healed delivery after MoveToNewPort", func() bool {
		j, ok := d.Spool().GetJob(job.ID)
		return ok && j.State == spool.StateCompleted && len(d.MockPrinter().CapturedJobs()) >= 1
	})

	// Verify active endpoint now reflects the relocated port.
	updated, err := client.GetPrinter(ctx, paired.ID)
	if err != nil {
		t.Fatalf("GetPrinter after auto-heal: %v", err)
	}
	if updated.ActiveEndpoint == nil {
		t.Fatalf("expected non-nil ActiveEndpoint after auto-heal")
	}
	if updated.ActiveEndpoint.Port != d.MockPrinter().IPPSPort() && updated.ActiveEndpoint.Port != d.MockPrinter().IPPPort() {
		t.Errorf("expected ActiveEndpoint port to update to new mock port (%d or %d), got %d",
			d.MockPrinter().IPPSPort(), d.MockPrinter().IPPPort(), updated.ActiveEndpoint.Port)
	}
	if !updated.Health.IPAutoHealed {
		t.Errorf("expected Health.IPAutoHealed=true after MoveToNewPort recovery, got %+v", updated.Health)
	}
}

// Test 3: Default mode security invariant (zero :16311 Web UI listener) + CLI over Local IPC.
func TestE2E_DefaultModeZeroWebUI_AndCLIOverIPC(t *testing.T) {
	ctx := context.Background()

	// Pick an unused loopback port to assert it is NOT opened when EnableWebUI=false.
	probeLn, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("probe unused port: %v", err)
	}
	unusedUIPort := probeLn.Addr().(*net.TCPAddr).Port
	_ = probeLn.Close()

	stateDir := t.TempDir()
	d := startTestDaemon(t, Config{
		StateDir:    stateDir,
		UIPort:      unusedUIPort,
		EnableWebUI: false,
		OpenWebUI:   false,
		MockPrinter: true,
	})

	// Security invariant: Web UI port MUST NOT be listening in default desktop mode.
	if d.UIPort() != 0 || d.WebServer() != nil {
		t.Fatalf("expected Web UI disabled by default, got UIPort=%d", d.UIPort())
	}
	conn, dialErr := net.DialTimeout("tcp4", fmt.Sprintf("127.0.0.1:%d", unusedUIPort), 200*time.Millisecond)
	if dialErr == nil {
		_ = conn.Close()
		t.Fatalf("security violation: port %d is unexpectedly listening when EnableWebUI=false", unusedUIPort)
	}
	if _, err := os.Stat(filepath.Join(stateDir, APITokenFileName)); !errors.Is(err, os.ErrNotExist) {
		t.Errorf("api.token should not be created when Web UI is disabled (stat err=%v)", err)
	}

	// Pair mock printer via IPC so CLI commands see a live paired printer.
	client, err := ipc.NewClient(d.IPCAddr())
	if err != nil {
		t.Fatalf("ipc.NewClient: %v", err)
	}
	defer client.Close()
	paired := pairMockViaIPC(t, ctx, client)

	// CLI `status --json` over Local IPC.
	var out, errBuf bytes.Buffer
	code := runCLI(ctx, []string{"status", "--state-dir", stateDir, "--ipc-addr", d.IPCAddr(), "--json"}, &out, &errBuf)
	if code != ExitOK {
		t.Fatalf("status --json exited %d: stderr=%s", code, errBuf.String())
	}
	var st statusOutput
	if err := json.Unmarshal(out.Bytes(), &st); err != nil {
		t.Fatalf("unmarshal status JSON: %v\nraw=%s", err, out.String())
	}
	if !st.DaemonRunning || st.Daemon.UIPort != 0 || len(st.Printers) != 1 || st.Printers[0].ID != paired.ID {
		t.Fatalf("unexpected status JSON: %+v", st)
	}

	// CLI `test-page <slug> --json` over Local IPC.
	out.Reset()
	errBuf.Reset()
	code = runCLI(ctx, []string{"test-page", paired.ID, "--state-dir", stateDir, "--ipc-addr", d.IPCAddr(), "--json"}, &out, &errBuf)
	if code != ExitOK {
		t.Fatalf("test-page exited %d: stderr=%s", code, errBuf.String())
	}
	var jv webui.JobView
	if err := json.Unmarshal(out.Bytes(), &jv); err != nil {
		t.Fatalf("unmarshal test-page JSON: %v", err)
	}
	if jv.ID == "" || jv.PrinterID != paired.ID {
		t.Fatalf("unexpected test-page JobView: %+v", jv)
	}
	waitUntil(t, 10*time.Second, "MockPrinter to receive CLI test-page over IPC", func() bool {
		return len(d.MockPrinter().CapturedJobs()) >= 1
	})

	// CLI `print --dry-run` with flags AFTER positional args.
	pngPath := filepath.Join(t.TempDir(), "sample.png")
	img := image.NewNRGBA(image.Rect(0, 0, 32, 32))
	var pngBuf bytes.Buffer
	_ = png.Encode(&pngBuf, img)
	if err := os.WriteFile(pngPath, pngBuf.Bytes(), 0o600); err != nil {
		t.Fatalf("write sample.png: %v", err)
	}
	out.Reset()
	errBuf.Reset()
	code = runCLI(ctx, []string{"print", paired.ID, pngPath, "--color", "bw-text", "--duplex", "long", "--nup", "4", "--nup-border", "--dry-run", "--json"}, &out, &errBuf)
	if code != ExitOK {
		t.Fatalf("print --dry-run exited %d: stderr=%s", code, errBuf.String())
	}
	if !strings.Contains(out.String(), `"dry_run": true`) {
		t.Errorf("expected dry_run JSON output, got: %s", out.String())
	}
}

// Test 4: Opt-in --web-ui authentication & single-use RedeemURL HttpOnly SameSite=Strict cookie.
func TestE2E_OptInWebUIAuthAndRedeemCookie(t *testing.T) {
	stateDir := t.TempDir()
	d := startTestDaemon(t, Config{
		StateDir:        stateDir,
		EnableWebUI:     true,
		EphemeralUIPort: true,
		UIPort:          0,
	})

	if d.UIPort() <= 0 || d.WebServer() == nil {
		t.Fatalf("expected opt-in Web UI server running, got UIPort=%d", d.UIPort())
	}

	// Verify persisted api.token matches TokenStore.
	tok, err := ReadAPIToken(stateDir)
	if err != nil {
		t.Fatalf("ReadAPIToken: %v", err)
	}
	if tok != d.WebServer().Tokens().Token() {
		t.Fatalf("persisted api.token mismatch")
	}

	healthURL := fmt.Sprintf("http://127.0.0.1:%d/api/health", d.UIPort())
	httpClient := &http.Client{
		Timeout: 5 * time.Second,
		CheckRedirect: func(*http.Request, []*http.Request) error {
			return http.ErrUseLastResponse
		},
	}

	// 1. Unauthenticated /api/health MUST fail with 401.
	resp, err := httpClient.Get(healthURL)
	if err != nil {
		t.Fatalf("unauth GET /api/health: %v", err)
	}
	_ = resp.Body.Close()
	if resp.StatusCode != http.StatusUnauthorized {
		t.Fatalf("expected 401 Unauthorized without token, got %d", resp.StatusCode)
	}

	// 2. Bearer token MUST succeed with 200.
	req, _ := http.NewRequest(http.MethodGet, healthURL, nil)
	req.Header.Set("Authorization", "Bearer "+tok)
	resp, err = httpClient.Do(req)
	if err != nil {
		t.Fatalf("Bearer GET /api/health: %v", err)
	}
	body, _ := io.ReadAll(resp.Body)
	_ = resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("expected 200 OK with Bearer token, got %d (%s)", resp.StatusCode, string(body))
	}

	// 3. RedeemURL() MUST issue 303 redirect setting HttpOnly; SameSite=Strict cookie and burn the nonce.
	redeemURL, err := d.WebRedeemURL()
	if err != nil {
		t.Fatalf("WebRedeemURL: %v", err)
	}
	resp, err = httpClient.Get(redeemURL)
	if err != nil {
		t.Fatalf("GET RedeemURL: %v", err)
	}
	_ = resp.Body.Close()
	if resp.StatusCode != http.StatusSeeOther {
		t.Fatalf("expected 303 See Other from /auth/redeem, got %d", resp.StatusCode)
	}
	if loc := resp.Header.Get("Location"); loc != "/" {
		t.Errorf("expected Location=/, got %q", loc)
	}
	if rp := resp.Header.Get("Referrer-Policy"); rp != "no-referrer" {
		t.Errorf("expected Referrer-Policy=no-referrer, got %q", rp)
	}

	var sessionCookie *http.Cookie
	for _, c := range resp.Cookies() {
		if c.Name == security.SessionCookieName {
			sessionCookie = c
			break
		}
	}
	if sessionCookie == nil {
		t.Fatalf("expected %s cookie from /auth/redeem, got %v", security.SessionCookieName, resp.Cookies())
	}
	if !sessionCookie.HttpOnly {
		t.Errorf("session cookie must be HttpOnly")
	}
	if sessionCookie.SameSite != http.SameSiteStrictMode {
		t.Errorf("session cookie must be SameSite=Strict, got %v", sessionCookie.SameSite)
	}

	// 4. Session cookie works on /api/health.
	cookieReq, _ := http.NewRequest(http.MethodGet, healthURL, nil)
	cookieReq.AddCookie(sessionCookie)
	resp, err = httpClient.Do(cookieReq)
	if err != nil {
		t.Fatalf("cookie GET /api/health: %v", err)
	}
	_ = resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		t.Errorf("expected 200 OK with redeemed session cookie, got %d", resp.StatusCode)
	}

	// 5. Replaying single-use RedeemURL MUST fail with 401.
	resp, err = httpClient.Get(redeemURL)
	if err != nil {
		t.Fatalf("replay RedeemURL: %v", err)
	}
	_ = resp.Body.Close()
	if resp.StatusCode != http.StatusUnauthorized {
		t.Errorf("expected 401 Unauthorized on replayed RedeemURL nonce, got %d", resp.StatusCode)
	}
}

// Test 5: CLI exit codes, read-only commands, dry-run install/uninstall, and config.json round-trip.
func TestCLI_ExitCodesAndReadOnlyCommands(t *testing.T) {
	ctx := context.Background()
	stateDir := t.TempDir()

	// 1. Invalid command -> Exit Code 2 + structured JSON error envelope.
	var out, errBuf bytes.Buffer
	code := runCLI(ctx, []string{"bogus-command", "--json"}, &out, &errBuf)
	if code != ExitInvalidArgs {
		t.Fatalf("invalid subcommand exited %d, want %d", code, ExitInvalidArgs)
	}
	var env webui.ErrorEnvelope
	if err := json.Unmarshal(errBuf.Bytes(), &env); err != nil {
		t.Fatalf("expected structured JSON error on stderr, got: %s (%v)", errBuf.String(), err)
	}
	if env.Error.Code == "" || env.Error.Message == "" || env.Error.Hint == "" {
		t.Errorf("incomplete Problem+Cause+Fix error envelope: %+v", env.Error)
	}

	// 2. Invalid print flags -> Exit Code 2.
	out.Reset()
	errBuf.Reset()
	code = runCLI(ctx, []string{"print", "my-printer", "nonexistent.png", "--nup", "5"}, &out, &errBuf)
	if code != ExitInvalidArgs {
		t.Fatalf("invalid --nup exited %d, want %d", code, ExitInvalidArgs)
	}

	// 3. `version --json` -> Exit Code 0.
	out.Reset()
	errBuf.Reset()
	code = runCLI(ctx, []string{"version", "--json"}, &out, &errBuf)
	if code != ExitOK {
		t.Fatalf("version --json exited %d: %s", code, errBuf.String())
	}
	var ver map[string]string
	if err := json.Unmarshal(out.Bytes(), &ver); err != nil {
		t.Fatalf("unmarshal version JSON: %v", err)
	}
	if ver["version"] != AppVersion || ver["license"] != "Apache-2.0" || ver["os"] != runtime.GOOS {
		t.Errorf("unexpected version payload: %+v", ver)
	}

	// 4. `install --dry-run --json` -> Exit Code 0 (zero OS mutation).
	out.Reset()
	errBuf.Reset()
	code = runCLI(ctx, []string{"install", "--dry-run", "--state-dir", stateDir, "--json"}, &out, &errBuf)
	if code != ExitOK {
		t.Fatalf("install --dry-run exited %d: %s", code, errBuf.String())
	}
	var act osprint.ActionResult
	if err := json.Unmarshal(out.Bytes(), &act); err != nil {
		t.Fatalf("unmarshal install --dry-run JSON: %v", err)
	}
	if !act.DryRun || len(act.Actions) == 0 {
		t.Errorf("expected DryRun=true with >=1 planned action, got %+v", act)
	}

	// 5. `uninstall --dry-run --json` -> Exit Code 0.
	out.Reset()
	errBuf.Reset()
	code = runCLI(ctx, []string{"uninstall", "--dry-run", "--state-dir", stateDir, "--json"}, &out, &errBuf)
	if code != ExitOK {
		t.Fatalf("uninstall --dry-run exited %d: %s", code, errBuf.String())
	}

	// 6. `diagnose --json` -> Exit Code 0 (strictly read-only).
	bundlePath := filepath.Join(t.TempDir(), "diag.json")
	out.Reset()
	errBuf.Reset()
	code = runCLI(ctx, []string{"diagnose", "--state-dir", stateDir, "--bundle", bundlePath, "--json"}, &out, &errBuf)
	if code != ExitOK {
		t.Fatalf("diagnose --json exited %d: %s", code, errBuf.String())
	}
	var diag webui.DiagnosticsResponse
	if err := json.Unmarshal(out.Bytes(), &diag); err != nil {
		t.Fatalf("unmarshal diagnose JSON: %v", err)
	}
	if diag.Report == nil || diag.Report.Platform.OS != runtime.GOOS {
		t.Errorf("unexpected diagnose payload: %+v", diag)
	}
	if f, err := security.OpenPrivateFile(bundlePath); err != nil {
		t.Errorf("expected private diagnostic bundle at %s: %v", bundlePath, err)
	} else {
		_ = f.Close()
	}

	// 7. Private atomic config.json write / LoadConfig round-trip (schema_version=1).
	cfgIn := Config{
		SchemaVersion: ConfigSchemaVersion,
		IPPPort:       16320,
		UIPort:        16321,
		EnableWebUI:   true,
		ForceTUI:      true,
	}
	cfgData, err := json.Marshal(cfgIn)
	if err != nil {
		t.Fatalf("marshal config: %v", err)
	}
	if err := security.WritePrivateFileAtomic(filepath.Join(stateDir, ConfigFileName), cfgData); err != nil {
		t.Fatalf("WritePrivateFileAtomic config: %v", err)
	}
	cfgOut, err := LoadConfig(stateDir)
	if err != nil {
		t.Fatalf("LoadConfig: %v", err)
	}
	if cfgOut.SchemaVersion != ConfigSchemaVersion || cfgOut.IPPPort != 16320 || cfgOut.UIPort != 16321 || !cfgOut.EnableWebUI || !cfgOut.ForceTUI {
		t.Errorf("config round-trip mismatch: %+v", cfgOut)
	}

	// 8. Verify deterministic exit code classification for codes 3, 4, 5.
	if got := classifyError(osprint.ErrElevationRequired).ExitCode; got != ExitElevationRequired {
		t.Errorf("ErrElevationRequired exit=%d, want %d", got, ExitElevationRequired)
	}
	if got := classifyError(transport.ErrUnsupportedProprietaryPrinter).ExitCode; got != ExitPrinterBlocked {
		t.Errorf("ErrUnsupportedProprietaryPrinter exit=%d, want %d", got, ExitPrinterBlocked)
	}
	if got := classifyError(security.ErrCertPinMismatch).ExitCode; got != ExitCertMismatch {
		t.Errorf("ErrCertPinMismatch exit=%d, want %d", got, ExitCertMismatch)
	}
}

func TestPairPrinterIPPSOnlyAndCopiesValidation(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()

	cfg := DefaultConfig()
	cfg.StateDir = t.TempDir()
	cfg.IPCAddr = testIPCAddr(t)
	cfg.EphemeralIPPPort = true
	cfg.IPPPort = 0
	cfg.MockPrinter = true
	cfg.Headless = true
	cfg.DisableTray = true
	cfg.DryRunOS = true

	d, err := StartDaemon(ctx, DaemonOptions{Config: cfg})
	if err != nil {
		t.Fatalf("StartDaemon: %v", err)
	}
	defer func() {
		shutCtx, shutCancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer shutCancel()
		_ = d.Shutdown(shutCtx)
	}()

	mp := d.MockPrinter()
	if mp == nil {
		t.Fatalf("expected mock printer")
	}

	// CSO-01: Pairing with both IPPS and plaintext IPP/RAW9100 endpoints MUST store ONLY IPPS endpoints.
	pv, err := d.PairPrinter(ctx, webui.AddPrinterRequest{
		DisplayName: "IPPS Strict Printer",
		Endpoints: []identity.Endpoint{
			{Transport: identity.TransportIPPS, Host: "127.0.0.1", Port: mp.IPPSPort(), ResourcePath: "/ipp/print"},
			{Transport: identity.TransportIPP, Host: "127.0.0.1", Port: mp.IPPPort(), ResourcePath: "/ipp/print"},
			{Transport: identity.TransportRAW9100, Host: "127.0.0.1", Port: 9100},
		},
		AcceptSPKI: mp.SPKI(),
	})
	if err != nil {
		t.Fatalf("PairPrinter IPPS+plaintext: %v", err)
	}
	rec, ok := d.Store().Get(pv.ID)
	if !ok {
		t.Fatalf("paired printer %q not found in store", pv.ID)
	}
	if len(rec.Endpoints) == 0 {
		t.Fatalf("expected at least 1 IPPS endpoint stored")
	}
	for _, ep := range rec.Endpoints {
		if ep.Transport != identity.TransportIPPS {
			t.Errorf("CSO-01 violation: non-IPPS endpoint %+v stored on IPPS/pinned record", ep)
		}
	}

	// CSO-01: Pairing with AcceptSPKI != "" and ONLY plaintext endpoints MUST fail.
	_, err = d.PairPrinter(ctx, webui.AddPrinterRequest{
		DisplayName: "Pinned Plaintext Reject",
		Endpoints: []identity.Endpoint{
			{Transport: identity.TransportIPP, Host: "127.0.0.1", Port: mp.IPPPort(), ResourcePath: "/ipp/print"},
		},
		AcceptSPKI: mp.SPKI(),
	})
	if !errors.Is(err, webui.ErrBadRequest) {
		t.Errorf("expected ErrBadRequest when pinning SPKI without IPPS endpoint, got %v", err)
	}

	// CSO-01: sendDirectOneShot MUST refuse plaintext fallback when PinnedSPKI != "".
	pinnedPlaintextRec := identity.PrinterRecord{
		ID:         "pinned-no-ipps",
		PinnedSPKI: mp.SPKI(),
		Endpoints: []identity.Endpoint{
			{Transport: identity.TransportIPP, Host: "127.0.0.1", Port: mp.IPPPort(), ResourcePath: "/ipp/print"},
		},
		Capabilities: identity.Capabilities{
			DocumentFormats: []string{raster.FormatPWGRaster},
		},
	}
	if _, err := sendDirectOneShot(ctx, pinnedPlaintextRec, "doc.txt", raster.FormatTextPlain, raster.JobOptions{Copies: 1}, strings.NewReader("secret")); err == nil {
		t.Errorf("expected sendDirectOneShot to reject pinned record with no IPPS endpoint")
	}

	// CSO-02: SubmitPrintJob MUST reject negative and >999 copies, while treating 0 as default=1.
	for _, badCopies := range []int{-1, -100, 1000, math.MaxInt/2 + 1} {
		_, err := d.SubmitPrintJob(ctx, webui.SubmitPrintRequest{
			PrinterID:    pv.ID,
			DocumentName: "bad-copies.txt",
			ContentType:  raster.FormatTextPlain,
			Options:      webui.PrintOptions{Copies: badCopies},
		}, strings.NewReader("hello"))
		if !errors.Is(err, webui.ErrBadRequest) {
			t.Errorf("SubmitPrintJob(copies=%d) error=%v, want ErrBadRequest", badCopies, err)
		}
	}

	// Copies == 0 defaults to 1 and succeeds.
	jv, err := d.SubmitPrintJob(ctx, webui.SubmitPrintRequest{
		PrinterID:    pv.ID,
		DocumentName: "default-copies.txt",
		ContentType:  raster.FormatTextPlain,
		Options:      webui.PrintOptions{Copies: 0},
	}, strings.NewReader("hello default copies"))
	if err != nil {
		t.Fatalf("SubmitPrintJob(copies=0) unexpected error: %v", err)
	}
	if jv.ID == "" {
		t.Errorf("expected non-empty job ID for copies=0 submission")
	}
}
