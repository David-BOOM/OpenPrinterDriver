package webui

import (
	"bufio"
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"mime/multipart"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/David-BOOM/OpenPrinterDriver/internal/identity"
	"github.com/David-BOOM/OpenPrinterDriver/internal/osprint"
	"github.com/David-BOOM/OpenPrinterDriver/internal/raster"
	"github.com/David-BOOM/OpenPrinterDriver/internal/security"
)

const (
	testOldSPKI = "1111111111111111111111111111111111111111111111111111111111111111"
	testNewSPKI = "2222222222222222222222222222222222222222222222222222222222222222"
)

type mockBackend struct {
	mu           sync.Mutex
	printers     map[string]*PrinterView
	jobs         map[string]*JobView
	jobSeq       int
	probeCalls   int
	lastUpload   []byte
	lastPrintReq SubmitPrintRequest
	diagReport   *osprint.DiagnosticReport
}

func newMockBackend() *mockBackend {
	return &mockBackend{
		printers: make(map[string]*PrinterView),
		jobs:     make(map[string]*JobView),
		diagReport: &osprint.DiagnosticReport{
			Platform: osprint.PlatformInfo{
				OS:          "windows",
				Arch:        "amd64",
				RequireIPPS: false,
				WPPActive:   false,
				HasAdmin:    true,
			},
			Queues: []osprint.DiagnosticQueue{
				{
					Name:           "HP Smart Tank 670 (WSD)",
					Driver:         "Microsoft IPP Class Driver",
					Port:           "WSD-12345678-1234-1234-1234-1234567890ab",
					IsWSD:          true,
					IsOwned:        false,
					Status:         "Offline",
					Recommendation: "Create a safe side-by-side OpenPrinterDriver queue.",
				},
			},
			CheckedAt: time.Now().UTC(),
		},
	}
}

func (m *mockBackend) DaemonStatus(_ context.Context) DaemonHealth {
	m.mu.Lock()
	defer m.mu.Unlock()
	return DaemonHealth{
		Status:           "ok",
		Version:          "0.1.0-test",
		IPPPort:          DefaultIPPPort,
		IPPListening:     true,
		PairedCount:      len(m.printers),
		ActiveJobs:       len(m.jobs),
		PDFRasterEnabled: false,
	}
}

func (m *mockBackend) ListPrinters(_ context.Context) ([]PrinterView, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	out := make([]PrinterView, 0, len(m.printers))
	for _, p := range m.printers {
		out = append(out, *p)
	}
	return out, nil
}

func (m *mockBackend) GetPrinter(_ context.Context, id string) (*PrinterView, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	p, ok := m.printers[id]
	if !ok {
		return nil, ErrNotFound
	}
	cp := *p
	return &cp, nil
}

func (m *mockBackend) DiscoverPrinters(_ context.Context) (*DiscoverResponse, error) {
	return &DiscoverResponse{
		Candidates: []DiscoveredPrinter{
			{
				ID:          "hp-smart-tank-670",
				DisplayName: "HP Smart Tank 670 series",
				Identity: identity.PrinterIdentity{
					UUID:          "urn:uuid:11111111-2222-3333-4444-555555555555",
					MakeAndModel:  "HP Smart Tank 670 series",
					TLSSPKISHA256: testOldSPKI,
				},
				Endpoints: []identity.Endpoint{
					{Transport: identity.TransportIPPS, Host: "192.168.1.87", Port: 443, ResourcePath: "/ipp/print"},
					{Transport: identity.TransportIPP, Host: "192.168.1.87", Port: 631, ResourcePath: "/ipp/print"},
				},
				Capabilities: identity.Capabilities{
					DocumentFormats: []string{raster.FormatPWGRaster, raster.FormatURF, raster.FormatPCLm},
					NativeDuplex:    true,
				},
				Tier:            1,
				TierLabel:       "Tier 1 — IPP Everywhere",
				Protocols:       []string{"ipps", "ipp"},
				SPKIFingerprint: testOldSPKI,
				Sources:         []string{"mdns"},
			},
		},
		ScannedAt: time.Now().UTC(),
	}, nil
}

func (m *mockBackend) ProbePrinter(_ context.Context, req ProbePrinterRequest) (*DiscoveredPrinter, error) {
	m.mu.Lock()
	m.probeCalls++
	m.mu.Unlock()
	return &DiscoveredPrinter{
		ID:          "probed-printer",
		DisplayName: "Probed Office Printer",
		Identity: identity.PrinterIdentity{
			MakeAndModel: "Probed Office Printer",
		},
		Endpoints: []identity.Endpoint{
			{Transport: identity.TransportIPP, Host: req.Host, Port: req.Port, ResourcePath: "/ipp/print"},
		},
		Tier:      1,
		TierLabel: "Tier 1 — IPP Everywhere",
		Protocols: []string{"ipp"},
		Sources:   []string{"manual"},
	}, nil
}

func (m *mockBackend) PairPrinter(_ context.Context, req AddPrinterRequest) (*PrinterView, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	now := time.Now().UTC()
	ep := req.Endpoints[0]
	p := &PrinterView{
		ID:             req.Slug,
		DisplayName:    req.DisplayName,
		Paired:         true,
		OSQueueActive:  req.CreateOSQueue,
		OSQueueName:    req.OSQueueName,
		LoopbackIPPURL: fmt.Sprintf("http://127.0.0.1:16310/ipp/printers/%s", req.Slug),
		Identity:       req.Identity,
		ActiveEndpoint: &ep,
		Endpoints:      req.Endpoints,
		Capabilities:   req.Capabilities,
		PinnedSPKI:     req.AcceptSPKI,
		Tier:           1,
		TierLabel:      "Tier 1 — IPP Everywhere",
		Health: HealthView{
			State: StateReady,
			Supplies: []SupplyView{
				{Name: "Black", Level: 78},
				{Name: "Cyan", Level: -3},
				{Name: "Magenta", Level: -2},
				{Name: "Yellow", Level: -1},
			},
			LastCheckedAt: now,
		},
		CreatedAt: now,
		UpdatedAt: now,
	}
	if p.OSQueueActive && p.OSQueueName == "" {
		p.OSQueueName = req.DisplayName + " (OPD)"
	}
	m.printers[p.ID] = p
	cp := *p
	return &cp, nil
}

func (m *mockBackend) UnpairPrinter(_ context.Context, id string) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	if _, ok := m.printers[id]; !ok {
		return ErrNotFound
	}
	delete(m.printers, id)
	return nil
}

func (m *mockBackend) UpdateQuirks(_ context.Context, id string, req UpdateQuirksRequest) (*PrinterView, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	p, ok := m.printers[id]
	if !ok {
		return nil, ErrNotFound
	}
	if req.DisableExpect100Continue != nil {
		p.Quirks.DisableExpect100Continue = *req.DisableExpect100Continue
	}
	if req.ForceBufferedContentLength != nil {
		p.Quirks.ForceBufferedContentLength = *req.ForceBufferedContentLength
	}
	if req.ForceConnectionClose != nil {
		p.Quirks.ForceConnectionClose = *req.ForceConnectionClose
	}
	if req.ForceIPP11 != nil {
		p.Quirks.ForceIPP11 = *req.ForceIPP11
	}
	if req.DisableCreateJob != nil {
		p.Quirks.DisableCreateJob = *req.DisableCreateJob
	}
	if req.WakeRetryDelayMS != nil {
		p.Quirks.WakeRetryDelayMS = *req.WakeRetryDelayMS
	}
	if req.SheetBackOverride != nil {
		p.Quirks.SheetBackOverride = *req.SheetBackOverride
	}
	if req.PreferredFormat != nil {
		p.Quirks.PreferredFormat = *req.PreferredFormat
	}
	p.UpdatedAt = time.Now().UTC()
	cp := *p
	return &cp, nil
}

func (m *mockBackend) RetrustPrinter(_ context.Context, id string, req RetrustRequest) (*PrinterView, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	p, ok := m.printers[id]
	if !ok {
		return nil, ErrNotFound
	}
	p.PinnedSPKI = req.NewSPKI
	p.PendingSPKI = ""
	p.Health.State = StateReady
	p.Health.OldSPKI = ""
	p.Health.NewSPKI = ""
	p.UpdatedAt = time.Now().UTC()
	cp := *p
	return &cp, nil
}

func (m *mockBackend) PrintTestPage(_ context.Context, id string) (*JobView, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	p, ok := m.printers[id]
	if !ok {
		return nil, ErrNotFound
	}
	m.jobSeq++
	now := time.Now().UTC()
	j := &JobView{
		ID:           fmt.Sprintf("job-%d", m.jobSeq),
		PrinterID:    p.ID,
		PrinterName:  p.DisplayName,
		DocumentName: "OpenPrinterDriver Diagnostic Test Page",
		State:        "queued",
		PagesTotal:   1,
		PagesDone:    0,
		ProgressPct:  0,
		CreatedAt:    now,
		UpdatedAt:    now,
	}
	m.jobs[j.ID] = j
	cp := *j
	return &cp, nil
}

func (m *mockBackend) InstallOSQueue(_ context.Context, id string, queueName string) (*PrinterView, *osprint.ActionResult, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	p, ok := m.printers[id]
	if !ok {
		return nil, nil, ErrNotFound
	}
	if queueName == "" {
		queueName = p.DisplayName + " (OPD)"
	}
	p.OSQueueActive = true
	p.OSQueueName = queueName
	cp := *p
	return &cp, &osprint.ActionResult{DryRun: false}, nil
}

func (m *mockBackend) UninstallOSQueue(_ context.Context, id string) (*PrinterView, *osprint.ActionResult, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	p, ok := m.printers[id]
	if !ok {
		return nil, nil, ErrNotFound
	}
	p.OSQueueActive = false
	p.OSQueueName = ""
	cp := *p
	return &cp, &osprint.ActionResult{DryRun: false}, nil
}

func (m *mockBackend) ListJobs(_ context.Context) ([]JobView, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	out := make([]JobView, 0, len(m.jobs))
	for _, j := range m.jobs {
		out = append(out, *j)
	}
	return out, nil
}

func (m *mockBackend) SubmitPrintJob(_ context.Context, req SubmitPrintRequest, body io.Reader) (*JobView, error) {
	data, err := io.ReadAll(body)
	if err != nil {
		return nil, err
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	p, ok := m.printers[req.PrinterID]
	if !ok {
		return nil, ErrNotFound
	}
	m.lastUpload = data
	m.lastPrintReq = req
	m.jobSeq++
	now := time.Now().UTC()
	state := "queued"
	var md *ManualDuplexState
	if req.Options.Duplex.IsManual() {
		state = "waiting_manual_duplex"
		edge := "long"
		if req.Options.Duplex.IsShortEdge() {
			edge = "short"
		}
		md = &ManualDuplexState{
			WaitingForPass2: true,
			FlipEdge:        edge,
			OddPageCount:    true,
			Pass1Sheets:     2,
			Pass2Sheets:     1,
		}
	}
	j := &JobView{
		ID:           fmt.Sprintf("job-%d", m.jobSeq),
		PrinterID:    p.ID,
		PrinterName:  p.DisplayName,
		DocumentName: req.DocumentName,
		State:        state,
		PagesTotal:   3,
		PagesDone:    1,
		ProgressPct:  33,
		ColorMode:    string(req.Options.ColorMode),
		Duplex:       string(req.Options.Duplex),
		NUp:          req.Options.NUp,
		Copies:       req.Options.Copies,
		Media:        req.Options.Media,
		ManualDuplex: md,
		CreatedAt:    now,
		UpdatedAt:    now,
	}
	m.jobs[j.ID] = j
	cp := *j
	return &cp, nil
}

func (m *mockBackend) CancelJob(_ context.Context, id string) (*JobView, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	j, ok := m.jobs[id]
	if !ok {
		return nil, ErrNotFound
	}
	j.State = "canceled"
	j.UpdatedAt = time.Now().UTC()
	cp := *j
	return &cp, nil
}

func (m *mockBackend) RetryJob(_ context.Context, id string) (*JobView, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	j, ok := m.jobs[id]
	if !ok {
		return nil, ErrNotFound
	}
	j.State = "queued"
	j.UpdatedAt = time.Now().UTC()
	cp := *j
	return &cp, nil
}

func (m *mockBackend) ResumeManualDuplex(_ context.Context, id string) (*JobView, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	j, ok := m.jobs[id]
	if !ok {
		return nil, ErrNotFound
	}
	j.State = "printing"
	if j.ManualDuplex != nil {
		j.ManualDuplex.WaitingForPass2 = false
	}
	j.UpdatedAt = time.Now().UTC()
	cp := *j
	return &cp, nil
}

func (m *mockBackend) ConfirmRetryJob(_ context.Context, id string) (*JobView, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	j, ok := m.jobs[id]
	if !ok {
		return nil, ErrNotFound
	}
	j.State = "queued"
	j.UpdatedAt = time.Now().UTC()
	cp := *j
	return &cp, nil
}

func (m *mockBackend) DiagnoseOS(_ context.Context) (*osprint.DiagnosticReport, error) {
	return m.diagReport, nil
}

func newTestServer(t *testing.T) (*Server, *mockBackend) {
	t.Helper()
	mb := newMockBackend()
	srv, err := NewServer(Config{
		Port:    DefaultPort,
		Backend: mb,
	})
	if err != nil {
		t.Fatalf("NewServer failed: %v", err)
	}
	return srv, mb
}

func doReq(srv *Server, method, target string, body io.Reader, headers map[string]string) *httptest.ResponseRecorder {
	req := httptest.NewRequest(method, target, body)
	req.Host = fmt.Sprintf("127.0.0.1:%d", srv.Port())
	for k, v := range headers {
		if strings.EqualFold(k, "Host") {
			req.Host = v
		} else {
			req.Header.Set(k, v)
		}
	}
	rr := httptest.NewRecorder()
	srv.Handler().ServeHTTP(rr, req)
	return rr
}

func bearerHeader(srv *Server) map[string]string {
	return map[string]string{
		"Authorization": "Bearer " + srv.Tokens().Token(),
	}
}

func TestSecurityCSORegressions(t *testing.T) {
	srv, _ := newTestServer(t)

	t.Run("UnauthenticatedAPIRejected401", func(t *testing.T) {
		endpoints := [][2]string{
			{http.MethodGet, "/api/health"},
			{http.MethodGet, "/api/printers"},
			{http.MethodGet, "/api/jobs"},
			{http.MethodGet, "/api/diagnostics"},
			{http.MethodGet, "/api/events"},
			{http.MethodPost, "/api/printers/discover"},
			{http.MethodPost, "/api/jobs"},
		}
		for _, ep := range endpoints {
			rr := doReq(srv, ep[0], ep[1], nil, nil)
			if rr.Code != http.StatusUnauthorized {
				t.Errorf("%s %s without auth: got %d, want 401", ep[0], ep[1], rr.Code)
			}
		}
	})

	t.Run("DNSRebindingRejected421", func(t *testing.T) {
		for _, badHost := range []string{"evil.com", "evil.com:16311", "127.0.0.1:9999", "localhost:80"} {
			rr := doReq(srv, http.MethodGet, "/api/printers", nil, map[string]string{
				"Host":          badHost,
				"Authorization": "Bearer " + srv.Tokens().Token(),
			})
			if rr.Code != http.StatusMisdirectedRequest {
				t.Errorf("Host %q: got %d, want 421", badHost, rr.Code)
			}
		}
	})

	t.Run("CrossSitePOSTAndCORSPreflightRejected403", func(t *testing.T) {
		rr := doReq(srv, http.MethodPost, "/api/printers/discover", nil, map[string]string{
			"Authorization":  "Bearer " + srv.Tokens().Token(),
			"Sec-Fetch-Site": "cross-site",
		})
		if rr.Code != http.StatusForbidden {
			t.Errorf("cross-site POST: got %d, want 403", rr.Code)
		}

		rrOrigin := doReq(srv, http.MethodPost, "/api/printers/discover", nil, map[string]string{
			"Authorization": "Bearer " + srv.Tokens().Token(),
			"Origin":        "https://attacker.example",
		})
		if rrOrigin.Code != http.StatusForbidden {
			t.Errorf("cross-origin POST: got %d, want 403", rrOrigin.Code)
		}

		rrOpt := doReq(srv, http.MethodOptions, "/api/printers", nil, map[string]string{
			"Origin":                         "https://attacker.example",
			"Access-Control-Request-Method":  "POST",
			"Access-Control-Request-Headers": "Authorization",
		})
		if rrOpt.Code != http.StatusForbidden {
			t.Errorf("OPTIONS preflight: got %d, want 403", rrOpt.Code)
		}
		if acao := rrOpt.Header().Get("Access-Control-Allow-Origin"); acao != "" {
			t.Errorf("unexpected Access-Control-Allow-Origin header: %q", acao)
		}
	})

	t.Run("RedeemNonceSingleUseAndCookie", func(t *testing.T) {
		redeemURL, err := srv.RedeemURL()
		if err != nil {
			t.Fatalf("RedeemURL failed: %v", err)
		}
		if err := osprint.ValidateLoopbackBrowserURL(redeemURL); err != nil {
			t.Fatalf("RedeemURL failed ValidateLoopbackBrowserURL(%q): %v", redeemURL, err)
		}
		u, err := url.Parse(redeemURL)
		if err != nil {
			t.Fatalf("parse RedeemURL: %v", err)
		}

		// First redemption succeeds -> 303 to / + HttpOnly SameSite=Strict cookie.
		rr := doReq(srv, http.MethodGet, u.RequestURI(), nil, nil)
		if rr.Code != http.StatusSeeOther {
			t.Fatalf("first redeem: got %d, want 303 (body=%s)", rr.Code, rr.Body.String())
		}
		if loc := rr.Header().Get("Location"); loc != "/" {
			t.Errorf("redeem redirect Location: got %q, want /", loc)
		}
		if rp := rr.Header().Get("Referrer-Policy"); rp != "no-referrer" {
			t.Errorf("Referrer-Policy: got %q, want no-referrer", rp)
		}
		cookies := rr.Result().Cookies()
		var sessCookie *http.Cookie
		for _, c := range cookies {
			if c.Name == security.SessionCookieName {
				sessCookie = c
			}
		}
		if sessCookie == nil {
			t.Fatalf("expected %s cookie to be set", security.SessionCookieName)
		}
		if !sessCookie.HttpOnly || sessCookie.SameSite != http.SameSiteStrictMode {
			t.Errorf("session cookie flags invalid: HttpOnly=%v SameSite=%v", sessCookie.HttpOnly, sessCookie.SameSite)
		}

		// Cookie authenticates /api/printers.
		req := httptest.NewRequest(http.MethodGet, "/api/printers", nil)
		req.Host = fmt.Sprintf("127.0.0.1:%d", srv.Port())
		req.AddCookie(sessCookie)
		rrAuthed := httptest.NewRecorder()
		srv.Handler().ServeHTTP(rrAuthed, req)
		if rrAuthed.Code != http.StatusOK {
			t.Errorf("cookie-authenticated /api/printers: got %d, want 200", rrAuthed.Code)
		}

		// Reusing the exact same nonce MUST fail with 401!
		rrReplay := doReq(srv, http.MethodGet, u.RequestURI(), nil, nil)
		if rrReplay.Code != http.StatusUnauthorized {
			t.Errorf("reused redeem nonce: got %d, want 401", rrReplay.Code)
		}

		// Also verify ?code=<nonce> compatibility works once and rejects reuse.
		codeNonce, err := srv.Tokens().IssueRedeemNonce()
		if err != nil {
			t.Fatalf("IssueRedeemNonce: %v", err)
		}
		rrCode := doReq(srv, http.MethodGet, "/auth/redeem?code="+codeNonce, nil, nil)
		if rrCode.Code != http.StatusSeeOther {
			t.Errorf("?code= redeem: got %d, want 303", rrCode.Code)
		}
		rrCodeReplay := doReq(srv, http.MethodGet, "/auth/redeem?code="+codeNonce, nil, nil)
		if rrCodeReplay.Code != http.StatusUnauthorized {
			t.Errorf("reused ?code= redeem: got %d, want 401", rrCodeReplay.Code)
		}
	})

	t.Run("StaticAssetsStrictCSPSecurityHeaders", func(t *testing.T) {
		for _, path := range []string{"/", "/static/app.css", "/static/app.js", "/static/favicon.svg"} {
			rr := doReq(srv, http.MethodGet, path, nil, nil)
			if rr.Code != http.StatusOK {
				t.Fatalf("GET %s: got %d, want 200", path, rr.Code)
			}
			csp := rr.Header().Get("Content-Security-Policy")
			if !strings.Contains(csp, "script-src 'self'") || !strings.Contains(csp, "style-src 'self'") || !strings.Contains(csp, "frame-ancestors 'none'") {
				t.Errorf("%s weak CSP: %q", path, csp)
			}
			if strings.Contains(csp, "unsafe-inline") || strings.Contains(csp, "unsafe-eval") {
				t.Errorf("%s CSP must not allow unsafe-inline/unsafe-eval: %q", path, csp)
			}
			if xfo := rr.Header().Get("X-Frame-Options"); xfo != "DENY" {
				t.Errorf("%s X-Frame-Options: got %q, want DENY", path, xfo)
			}
			if rp := rr.Header().Get("Referrer-Policy"); rp != "no-referrer" {
				t.Errorf("%s Referrer-Policy: got %q, want no-referrer", path, rp)
			}
			if xcto := rr.Header().Get("X-Content-Type-Options"); xcto != "nosniff" {
				t.Errorf("%s X-Content-Type-Options: got %q, want nosniff", path, xcto)
			}
			if path == "/" {
				htmlBody := rr.Body.String()
				if strings.Contains(htmlBody, "<style") || strings.Contains(htmlBody, "style=\"") {
					t.Errorf("index.html must not contain inline styles")
				}
				if strings.Contains(htmlBody, "onclick=") || strings.Contains(htmlBody, "onerror=") {
					t.Errorf("index.html must not contain inline event handlers")
				}
			}
			if path == "/static/app.js" {
				jsBody := rr.Body.String()
				if strings.Contains(jsBody, "innerHTML") || strings.Contains(jsBody, "outerHTML") {
					t.Errorf("app.js must never use innerHTML/outerHTML (DOM XSS invariant)")
				}
			}
		}
	})
}

func TestSSRFAndValidationGuards(t *testing.T) {
	srv, mb := newTestServer(t)

	blockedProbes := []string{
		`{"host":"127.0.0.1","port":631}`,
		`{"host":"::ffff:127.0.0.1","port":631}`,
		`{"host":"169.254.169.254","port":80}`,
		`{"host":"::ffff:169.254.169.254","port":80}`,
		`{"host":"fd00:ec2::254","port":80}`,
		`{"host":"8.8.8.8","port":631}`,
		`{"host":"192.168.1.50","port":22}`,
		`{"host":"192.168.1.50","port":16311}`,
		`{"host":"not-an-ip.local","port":631}`,
	}
	for _, payload := range blockedProbes {
		rr := doReq(srv, http.MethodPost, "/api/printers/probe", strings.NewReader(payload), bearerHeader(srv))
		if rr.Code != http.StatusBadRequest {
			t.Errorf("probe %s: got %d, want 400 (body=%s)", payload, rr.Code, rr.Body.String())
		}
		var env ErrorEnvelope
		if err := json.Unmarshal(rr.Body.Bytes(), &env); err != nil {
			t.Errorf("probe %s: invalid error JSON: %v", payload, err)
		}
		if env.Error.Code == "" || env.Error.Message == "" || env.Error.Hint == "" {
			t.Errorf("probe %s: incomplete Problem+Cause+Fix envelope: %+v", payload, env.Error)
		}
	}
	if mb.probeCalls != 0 {
		t.Fatalf("blocked SSRF probes must NEVER reach backend; got %d calls", mb.probeCalls)
	}

	// Command-injection / traversal slug attempts rejected before backend.
	for _, badSlug := range []string{"-flag", "UPPER", "bad$slug", "dot.slug"} {
		rr := doReq(srv, http.MethodDelete, "/api/printers/"+badSlug, nil, bearerHeader(srv))
		if rr.Code != http.StatusBadRequest {
			t.Errorf("bad slug %q: got %d, want 400", badSlug, rr.Code)
		}
	}

	// Unknown JSON field rejected strictly.
	rrUnknown := doReq(srv, http.MethodPost, "/api/printers/probe", strings.NewReader(`{"host":"192.168.1.10","extra":true}`), bearerHeader(srv))
	if rrUnknown.Code != http.StatusBadRequest {
		t.Errorf("unknown JSON field: got %d, want 400", rrUnknown.Code)
	}
}

func TestFullHappyPathAPIFlow(t *testing.T) {
	srv, mb := newTestServer(t)
	auth := bearerHeader(srv)

	// 1. Authenticated /api/health & /api/auth/redeem-url
	rrHealth := doReq(srv, http.MethodGet, "/api/health", nil, auth)
	if rrHealth.Code != http.StatusOK {
		t.Fatalf("GET /api/health: %d %s", rrHealth.Code, rrHealth.Body.String())
	}
	var dh DaemonHealth
	if err := json.Unmarshal(rrHealth.Body.Bytes(), &dh); err != nil || dh.Status != "ok" || dh.IPPPort != DefaultIPPPort {
		t.Fatalf("unexpected /api/health payload: %+v err=%v", dh, err)
	}

	rrRedeemAPI := doReq(srv, http.MethodPost, "/api/auth/redeem-url", nil, auth)
	if rrRedeemAPI.Code != http.StatusOK {
		t.Fatalf("POST /api/auth/redeem-url: %d", rrRedeemAPI.Code)
	}

	// 2. Discover LAN printers
	rrDisc := doReq(srv, http.MethodPost, "/api/printers/discover", nil, auth)
	if rrDisc.Code != http.StatusOK {
		t.Fatalf("POST /api/printers/discover: %d %s", rrDisc.Code, rrDisc.Body.String())
	}
	var disc DiscoverResponse
	if err := json.Unmarshal(rrDisc.Body.Bytes(), &disc); err != nil || len(disc.Candidates) != 1 {
		t.Fatalf("unexpected discover response: %+v err=%v", disc, err)
	}

	// 3. Probe valid private LAN IP
	rrProbe := doReq(srv, http.MethodPost, "/api/printers/probe", strings.NewReader(`{"host":"192.168.1.87","port":631}`), auth)
	if rrProbe.Code != http.StatusOK {
		t.Fatalf("POST /api/printers/probe: %d %s", rrProbe.Code, rrProbe.Body.String())
	}

	// 4. Pair printer (including control/bidi characters in DisplayName to verify sanitization)
	pairReq := AddPrinterRequest{
		Slug:          "hp-smart-tank-670",
		DisplayName:   "HP Smart Tank 670\u202e\x07 series",
		Identity:      disc.Candidates[0].Identity,
		Endpoints:     disc.Candidates[0].Endpoints,
		Capabilities:  disc.Candidates[0].Capabilities,
		AcceptSPKI:    testOldSPKI,
		CreateOSQueue: false,
	}
	pairBody, _ := json.Marshal(pairReq)
	rrPair := doReq(srv, http.MethodPost, "/api/printers/pair", bytes.NewReader(pairBody), auth)
	if rrPair.Code != http.StatusCreated {
		t.Fatalf("POST /api/printers/pair: %d %s", rrPair.Code, rrPair.Body.String())
	}
	var pairResp struct {
		Printer PrinterView `json:"printer"`
	}
	if err := json.Unmarshal(rrPair.Body.Bytes(), &pairResp); err != nil {
		t.Fatalf("decode pair response: %v", err)
	}
	if pairResp.Printer.DisplayName != "HP Smart Tank 670 series" {
		t.Errorf("expected control/bidi stripped from display_name, got %q", pairResp.Printer.DisplayName)
	}

	// 5. Update Ponytail quirks
	quirksJSON := `{"disable_expect_100_continue":true,"force_buffered_content_length":true,"force_connection_close":true,"sheet_back_override":"rotated","preferred_format":"image/pwg-raster"}`
	rrQuirks := doReq(srv, http.MethodPatch, "/api/printers/hp-smart-tank-670/quirks", strings.NewReader(quirksJSON), auth)
	if rrQuirks.Code != http.StatusOK {
		t.Fatalf("PATCH quirks: %d %s", rrQuirks.Code, rrQuirks.Body.String())
	}
	var quirksResp struct {
		Printer PrinterView `json:"printer"`
	}
	_ = json.Unmarshal(rrQuirks.Body.Bytes(), &quirksResp)
	if !quirksResp.Printer.Quirks.DisableExpect100Continue || !quirksResp.Printer.Quirks.ForceBufferedContentLength ||
		!quirksResp.Printer.Quirks.ForceConnectionClose || quirksResp.Printer.Quirks.SheetBackOverride != "rotated" ||
		quirksResp.Printer.Quirks.PreferredFormat != raster.FormatPWGRaster {
		t.Errorf("quirks not updated as expected: %+v", quirksResp.Printer.Quirks)
	}

	// 6. Install & Uninstall OS queue
	rrQAdd := doReq(srv, http.MethodPost, "/api/printers/hp-smart-tank-670/queue", strings.NewReader(`{"queue_name":"HP Tank OPD"}`), auth)
	if rrQAdd.Code != http.StatusOK {
		t.Fatalf("POST queue: %d %s", rrQAdd.Code, rrQAdd.Body.String())
	}
	rrQDel := doReq(srv, http.MethodDelete, "/api/printers/hp-smart-tank-670/queue", nil, auth)
	if rrQDel.Code != http.StatusOK {
		t.Fatalf("DELETE queue: %d %s", rrQDel.Code, rrQDel.Body.String())
	}

	// 7. Print Test Page
	rrTest := doReq(srv, http.MethodPost, "/api/printers/hp-smart-tank-670/test-page", nil, auth)
	if rrTest.Code != http.StatusAccepted {
		t.Fatalf("POST test-page: %d %s", rrTest.Code, rrTest.Body.String())
	}

	// 8. Multipart Direct Print upload (fields before file -> streaming path!)
	var mpBuf bytes.Buffer
	mw := multipart.NewWriter(&mpBuf)
	for k, v := range map[string]string{
		"printer_id":  "hp-smart-tank-670",
		"color_mode":  "bw-photo",
		"dither_mode": "floyd-steinberg",
		"duplex":      "manual-long-edge",
		"nup":         "4",
		"nup_border":  "true",
		"nup_order":   "lrtb",
		"scale_mode":  "fit",
		"orientation": "portrait",
		"page_ranges": "1-3,5",
		"copies":      "2",
		"collate":     "true",
		"media":       "A4",
		"quality":     "5",
	} {
		_ = mw.WriteField(k, v)
	}
	fw, err := mw.CreateFormFile("file", "invoice.txt")
	if err != nil {
		t.Fatalf("CreateFormFile: %v", err)
	}
	sampleDoc := []byte("OpenPrinterDriver direct print payload")
	_, _ = fw.Write(sampleDoc)
	_ = mw.Close()

	uploadHeaders := map[string]string{
		"Authorization": "Bearer " + srv.Tokens().Token(),
		"Content-Type":  mw.FormDataContentType(),
	}
	rrJob := doReq(srv, http.MethodPost, "/api/jobs", &mpBuf, uploadHeaders)
	if rrJob.Code != http.StatusAccepted {
		t.Fatalf("POST /api/jobs: %d %s", rrJob.Code, rrJob.Body.String())
	}
	var jobResp struct {
		Job JobView `json:"job"`
	}
	if err := json.Unmarshal(rrJob.Body.Bytes(), &jobResp); err != nil {
		t.Fatalf("decode job response: %v", err)
	}
	if !bytes.Equal(mb.lastUpload, sampleDoc) {
		t.Errorf("uploaded bytes mismatch: got %q, want %q", mb.lastUpload, sampleDoc)
	}
	if mb.lastPrintReq.Options.NUp != 4 || !mb.lastPrintReq.Options.NUpBorder ||
		mb.lastPrintReq.Options.Duplex != raster.DuplexManualLongEdge ||
		mb.lastPrintReq.Options.ColorMode != raster.ColorModeBiLevel ||
		mb.lastPrintReq.Options.DitherMode != raster.DitherFloydSteinberg ||
		mb.lastPrintReq.Options.Copies != 2 || mb.lastPrintReq.Options.Media != "A4" ||
		mb.lastPrintReq.Options.Quality != 5 {
		t.Errorf("parsed print options mismatch: %+v", mb.lastPrintReq.Options)
	}

	jobID := jobResp.Job.ID

	// 9. Resume manual duplex, confirm-retry, retry, cancel
	if rr := doReq(srv, http.MethodPost, "/api/jobs/"+jobID+"/resume-duplex", nil, auth); rr.Code != http.StatusAccepted {
		t.Fatalf("resume-duplex: %d %s", rr.Code, rr.Body.String())
	}
	if rr := doReq(srv, http.MethodPost, "/api/jobs/"+jobID+"/confirm-retry", nil, auth); rr.Code != http.StatusAccepted {
		t.Fatalf("confirm-retry: %d %s", rr.Code, rr.Body.String())
	}
	if rr := doReq(srv, http.MethodPost, "/api/jobs/"+jobID+"/retry", nil, auth); rr.Code != http.StatusAccepted {
		t.Fatalf("retry: %d %s", rr.Code, rr.Body.String())
	}
	if rr := doReq(srv, http.MethodPost, "/api/jobs/"+jobID+"/cancel", nil, auth); rr.Code != http.StatusOK {
		t.Fatalf("cancel: %d %s", rr.Code, rr.Body.String())
	}

	// 10. Cert re-trust (rejects unconfirmed, accepts explicit confirm=true)
	rrBadRetrust := doReq(srv, http.MethodPost, "/api/printers/hp-smart-tank-670/retrust",
		strings.NewReader(fmt.Sprintf(`{"new_spki":%q,"confirm":false}`, testNewSPKI)), auth)
	if rrBadRetrust.Code != http.StatusBadRequest {
		t.Fatalf("unconfirmed retrust: got %d, want 400", rrBadRetrust.Code)
	}
	rrRetrust := doReq(srv, http.MethodPost, "/api/printers/hp-smart-tank-670/retrust",
		strings.NewReader(fmt.Sprintf(`{"expected_old_spki":%q,"new_spki":%q,"confirm":true}`, testOldSPKI, testNewSPKI)), auth)
	if rrRetrust.Code != http.StatusOK {
		t.Fatalf("confirmed retrust: got %d %s", rrRetrust.Code, rrRetrust.Body.String())
	}

	// 11. Diagnostics
	rrDiag := doReq(srv, http.MethodGet, "/api/diagnostics", nil, auth)
	if rrDiag.Code != http.StatusOK {
		t.Fatalf("GET /api/diagnostics: %d %s", rrDiag.Code, rrDiag.Body.String())
	}
	var diagResp DiagnosticsResponse
	if err := json.Unmarshal(rrDiag.Body.Bytes(), &diagResp); err != nil || diagResp.Report == nil || len(diagResp.Report.Queues) != 1 {
		t.Fatalf("unexpected diagnostics payload: %+v err=%v", diagResp, err)
	}

	// 12. Unpair printer
	rrDel := doReq(srv, http.MethodDelete, "/api/printers/hp-smart-tank-670", nil, auth)
	if rrDel.Code != http.StatusOK {
		t.Fatalf("DELETE /api/printers/hp-smart-tank-670: %d %s", rrDel.Code, rrDel.Body.String())
	}
}

func TestMultipartFallbackOrderAndValidationErrors(t *testing.T) {
	srv, mb := newTestServer(t)
	auth := bearerHeader(srv)

	// Pair a printer first without explicit slug (exercises automatic identity.GenerateSlug).
	pairJSON := `{"display_name":"Office Laser","identity":{"make_and_model":"Brother HL-L2350DW"},"endpoints":[{"transport":"ipp","host":"192.168.1.44","port":631,"resource_path":"/ipp/print"}]}`
	rrPair := doReq(srv, http.MethodPost, "/api/printers/pair", strings.NewReader(pairJSON), auth)
	if rrPair.Code != http.StatusCreated {
		t.Fatalf("pair auto-slug: %d %s", rrPair.Code, rrPair.Body.String())
	}
	var paired struct {
		Printer PrinterView `json:"printer"`
	}
	if err := json.Unmarshal(rrPair.Body.Bytes(), &paired); err != nil {
		t.Fatalf("decode paired: %v", err)
	}
	if err := security.ValidatePrinterSlug(paired.Printer.ID); err != nil {
		t.Fatalf("auto-generated slug invalid: %q (%v)", paired.Printer.ID, err)
	}

	// Send 'file' BEFORE 'printer_id' to verify safe in-memory fallback (zero /tmp spill).
	var buf bytes.Buffer
	mw := multipart.NewWriter(&buf)
	fw, _ := mw.CreateFormFile("file", "notes.txt")
	_, _ = fw.Write([]byte("fallback order upload"))
	_ = mw.WriteField("printer_id", paired.Printer.ID)
	_ = mw.WriteField("color_mode", "bw-text")
	_ = mw.Close()

	rrUpload := doReq(srv, http.MethodPost, "/api/jobs", &buf, map[string]string{
		"Authorization": "Bearer " + srv.Tokens().Token(),
		"Content-Type":  mw.FormDataContentType(),
	})
	if rrUpload.Code != http.StatusAccepted {
		t.Fatalf("file-before-fields upload: got %d, want 202 (%s)", rrUpload.Code, rrUpload.Body.String())
	}
	if string(mb.lastUpload) != "fallback order upload" {
		t.Errorf("fallback bytes mismatch: got %q", string(mb.lastUpload))
	}
	if mb.lastPrintReq.Options.ColorMode != raster.ColorModeBiLevel || mb.lastPrintReq.Options.DitherMode != raster.DitherThreshold {
		t.Errorf("bw-text mapping mismatch: %+v", mb.lastPrintReq.Options)
	}

	// Non-multipart Content-Type rejected with 415.
	rrBadCT := doReq(srv, http.MethodPost, "/api/jobs", strings.NewReader("{}"), map[string]string{
		"Authorization": "Bearer " + srv.Tokens().Token(),
		"Content-Type":  "application/json",
	})
	if rrBadCT.Code != http.StatusUnsupportedMediaType {
		t.Errorf("non-multipart POST /api/jobs: got %d, want 415", rrBadCT.Code)
	}

	// Invalid page range & N-up rejected with 400 structured envelope.
	var badBuf bytes.Buffer
	mwBad := multipart.NewWriter(&badBuf)
	_ = mwBad.WriteField("printer_id", paired.Printer.ID)
	_ = mwBad.WriteField("nup", "7")
	fwBad, _ := mwBad.CreateFormFile("file", "notes.txt")
	_, _ = fwBad.Write([]byte("hello"))
	_ = mwBad.Close()
	rrBadNUp := doReq(srv, http.MethodPost, "/api/jobs", &badBuf, map[string]string{
		"Authorization": "Bearer " + srv.Tokens().Token(),
		"Content-Type":  mwBad.FormDataContentType(),
	})
	if rrBadNUp.Code != http.StatusBadRequest {
		t.Errorf("invalid nup=7: got %d, want 400", rrBadNUp.Code)
	}
}

func TestSSEStreamDeliveryHeartbeatAndClientCap(t *testing.T) {
	mb := newMockBackend()
	var lastCount atomic.Int32
	countCh := make(chan int, 16)

	srv, err := NewServer(Config{
		Port:          0,
		EphemeralPort: true,
		Backend:       mb,
		MaxSSEClients: 2,
		SSEHeartbeat:  40 * time.Millisecond,
		OnClientCountChange: func(n int) {
			lastCount.Store(int32(n))
			select {
			case countCh <- n:
			default:
			}
		},
	})
	if err != nil {
		t.Fatalf("NewServer: %v", err)
	}

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	if _, err := srv.Listen(); err != nil {
		t.Fatalf("Listen: %v", err)
	}
	serveErrCh := make(chan error, 1)
	go func() {
		serveErrCh <- srv.Serve(ctx)
	}()
	defer func() {
		cancel()
		<-serveErrCh
	}()

	baseURL := fmt.Sprintf("http://127.0.0.1:%d", srv.Port())
	token := srv.Tokens().Token()

	openSSE := func(reqCtx context.Context) (*http.Response, error) {
		req, err := http.NewRequestWithContext(reqCtx, http.MethodGet, baseURL+"/api/events", nil)
		if err != nil {
			return nil, err
		}
		req.Header.Set("Authorization", "Bearer "+token)
		return http.DefaultClient.Do(req)
	}

	// Open client 1
	c1Ctx, c1Cancel := context.WithCancel(context.Background())
	resp1, err := openSSE(c1Ctx)
	if err != nil {
		t.Fatalf("open SSE client 1: %v", err)
	}
	defer resp1.Body.Close()
	if resp1.StatusCode != http.StatusOK {
		t.Fatalf("SSE client 1 status: %d, want 200", resp1.StatusCode)
	}

	// Open client 2
	c2Ctx, c2Cancel := context.WithCancel(context.Background())
	resp2, err := openSSE(c2Ctx)
	if err != nil {
		t.Fatalf("open SSE client 2: %v", err)
	}
	defer resp2.Body.Close()
	if resp2.StatusCode != http.StatusOK {
		t.Fatalf("SSE client 2 status: %d, want 200", resp2.StatusCode)
	}

	// 3rd client MUST be rejected with 503 (bounded subscriber cap!)
	c3Ctx, c3Cancel := context.WithTimeout(context.Background(), 2*time.Second)
	defer c3Cancel()
	resp3, err := openSSE(c3Ctx)
	if err != nil {
		t.Fatalf("open SSE client 3: %v", err)
	}
	resp3.Body.Close()
	if resp3.StatusCode != http.StatusServiceUnavailable {
		t.Fatalf("SSE client 3 (over cap): got %d, want 503", resp3.StatusCode)
	}

	// Publish a live health event and read frames on client 1.
	srv.Events().Publish(Event{
		Type: EventHealth,
		Data: map[string]any{"printer_id": "hp-smart-tank-670", "state": StateReady},
	})

	reader := bufio.NewReader(resp1.Body)
	var sawReady, sawHealth, sawKeepalive bool
	deadline := time.Now().Add(2 * time.Second)
	for time.Now().Before(deadline) && (!sawReady || !sawHealth || !sawKeepalive) {
		line, rerr := reader.ReadString('\n')
		if rerr != nil {
			t.Fatalf("SSE read failed before receiving expected events: %v", rerr)
		}
		if strings.HasPrefix(line, "event: ready") {
			sawReady = true
		}
		if strings.HasPrefix(line, "event: health") {
			sawHealth = true
		}
		if strings.HasPrefix(line, ": keepalive") {
			sawKeepalive = true
		}
	}
	if !sawReady || !sawHealth || !sawKeepalive {
		t.Fatalf("SSE events incomplete: ready=%v health=%v keepalive=%v", sawReady, sawHealth, sawKeepalive)
	}

	// Disconnect both clients and wait for OnClientCountChange -> 0.
	c1Cancel()
	c2Cancel()
	_ = resp1.Body.Close()
	_ = resp2.Body.Close()

	waitUntil := time.Now().Add(2 * time.Second)
	for time.Now().Before(waitUntil) && lastCount.Load() != 0 {
		time.Sleep(10 * time.Millisecond)
	}
	if got := lastCount.Load(); got != 0 {
		t.Errorf("expected SSE client count to drop back to 0, got %d", got)
	}
}

func TestMultipartUploadPartCapAndEarlyErrorZeroize(t *testing.T) {
	srv, _ := newTestServer(t)

	// 1. Exceeding maxMultipartParts (32) MUST be rejected with 400 too_many_parts.
	var manyBuf bytes.Buffer
	mw := multipart.NewWriter(&manyBuf)
	for i := 0; i < maxMultipartParts+1; i++ {
		_ = mw.WriteField(fmt.Sprintf("f%d", i), "v")
	}
	_ = mw.Close()

	rr := doReq(srv, http.MethodPost, "/api/jobs", &manyBuf, map[string]string{
		"Authorization": "Bearer " + srv.Tokens().Token(),
		"Content-Type":  mw.FormDataContentType(),
	})
	if rr.Code != http.StatusBadRequest {
		t.Fatalf("DiD #8 regression: >%d multipart parts got %d, want 400 (%s)", maxMultipartParts, rr.Code, rr.Body.String())
	}
	if !strings.Contains(rr.Body.String(), `"too_many_parts"`) {
		t.Errorf("expected error code too_many_parts, got %s", rr.Body.String())
	}

	// 2. File-before-fields with trailing invalid option fails cleanly (triggering deferred zeroize).
	var earlyBuf bytes.Buffer
	mwEarly := multipart.NewWriter(&earlyBuf)
	fw, _ := mwEarly.CreateFormFile("file", "secret.txt")
	_, _ = fw.Write([]byte("TOP-SECRET-BUFFER"))
	_ = mwEarly.WriteField("printer_id", "hp-smart-tank-670")
	_ = mwEarly.WriteField("nup", "99") // invalid nup triggers early validation error after buffering
	_ = mwEarly.Close()

	rrEarly := doReq(srv, http.MethodPost, "/api/jobs", &earlyBuf, map[string]string{
		"Authorization": "Bearer " + srv.Tokens().Token(),
		"Content-Type":  mwEarly.FormDataContentType(),
	})
	if rrEarly.Code != http.StatusBadRequest {
		t.Fatalf("file-before-fields invalid nup: got %d, want 400", rrEarly.Code)
	}
}

func TestEventHubInProcessSubscribe(t *testing.T) {
	var lastCount atomic.Int32
	hub := NewEventHub(2, time.Second, func(n int) {
		lastCount.Store(int32(n))
	})
	defer hub.Close()

	ch1, unsub1 := hub.Subscribe()
	if hub.ClientCount() != 1 || lastCount.Load() != 1 {
		t.Fatalf("ClientCount=%d lastCount=%d, want 1", hub.ClientCount(), lastCount.Load())
	}

	ch2, unsub2 := hub.Subscribe()
	if hub.ClientCount() != 2 || lastCount.Load() != 2 {
		t.Fatalf("ClientCount=%d lastCount=%d, want 2", hub.ClientCount(), lastCount.Load())
	}

	// Over capacity: returns pre-closed channel and safe no-op unsubscribe.
	ch3, unsub3 := hub.Subscribe()
	if _, open := <-ch3; open {
		t.Fatalf("expected 3rd Subscribe over maxClients=2 to return closed channel")
	}
	unsub3()
	if hub.ClientCount() != 2 {
		t.Fatalf("ClientCount after over-cap unsub = %d, want 2", hub.ClientCount())
	}

	// Publish delivers typed Event directly to active subscribers.
	hub.PublishToast("info", "Hello", "In-process event")
	select {
	case ev, ok := <-ch1:
		if !ok || ev.Type != EventToast {
			t.Fatalf("ch1 received (%+v, ok=%v), want EventToast", ev, ok)
		}
		tp, ok := ev.Data.(ToastPayload)
		if !ok || tp.Title != "Hello" {
			t.Fatalf("ch1 ToastPayload = %#v", ev.Data)
		}
	case <-time.After(time.Second):
		t.Fatal("timed out waiting on ch1")
	}

	// Unsubscribe is idempotent and closes channel.
	unsub1()
	unsub1()
	if hub.ClientCount() != 1 || lastCount.Load() != 1 {
		t.Fatalf("after unsub1: ClientCount=%d lastCount=%d, want 1", hub.ClientCount(), lastCount.Load())
	}
	if _, open := <-ch1; open {
		t.Fatalf("expected ch1 to be closed after unsub1")
	}

	// Close shuts down remaining subscriber channel and notifies count=0.
	hub.Close()
	for range ch2 {
	}
	unsub2()
	if hub.ClientCount() != 0 || lastCount.Load() != 0 {
		t.Fatalf("after hub.Close: ClientCount=%d lastCount=%d, want 0", hub.ClientCount(), lastCount.Load())
	}
}
