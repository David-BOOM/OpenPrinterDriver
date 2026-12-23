package webui

import (
	"context"
	"embed"
	"errors"
	"fmt"
	"io/fs"
	"net"
	"net/http"
	"sync"
	"time"

	"github.com/David-BOOM/OpenPrinterDriver/internal/security"
)

//go:embed static/*
var embeddedStaticFS embed.FS

// Config configures the embedded loopback Web UI & REST API server.
type Config struct {
	// Port is the loopback TCP port (default DefaultPort = 16311).
	// Set Port to 0 only in tests to bind an ephemeral loopback port.
	Port int
	// EphemeralPort allows Port == 0 to bind an ephemeral 127.0.0.1:0 port in tests.
	// When false and Port == 0, DefaultPort (16311) is used.
	EphemeralPort bool
	// Tokens authenticates all /api/* endpoints and issues single-use /auth/redeem nonces.
	// If nil, NewServer generates a fresh CSPRNG TokenStore.
	Tokens *security.TokenStore
	// Backend implements printer, job, diagnostics, and daemon status operations.
	Backend Backend
	// OnClientCountChange is called whenever the active SSE client count changes
	// (e.g. to switch Health Watchdog between active and idle polling intervals).
	OnClientCountChange func(int)
	// SSEHeartbeat overrides the default 15s SSE keepalive interval (useful in tests).
	SSEHeartbeat time.Duration
	// MaxSSEClients overrides the default cap of 32 concurrent SSE clients.
	MaxSSEClients int
	// AllowLoopbackProbeForTests permits probing 127.0.0.1 in automated tests ONLY.
	// Must remain false in production.
	AllowLoopbackProbeForTests bool
}

// Server serves the embedded OpenPrinterDriver Web UI, authenticated REST API,
// single-use /auth/redeem session exchange, and SSE event stream strictly on 127.0.0.1.
type Server struct {
	cfg     Config
	tokens  *security.TokenStore
	backend Backend
	events  *EventHub
	started time.Time

	mu      sync.RWMutex
	port    int
	handler http.Handler
	httpSrv *http.Server
	ln      net.Listener
}

// NewServer constructs a configured loopback Web UI server without binding a socket yet.
func NewServer(cfg Config) (*Server, error) {
	if cfg.Backend == nil {
		return nil, errors.New("webui: Backend is required")
	}
	port := cfg.Port
	if port == 0 && !cfg.EphemeralPort {
		port = DefaultPort
	}
	if port < 0 || port > 65535 {
		return nil, fmt.Errorf("webui: invalid port %d", port)
	}
	tokens := cfg.Tokens
	if tokens == nil {
		var err error
		tokens, err = security.NewTokenStore()
		if err != nil {
			return nil, fmt.Errorf("webui: init token store: %w", err)
		}
	}

	s := &Server{
		cfg:     cfg,
		tokens:  tokens,
		backend: cfg.Backend,
		events:  NewEventHub(cfg.MaxSSEClients, cfg.SSEHeartbeat, cfg.OnClientCountChange),
		started: time.Now().UTC(),
		port:    port,
	}
	s.handler = s.buildHandler(port)
	return s, nil
}

// Tokens returns the server's TokenStore (for Bearer token persistence or nonce issuance).
func (s *Server) Tokens() *security.TokenStore {
	return s.tokens
}

// Events returns the SSE EventHub so daemon components (Health Watchdog, Spooler,
// IP auto-healer) can broadcast live health, job, printer, and toast events.
func (s *Server) Events() *EventHub {
	return s.events
}

// Port returns the active bound port (or configured port before Listen).
func (s *Server) Port() int {
	s.mu.RLock()
	defer s.mu.RUnlock()
	return s.port
}

// Addr returns the strict loopback listen address ("127.0.0.1:<port>").
func (s *Server) Addr() string {
	return fmt.Sprintf("127.0.0.1:%d", s.Port())
}

// Handler returns the full security-wrapped http.Handler (Host allowlist + CSRF/CSP/Auth + routes).
func (s *Server) Handler() http.Handler {
	s.mu.RLock()
	defer s.mu.RUnlock()
	return s.handler
}

// RedeemURL mints a fresh 60-second single-use loopback URL for --open-ui:
// http://127.0.0.1:<port>/auth/redeem?nonce=<hex>
func (s *Server) RedeemURL() (string, error) {
	nonce, err := s.tokens.IssueRedeemNonce()
	if err != nil {
		return "", fmt.Errorf("webui: issue redeem nonce: %w", err)
	}
	port := s.Port()
	if port <= 0 {
		port = DefaultPort
	}
	return fmt.Sprintf("http://127.0.0.1:%d/auth/redeem?nonce=%s", port, nonce), nil
}

// Listen binds strictly to 127.0.0.1:<port> (IPv4 loopback only; never 0.0.0.0 or [::]).
func (s *Server) Listen() (net.Listener, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.ln != nil {
		return s.ln, nil
	}
	ln, err := net.Listen("tcp4", fmt.Sprintf("127.0.0.1:%d", s.port))
	if err != nil {
		return nil, fmt.Errorf("webui: bind 127.0.0.1:%d: %w", s.port, err)
	}
	if tcpAddr, ok := ln.Addr().(*net.TCPAddr); ok && tcpAddr.Port > 0 {
		s.port = tcpAddr.Port
		s.handler = s.buildHandler(s.port)
	}
	s.ln = ln
	return ln, nil
}

// Serve binds the loopback listener (if not already bound) and serves until ctx
// is canceled or Shutdown is called.
func (s *Server) Serve(ctx context.Context) error {
	ln, err := s.Listen()
	if err != nil {
		return err
	}

	srv := &http.Server{
		Handler:           s.Handler(),
		ReadHeaderTimeout: 10 * time.Second,
		IdleTimeout:       60 * time.Second,
		MaxHeaderBytes:    64 << 10,
	}

	s.mu.Lock()
	s.httpSrv = srv
	s.mu.Unlock()

	errCh := make(chan error, 1)
	go func() {
		err := srv.Serve(ln)
		if err != nil && !errors.Is(err, http.ErrServerClosed) {
			errCh <- err
			return
		}
		errCh <- nil
	}()

	select {
	case <-ctx.Done():
		shutCtx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cancel()
		_ = s.Shutdown(shutCtx)
		return <-errCh
	case err := <-errCh:
		s.events.Close()
		return err
	}
}

// Shutdown gracefully stops the HTTP server and closes all SSE subscribers.
func (s *Server) Shutdown(ctx context.Context) error {
	s.events.Close()
	s.mu.Lock()
	srv := s.httpSrv
	ln := s.ln
	s.httpSrv = nil
	s.ln = nil
	s.mu.Unlock()

	if srv != nil {
		return srv.Shutdown(ctx)
	}
	if ln != nil {
		return ln.Close()
	}
	return nil
}

func (s *Server) buildHandler(allowedPort int) http.Handler {
	mux := http.NewServeMux()

	// Static UI shell (contains zero sensitive data; strict CSP & security headers still enforced).
	staticSub, err := fs.Sub(embeddedStaticFS, "static")
	if err != nil {
		panic(fmt.Sprintf("webui: embedded static fs: %v", err))
	}
	indexBytes, err := fs.ReadFile(staticSub, "index.html")
	if err != nil {
		panic(fmt.Sprintf("webui: embedded index.html missing: %v", err))
	}
	fileSrv := http.StripPrefix("/static/", http.FileServer(http.FS(staticSub)))

	mux.HandleFunc("GET /{$}", func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "text/html; charset=utf-8")
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write(indexBytes)
	})
	mux.Handle("GET /static/", fileSrv)

	// Single-use 60s nonce -> HttpOnly SameSite=Strict session cookie exchange.
	mux.HandleFunc("GET /auth/redeem", s.handleRedeem)

	// Authenticated REST API routes (ALL require Bearer token or session cookie).
	mux.HandleFunc("GET /api/health", s.handleHealth)
	mux.HandleFunc("POST /api/auth/redeem-url", s.handleIssueRedeemURL)
	mux.Handle("GET /api/events", s.events)

	mux.HandleFunc("GET /api/printers", s.handleListPrinters)
	mux.HandleFunc("POST /api/printers/discover", s.handleDiscoverPrinters)
	mux.HandleFunc("POST /api/printers/probe", s.handleProbePrinter)
	mux.HandleFunc("POST /api/printers/pair", s.handlePairPrinter)
	mux.HandleFunc("DELETE /api/printers/{id}", s.handleUnpairPrinter)
	mux.HandleFunc("PATCH /api/printers/{id}/quirks", s.handleUpdateQuirks)
	mux.HandleFunc("POST /api/printers/{id}/retrust", s.handleRetrustPrinter)
	mux.HandleFunc("POST /api/printers/{id}/test-page", s.handlePrintTestPage)
	mux.HandleFunc("POST /api/printers/{id}/queue", s.handleInstallOSQueue)
	mux.HandleFunc("DELETE /api/printers/{id}/queue", s.handleUninstallOSQueue)

	mux.HandleFunc("GET /api/jobs", s.handleListJobs)
	mux.HandleFunc("POST /api/jobs", s.handleSubmitJob)
	mux.HandleFunc("POST /api/jobs/{id}/cancel", s.handleJobAction(s.backend.CancelJob, http.StatusOK, "Job canceled", "Canceled %s and cryptographically erased spool data."))
	mux.HandleFunc("POST /api/jobs/{id}/retry", s.handleJobAction(s.backend.RetryJob, http.StatusAccepted, "", ""))
	mux.HandleFunc("POST /api/jobs/{id}/resume-duplex", s.handleJobAction(s.backend.ResumeManualDuplex, http.StatusAccepted, "Manual duplex Pass 2 started", "Printing even pages for %s."))
	mux.HandleFunc("POST /api/jobs/{id}/confirm-retry", s.handleJobAction(s.backend.ConfirmRetryJob, http.StatusAccepted, "Retry confirmed", "Re-sending %s."))

	mux.HandleFunc("GET /api/diagnostics", s.handleDiagnostics)

	// Wrap with UISecurityMiddleware (exact public GET paths for static shell + /auth/redeem).
	// Every /api/* route strictly requires Bearer token or HttpOnly SameSite=Strict session cookie.
	publicPaths := []string{
		"/",
		"/auth/redeem",
		"/static/app.css",
		"/static/app.js",
		"/static/favicon.svg",
	}
	secured := security.UISecurityMiddleware(s.tokens, publicPaths...)(mux)

	// Outer layer: DNS rebinding Host allowlist (421 Misdirected Request).
	if allowedPort > 0 {
		return security.HostAllowlistMiddleware(allowedPort)(secured)
	}
	return secured
}

// handleRedeem exchanges a single-use 60s nonce (?nonce=... or ?code=...) for
// an HttpOnly SameSite=Strict session cookie and issues a 303 redirect to /.
func (s *Server) handleRedeem(w http.ResponseWriter, r *http.Request) {
	nonce := r.URL.Query().Get("nonce")
	if nonce == "" {
		nonce = r.URL.Query().Get("code")
	}
	sessionToken, ok := s.tokens.RedeemNonce(nonce)
	if !ok {
		writeAPIError(w, NewAPIError(http.StatusUnauthorized, "invalid_redeem_nonce",
			"Sign-in link is invalid, expired, or already used.",
			"One-time browser links expire after 60 seconds and can only be redeemed once.",
			"Run 'openprinterd run --open-ui' again to generate a fresh sign-in link."))
		return
	}
	http.SetCookie(w, &http.Cookie{
		Name:     security.SessionCookieName,
		Value:    sessionToken,
		Path:     "/",
		HttpOnly: true,
		SameSite: http.SameSiteStrictMode,
	})
	http.Redirect(w, r, "/", http.StatusSeeOther)
}
