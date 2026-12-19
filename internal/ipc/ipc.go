// Package ipc provides OS-ACL-protected local inter-process communication
// between the OpenPrinterDriver background daemon and the Native Desktop UI
// (or CLI) WITHOUT exposing any TCP/UDP network port.
//
// On Windows, communication runs over a local-only Named Pipe
// (\\.\pipe\OpenPrinterDriver-<userSIDHash>) created with a protected
// explicit-SID DACL (current user + SYSTEM + Administrators only) and
// PIPE_REJECT_REMOTE_CLIENTS. On macOS and Linux, communication runs over a
// 0600 Unix Domain Socket inside a 0700 symlink-verified private directory.
package ipc

import (
	"bufio"
	"bytes"
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/netip"
	"net/url"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/David-BOOM/OpenPrinterDriver/internal/osprint"
	"github.com/David-BOOM/OpenPrinterDriver/internal/raster"
	"github.com/David-BOOM/OpenPrinterDriver/internal/security"
	"github.com/David-BOOM/OpenPrinterDriver/internal/webui"
)

const (
	// MaxJSONBodyBytes caps JSON control payloads exchanged over local IPC.
	MaxJSONBodyBytes int64 = webui.MaxJSONBodyBytes
	// MaxUploadBytes caps streamed direct-print payloads exchanged over local IPC (256 MiB).
	MaxUploadBytes int64 = webui.MaxUploadBytes

	printRequestHeader = "X-OPD-Print-Request"
	ipcPseudoHost      = "openprinterd.local"
)

var (
	// ErrInvalidAddr indicates an IPC address failed strict local-only validation.
	ErrInvalidAddr = errors.New("ipc: invalid local IPC address")
	// ErrAlreadyListening indicates another local daemon already owns the IPC endpoint.
	ErrAlreadyListening = errors.New("ipc: local IPC endpoint already in use")
	// ErrServerNotListening indicates Serve was called without a valid listener or backend.
	ErrServerNotListening = errors.New("ipc: server not listening")
)

// ServerConfig configures an OS-ACL-protected local IPC server.
type ServerConfig struct {
	// Addr overrides the platform default local IPC address (pipe name on Windows,
	// socket path on Unix). When empty, DefaultAddr(StateDir) is used.
	Addr string
	// StateDir is used to derive the default Unix socket path when Addr is empty.
	StateDir string
	// Backend handles all printer, job, diagnostics, and health RPCs (required).
	Backend webui.Backend
	// Events optionally streams live daemon events over GET /ipc/v1/events.
	Events *webui.EventHub
}

// Server exposes a webui.Backend exclusively over a local OS-ACL-protected
// Named Pipe (Windows) or Unix Domain Socket (macOS/Linux). It never opens a
// TCP or UDP socket.
type Server struct {
	addr    string
	backend webui.Backend
	events  *webui.EventHub
	httpSrv *http.Server

	mu sync.Mutex
	ln net.Listener
}

// NewServer constructs a local IPC Server wrapping cfg.Backend.
func NewServer(cfg ServerConfig) (*Server, error) {
	if cfg.Backend == nil {
		return nil, errors.New("ipc: Backend is required")
	}
	addr := strings.TrimSpace(cfg.Addr)
	if addr == "" {
		var err error
		addr, err = DefaultAddr(cfg.StateDir)
		if err != nil {
			return nil, err
		}
	}
	if err := ValidateAddr(addr); err != nil {
		return nil, err
	}
	s := &Server{
		addr:    addr,
		backend: cfg.Backend,
		events:  cfg.Events,
	}
	s.httpSrv = &http.Server{
		Handler:           s.routes(),
		ReadHeaderTimeout: 10 * time.Second,
		IdleTimeout:       60 * time.Second,
		MaxHeaderBytes:    64 << 10,
	}
	return s, nil
}

// Addr returns the concrete local IPC endpoint address (pipe name or socket path).
func (s *Server) Addr() string {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.addr
}

// Listen binds the OS-ACL-protected local IPC endpoint without opening any TCP/UDP port.
func (s *Server) Listen() error {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.ln != nil {
		return nil
	}
	ln, err := listenIPC(s.addr)
	if err != nil {
		return err
	}
	s.ln = ln
	s.addr = ln.Addr().String()
	return nil
}

// Serve binds the IPC endpoint (if not already listening) and serves requests
// until ctx is cancelled or Shutdown is called.
func (s *Server) Serve(ctx context.Context) error {
	if err := s.Listen(); err != nil {
		return err
	}
	s.mu.Lock()
	ln := s.ln
	s.mu.Unlock()
	if ln == nil {
		return ErrServerNotListening
	}

	errCh := make(chan error, 1)
	go func() {
		err := s.httpSrv.Serve(ln)
		if errors.Is(err, http.ErrServerClosed) || errors.Is(err, net.ErrClosed) {
			errCh <- nil
			return
		}
		errCh <- err
	}()

	select {
	case err := <-errCh:
		return err
	case <-ctx.Done():
		shutCtx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cancel()
		_ = s.Shutdown(shutCtx)
		return <-errCh
	}
}

// Shutdown gracefully stops the IPC server and removes/closes the local endpoint.
func (s *Server) Shutdown(ctx context.Context) error {
	err := s.httpSrv.Shutdown(ctx)
	s.mu.Lock()
	ln := s.ln
	s.ln = nil
	s.mu.Unlock()
	if ln != nil {
		_ = ln.Close()
	}
	return err
}

func (s *Server) routes() http.Handler {
	mux := http.NewServeMux()
	mux.HandleFunc("GET /ipc/v1/health", s.handleHealth)
	mux.HandleFunc("GET /ipc/v1/events", s.handleEvents)
	mux.HandleFunc("GET /ipc/v1/printers", s.handleListPrinters)
	mux.HandleFunc("GET /ipc/v1/printers/{id}", s.handleGetPrinter)
	mux.HandleFunc("POST /ipc/v1/printers/discover", s.handleDiscoverPrinters)
	mux.HandleFunc("POST /ipc/v1/printers/probe", s.handleProbePrinter)
	mux.HandleFunc("POST /ipc/v1/printers/pair", s.handlePairPrinter)
	mux.HandleFunc("DELETE /ipc/v1/printers/{id}", s.handleUnpairPrinter)
	mux.HandleFunc("PATCH /ipc/v1/printers/{id}/quirks", s.handleUpdateQuirks)
	mux.HandleFunc("POST /ipc/v1/printers/{id}/retrust", s.handleRetrustPrinter)
	mux.HandleFunc("POST /ipc/v1/printers/{id}/test-page", s.handlePrintTestPage)
	mux.HandleFunc("POST /ipc/v1/printers/{id}/queue", s.handleInstallOSQueue)
	mux.HandleFunc("DELETE /ipc/v1/printers/{id}/queue", s.handleUninstallOSQueue)
	mux.HandleFunc("GET /ipc/v1/jobs", s.handleListJobs)
	mux.HandleFunc("POST /ipc/v1/jobs", s.handleSubmitPrintJob)
	mux.HandleFunc("POST /ipc/v1/jobs/{id}/cancel", s.handleCancelJob)
	mux.HandleFunc("POST /ipc/v1/jobs/{id}/retry", s.handleRetryJob)
	mux.HandleFunc("POST /ipc/v1/jobs/{id}/resume-duplex", s.handleResumeManualDuplex)
	mux.HandleFunc("POST /ipc/v1/jobs/{id}/confirm-retry", s.handleConfirmRetryJob)
	mux.HandleFunc("GET /ipc/v1/diagnostics", s.handleDiagnoseOS)
	return mux
}

type queueActionResponse struct {
	Printer *webui.PrinterView    `json:"printer,omitempty"`
	Result  *osprint.ActionResult `json:"result,omitempty"`
}

func (s *Server) handleHealth(w http.ResponseWriter, r *http.Request) {
	status := s.backend.DaemonStatus(r.Context())
	if status.Status == "" {
		status.Status = "ok"
	}
	if status.CheckedAt.IsZero() {
		status.CheckedAt = time.Now().UTC()
	}
	writeIPCJSON(w, http.StatusOK, status)
}

func (s *Server) handleEvents(w http.ResponseWriter, r *http.Request) {
	if s.events == nil {
		writeIPCError(w, webui.ErrUnavailable)
		return
	}
	s.events.ServeHTTP(w, r)
}

func (s *Server) handleListPrinters(w http.ResponseWriter, r *http.Request) {
	list, err := s.backend.ListPrinters(r.Context())
	if err != nil {
		writeIPCError(w, err)
		return
	}
	if list == nil {
		list = []webui.PrinterView{}
	}
	writeIPCJSON(w, http.StatusOK, list)
}

func (s *Server) handleGetPrinter(w http.ResponseWriter, r *http.Request) {
	id, ok := cleanPathID(r.PathValue("id"))
	if !ok {
		writeIPCError(w, webui.ErrBadRequest)
		return
	}
	p, err := s.backend.GetPrinter(r.Context(), id)
	if err != nil {
		writeIPCError(w, err)
		return
	}
	writeIPCJSON(w, http.StatusOK, p)
}

func (s *Server) handleDiscoverPrinters(w http.ResponseWriter, r *http.Request) {
	drainSmallBody(w, r)
	res, err := s.backend.DiscoverPrinters(r.Context())
	if err != nil {
		writeIPCError(w, err)
		return
	}
	if res == nil {
		res = &webui.DiscoverResponse{}
	}
	writeIPCJSON(w, http.StatusOK, res)
}

func (s *Server) handleProbePrinter(w http.ResponseWriter, r *http.Request) {
	var req webui.ProbePrinterRequest
	if err := decodeIPCJSON(w, r, &req, false); err != nil {
		writeIPCError(w, err)
		return
	}
	if err := validateProbeRequest(&req); err != nil {
		writeIPCError(w, err)
		return
	}
	cand, err := s.backend.ProbePrinter(r.Context(), req)
	if err != nil {
		writeIPCError(w, err)
		return
	}
	writeIPCJSON(w, http.StatusOK, cand)
}

func (s *Server) handlePairPrinter(w http.ResponseWriter, r *http.Request) {
	var req webui.AddPrinterRequest
	if err := decodeIPCJSON(w, r, &req, false); err != nil {
		writeIPCError(w, err)
		return
	}
	p, err := s.backend.PairPrinter(r.Context(), req)
	if err != nil {
		writeIPCError(w, err)
		return
	}
	writeIPCJSON(w, http.StatusCreated, p)
}

func (s *Server) handleUnpairPrinter(w http.ResponseWriter, r *http.Request) {
	id, ok := cleanPathID(r.PathValue("id"))
	if !ok {
		writeIPCError(w, webui.ErrBadRequest)
		return
	}
	if err := s.backend.UnpairPrinter(r.Context(), id); err != nil {
		writeIPCError(w, err)
		return
	}
	w.WriteHeader(http.StatusNoContent)
}

func (s *Server) handleUpdateQuirks(w http.ResponseWriter, r *http.Request) {
	id, ok := cleanPathID(r.PathValue("id"))
	if !ok {
		writeIPCError(w, webui.ErrBadRequest)
		return
	}
	var req webui.UpdateQuirksRequest
	if err := decodeIPCJSON(w, r, &req, false); err != nil {
		writeIPCError(w, err)
		return
	}
	p, err := s.backend.UpdateQuirks(r.Context(), id, req)
	if err != nil {
		writeIPCError(w, err)
		return
	}
	writeIPCJSON(w, http.StatusOK, p)
}

func (s *Server) handleRetrustPrinter(w http.ResponseWriter, r *http.Request) {
	id, ok := cleanPathID(r.PathValue("id"))
	if !ok {
		writeIPCError(w, webui.ErrBadRequest)
		return
	}
	var req webui.RetrustRequest
	if err := decodeIPCJSON(w, r, &req, false); err != nil {
		writeIPCError(w, err)
		return
	}
	p, err := s.backend.RetrustPrinter(r.Context(), id, req)
	if err != nil {
		writeIPCError(w, err)
		return
	}
	writeIPCJSON(w, http.StatusOK, p)
}

func (s *Server) handlePrintTestPage(w http.ResponseWriter, r *http.Request) {
	drainSmallBody(w, r)
	id, ok := cleanPathID(r.PathValue("id"))
	if !ok {
		writeIPCError(w, webui.ErrBadRequest)
		return
	}
	job, err := s.backend.PrintTestPage(r.Context(), id)
	if err != nil {
		writeIPCError(w, err)
		return
	}
	writeIPCJSON(w, http.StatusAccepted, job)
}

func (s *Server) handleInstallOSQueue(w http.ResponseWriter, r *http.Request) {
	id, ok := cleanPathID(r.PathValue("id"))
	if !ok {
		writeIPCError(w, webui.ErrBadRequest)
		return
	}
	var req webui.InstallQueueRequest
	if err := decodeIPCJSON(w, r, &req, true); err != nil {
		writeIPCError(w, err)
		return
	}
	p, res, err := s.backend.InstallOSQueue(r.Context(), id, req.QueueName)
	if err != nil {
		writeIPCError(w, err)
		return
	}
	writeIPCJSON(w, http.StatusOK, queueActionResponse{Printer: p, Result: res})
}

func (s *Server) handleUninstallOSQueue(w http.ResponseWriter, r *http.Request) {
	id, ok := cleanPathID(r.PathValue("id"))
	if !ok {
		writeIPCError(w, webui.ErrBadRequest)
		return
	}
	p, res, err := s.backend.UninstallOSQueue(r.Context(), id)
	if err != nil {
		writeIPCError(w, err)
		return
	}
	writeIPCJSON(w, http.StatusOK, queueActionResponse{Printer: p, Result: res})
}

func (s *Server) handleListJobs(w http.ResponseWriter, r *http.Request) {
	jobs, err := s.backend.ListJobs(r.Context())
	if err != nil {
		writeIPCError(w, err)
		return
	}
	if jobs == nil {
		jobs = []webui.JobView{}
	}
	writeIPCJSON(w, http.StatusOK, jobs)
}

func (s *Server) handleSubmitPrintJob(w http.ResponseWriter, r *http.Request) {
	encodedMeta := r.Header.Get(printRequestHeader)
	if encodedMeta == "" || len(encodedMeta) > 16*1024 {
		writeIPCError(w, webui.ErrBadRequest)
		return
	}
	rawMeta, err := base64.StdEncoding.DecodeString(encodedMeta)
	if err != nil {
		writeIPCError(w, webui.ErrBadRequest)
		return
	}
	var req webui.SubmitPrintRequest
	dec := json.NewDecoder(bytes.NewReader(rawMeta))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&req); err != nil {
		writeIPCError(w, webui.ErrBadRequest)
		return
	}
	pid, ok := cleanPathID(req.PrinterID)
	if !ok {
		writeIPCError(w, webui.ErrBadRequest)
		return
	}
	req.PrinterID = pid
	req.DocumentName = security.StripControlAndBidi(req.DocumentName, 128)
	if req.Size > MaxUploadBytes {
		writeIPCError(w, webui.NewAPIError(http.StatusRequestEntityTooLarge, "payload_too_large",
			"Print document exceeds the 256 MiB per-job safety cap.",
			"Direct-print IPC uploads are capped at 256 MiB.",
			"Split the document or reduce image resolution before printing."))
		return
	}

	limited := http.MaxBytesReader(w, r.Body, MaxUploadBytes)
	job, err := s.backend.SubmitPrintJob(r.Context(), req, limited)
	if err != nil {
		writeIPCError(w, err)
		return
	}
	writeIPCJSON(w, http.StatusAccepted, job)
}

func (s *Server) handleCancelJob(w http.ResponseWriter, r *http.Request) {
	drainSmallBody(w, r)
	id, ok := cleanPathID(r.PathValue("id"))
	if !ok {
		writeIPCError(w, webui.ErrBadRequest)
		return
	}
	job, err := s.backend.CancelJob(r.Context(), id)
	if err != nil {
		writeIPCError(w, err)
		return
	}
	writeIPCJSON(w, http.StatusOK, job)
}

func (s *Server) handleRetryJob(w http.ResponseWriter, r *http.Request) {
	drainSmallBody(w, r)
	id, ok := cleanPathID(r.PathValue("id"))
	if !ok {
		writeIPCError(w, webui.ErrBadRequest)
		return
	}
	job, err := s.backend.RetryJob(r.Context(), id)
	if err != nil {
		writeIPCError(w, err)
		return
	}
	writeIPCJSON(w, http.StatusOK, job)
}

func (s *Server) handleResumeManualDuplex(w http.ResponseWriter, r *http.Request) {
	drainSmallBody(w, r)
	id, ok := cleanPathID(r.PathValue("id"))
	if !ok {
		writeIPCError(w, webui.ErrBadRequest)
		return
	}
	job, err := s.backend.ResumeManualDuplex(r.Context(), id)
	if err != nil {
		writeIPCError(w, err)
		return
	}
	writeIPCJSON(w, http.StatusOK, job)
}

func (s *Server) handleConfirmRetryJob(w http.ResponseWriter, r *http.Request) {
	drainSmallBody(w, r)
	id, ok := cleanPathID(r.PathValue("id"))
	if !ok {
		writeIPCError(w, webui.ErrBadRequest)
		return
	}
	job, err := s.backend.ConfirmRetryJob(r.Context(), id)
	if err != nil {
		writeIPCError(w, err)
		return
	}
	writeIPCJSON(w, http.StatusOK, job)
}

func (s *Server) handleDiagnoseOS(w http.ResponseWriter, r *http.Request) {
	rep, err := s.backend.DiagnoseOS(r.Context())
	if err != nil {
		writeIPCError(w, err)
		return
	}
	writeIPCJSON(w, http.StatusOK, rep)
}

// Client is a local OS-IPC client implementing webui.Backend so the Native UI
// or CLI can transparently talk to a background daemon without any HTTP TCP port.
type Client struct {
	addr       string
	httpClient *http.Client
	streamHTTP *http.Client
	transport  *http.Transport
}

var _ webui.Backend = (*Client)(nil)

// NewClient creates a local IPC Client targeting addr (or DefaultAddr("") if empty).
func NewClient(addr string) (*Client, error) {
	addr = strings.TrimSpace(addr)
	if addr == "" {
		var err error
		addr, err = DefaultAddr("")
		if err != nil {
			return nil, err
		}
	}
	if err := ValidateAddr(addr); err != nil {
		return nil, err
	}
	tr := &http.Transport{
		DialContext: func(ctx context.Context, _, _ string) (net.Conn, error) {
			return Dial(ctx, addr)
		},
		DisableCompression:    true,
		MaxIdleConns:          8,
		MaxIdleConnsPerHost:   8,
		IdleConnTimeout:       30 * time.Second,
		ResponseHeaderTimeout: 30 * time.Second,
		ForceAttemptHTTP2:     false,
	}
	streamTr := &http.Transport{
		DialContext: func(ctx context.Context, _, _ string) (net.Conn, error) {
			return Dial(ctx, addr)
		},
		DisableCompression: true,
		MaxIdleConns:       2,
		ForceAttemptHTTP2:  false,
	}
	return &Client{
		addr:       addr,
		transport:  tr,
		httpClient: &http.Client{Transport: tr},
		streamHTTP: &http.Client{Transport: streamTr},
	}, nil
}

// Addr returns the configured local IPC address.
func (c *Client) Addr() string {
	return c.addr
}

// Close closes idle IPC connections held by the client.
func (c *Client) Close() error {
	c.transport.CloseIdleConnections()
	if st, ok := c.streamHTTP.Transport.(*http.Transport); ok {
		st.CloseIdleConnections()
	}
	return nil
}

// Ping checks whether a local OpenPrinterDriver daemon is listening on this IPC address.
func (c *Client) Ping(ctx context.Context) (webui.DaemonHealth, error) {
	var out webui.DaemonHealth
	if err := c.doJSON(ctx, http.MethodGet, "/ipc/v1/health", nil, &out); err != nil {
		return webui.DaemonHealth{}, err
	}
	return out, nil
}

// DaemonStatus implements webui.DaemonStatusProvider.
func (c *Client) DaemonStatus(ctx context.Context) webui.DaemonHealth {
	h, err := c.Ping(ctx)
	if err != nil {
		return webui.DaemonHealth{Status: "offline", CheckedAt: time.Now().UTC()}
	}
	return h
}

// ListPrinters implements webui.PrinterBackend.
func (c *Client) ListPrinters(ctx context.Context) ([]webui.PrinterView, error) {
	var out []webui.PrinterView
	if err := c.doJSON(ctx, http.MethodGet, "/ipc/v1/printers", nil, &out); err != nil {
		return nil, err
	}
	return out, nil
}

// GetPrinter implements webui.PrinterBackend.
func (c *Client) GetPrinter(ctx context.Context, id string) (*webui.PrinterView, error) {
	var out webui.PrinterView
	if err := c.doJSON(ctx, http.MethodGet, "/ipc/v1/printers/"+url.PathEscape(id), nil, &out); err != nil {
		return nil, err
	}
	return &out, nil
}

// DiscoverPrinters implements webui.PrinterBackend.
func (c *Client) DiscoverPrinters(ctx context.Context) (*webui.DiscoverResponse, error) {
	var out webui.DiscoverResponse
	if err := c.doJSON(ctx, http.MethodPost, "/ipc/v1/printers/discover", nil, &out); err != nil {
		return nil, err
	}
	return &out, nil
}

// ProbePrinter implements webui.PrinterBackend.
func (c *Client) ProbePrinter(ctx context.Context, req webui.ProbePrinterRequest) (*webui.DiscoveredPrinter, error) {
	var out webui.DiscoveredPrinter
	if err := c.doJSON(ctx, http.MethodPost, "/ipc/v1/printers/probe", req, &out); err != nil {
		return nil, err
	}
	return &out, nil
}

// PairPrinter implements webui.PrinterBackend.
func (c *Client) PairPrinter(ctx context.Context, req webui.AddPrinterRequest) (*webui.PrinterView, error) {
	var out webui.PrinterView
	if err := c.doJSON(ctx, http.MethodPost, "/ipc/v1/printers/pair", req, &out); err != nil {
		return nil, err
	}
	return &out, nil
}

// UnpairPrinter implements webui.PrinterBackend.
func (c *Client) UnpairPrinter(ctx context.Context, id string) error {
	return c.doJSON(ctx, http.MethodDelete, "/ipc/v1/printers/"+url.PathEscape(id), nil, nil)
}

// UpdateQuirks implements webui.PrinterBackend.
func (c *Client) UpdateQuirks(ctx context.Context, id string, req webui.UpdateQuirksRequest) (*webui.PrinterView, error) {
	var out webui.PrinterView
	if err := c.doJSON(ctx, http.MethodPatch, "/ipc/v1/printers/"+url.PathEscape(id)+"/quirks", req, &out); err != nil {
		return nil, err
	}
	return &out, nil
}

// RetrustPrinter implements webui.PrinterBackend.
func (c *Client) RetrustPrinter(ctx context.Context, id string, req webui.RetrustRequest) (*webui.PrinterView, error) {
	var out webui.PrinterView
	if err := c.doJSON(ctx, http.MethodPost, "/ipc/v1/printers/"+url.PathEscape(id)+"/retrust", req, &out); err != nil {
		return nil, err
	}
	return &out, nil
}

// PrintTestPage implements webui.PrinterBackend.
func (c *Client) PrintTestPage(ctx context.Context, id string) (*webui.JobView, error) {
	var out webui.JobView
	if err := c.doJSON(ctx, http.MethodPost, "/ipc/v1/printers/"+url.PathEscape(id)+"/test-page", nil, &out); err != nil {
		return nil, err
	}
	return &out, nil
}

// InstallOSQueue implements webui.PrinterBackend.
func (c *Client) InstallOSQueue(ctx context.Context, id string, queueName string) (*webui.PrinterView, *osprint.ActionResult, error) {
	var out queueActionResponse
	if err := c.doJSON(ctx, http.MethodPost, "/ipc/v1/printers/"+url.PathEscape(id)+"/queue", webui.InstallQueueRequest{QueueName: queueName}, &out); err != nil {
		return nil, nil, err
	}
	return out.Printer, out.Result, nil
}

// UninstallOSQueue implements webui.PrinterBackend.
func (c *Client) UninstallOSQueue(ctx context.Context, id string) (*webui.PrinterView, *osprint.ActionResult, error) {
	var out queueActionResponse
	if err := c.doJSON(ctx, http.MethodDelete, "/ipc/v1/printers/"+url.PathEscape(id)+"/queue", nil, &out); err != nil {
		return nil, nil, err
	}
	return out.Printer, out.Result, nil
}

// ListJobs implements webui.JobBackend.
func (c *Client) ListJobs(ctx context.Context) ([]webui.JobView, error) {
	var out []webui.JobView
	if err := c.doJSON(ctx, http.MethodGet, "/ipc/v1/jobs", nil, &out); err != nil {
		return nil, err
	}
	return out, nil
}

// SubmitPrintJob implements webui.JobBackend, streaming body directly over local IPC.
func (c *Client) SubmitPrintJob(ctx context.Context, req webui.SubmitPrintRequest, body io.Reader) (*webui.JobView, error) {
	metaBytes, err := json.Marshal(req)
	if err != nil {
		return nil, fmt.Errorf("ipc: marshal print request: %w", err)
	}
	if body == nil {
		body = bytes.NewReader(nil)
	}
	httpReq, err := http.NewRequestWithContext(ctx, http.MethodPost, "http://"+ipcPseudoHost+"/ipc/v1/jobs", body)
	if err != nil {
		return nil, err
	}
	httpReq.Header.Set("Content-Type", "application/octet-stream")
	httpReq.Header.Set(printRequestHeader, base64.StdEncoding.EncodeToString(metaBytes))
	if req.Size > 0 {
		httpReq.ContentLength = req.Size
	}

	resp, err := c.streamHTTP.Do(httpReq)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()

	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		return nil, decodeIPCError(resp)
	}
	var out webui.JobView
	if err := json.NewDecoder(io.LimitReader(resp.Body, MaxJSONBodyBytes)).Decode(&out); err != nil {
		return nil, fmt.Errorf("ipc: decode job response: %w", err)
	}
	return &out, nil
}

// CancelJob implements webui.JobBackend.
func (c *Client) CancelJob(ctx context.Context, id string) (*webui.JobView, error) {
	var out webui.JobView
	if err := c.doJSON(ctx, http.MethodPost, "/ipc/v1/jobs/"+url.PathEscape(id)+"/cancel", nil, &out); err != nil {
		return nil, err
	}
	return &out, nil
}

// RetryJob implements webui.JobBackend.
func (c *Client) RetryJob(ctx context.Context, id string) (*webui.JobView, error) {
	var out webui.JobView
	if err := c.doJSON(ctx, http.MethodPost, "/ipc/v1/jobs/"+url.PathEscape(id)+"/retry", nil, &out); err != nil {
		return nil, err
	}
	return &out, nil
}

// ResumeManualDuplex implements webui.JobBackend.
func (c *Client) ResumeManualDuplex(ctx context.Context, id string) (*webui.JobView, error) {
	var out webui.JobView
	if err := c.doJSON(ctx, http.MethodPost, "/ipc/v1/jobs/"+url.PathEscape(id)+"/resume-duplex", nil, &out); err != nil {
		return nil, err
	}
	return &out, nil
}

// ConfirmRetryJob implements webui.JobBackend.
func (c *Client) ConfirmRetryJob(ctx context.Context, id string) (*webui.JobView, error) {
	var out webui.JobView
	if err := c.doJSON(ctx, http.MethodPost, "/ipc/v1/jobs/"+url.PathEscape(id)+"/confirm-retry", nil, &out); err != nil {
		return nil, err
	}
	return &out, nil
}

// DiagnoseOS implements webui.DiagnosticsBackend.
func (c *Client) DiagnoseOS(ctx context.Context) (*osprint.DiagnosticReport, error) {
	var out osprint.DiagnosticReport
	if err := c.doJSON(ctx, http.MethodGet, "/ipc/v1/diagnostics", nil, &out); err != nil {
		return nil, err
	}
	return &out, nil
}

// SubscribeEvents streams live SSE events over the local IPC endpoint until ctx
// is cancelled or the server closes the stream.
func (c *Client) SubscribeEvents(ctx context.Context, onEvent func(webui.Event)) error {
	if onEvent == nil {
		return errors.New("ipc: onEvent callback is required")
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, "http://"+ipcPseudoHost+"/ipc/v1/events", nil)
	if err != nil {
		return err
	}
	req.Header.Set("Accept", "text/event-stream")

	resp, err := c.streamHTTP.Do(req)
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return decodeIPCError(resp)
	}

	scanner := bufio.NewScanner(resp.Body)
	scanner.Buffer(make([]byte, 4096), int(MaxJSONBodyBytes))
	for scanner.Scan() {
		line := scanner.Text()
		if !strings.HasPrefix(line, "data:") {
			continue
		}
		payload := strings.TrimSpace(strings.TrimPrefix(line, "data:"))
		if payload == "" {
			continue
		}
		var ev webui.Event
		if err := json.Unmarshal([]byte(payload), &ev); err == nil && ev.Type != "" {
			onEvent(ev)
		}
	}
	if err := scanner.Err(); err != nil {
		if ctx.Err() != nil {
			return ctx.Err()
		}
		return err
	}
	return nil
}

func (c *Client) doJSON(ctx context.Context, method, path string, body any, out any) error {
	var r io.Reader
	if body != nil {
		raw, err := json.Marshal(body)
		if err != nil {
			return fmt.Errorf("ipc: marshal %s %s: %w", method, path, err)
		}
		r = bytes.NewReader(raw)
	}
	req, err := http.NewRequestWithContext(ctx, method, "http://"+ipcPseudoHost+path, r)
	if err != nil {
		return err
	}
	if body != nil {
		req.Header.Set("Content-Type", "application/json")
	}
	resp, err := c.httpClient.Do(req)
	if err != nil {
		return err
	}
	defer resp.Body.Close()

	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		return decodeIPCError(resp)
	}
	if out == nil || resp.StatusCode == http.StatusNoContent {
		_, _ = io.Copy(io.Discard, io.LimitReader(resp.Body, 4096))
		return nil
	}
	if err := json.NewDecoder(io.LimitReader(resp.Body, MaxJSONBodyBytes)).Decode(out); err != nil {
		return fmt.Errorf("ipc: decode %s %s: %w", method, path, err)
	}
	return nil
}

// --- Shared helpers & error translation ---

func cleanPathID(raw string) (string, bool) {
	s := security.StripControlAndBidi(strings.TrimSpace(raw), 128)
	if s == "" || strings.ContainsAny(s, "/\\") || s == "." || s == ".." {
		return "", false
	}
	return s, true
}

func drainSmallBody(w http.ResponseWriter, r *http.Request) {
	if r.Body != nil {
		r.Body = http.MaxBytesReader(w, r.Body, 4096)
		_, _ = io.Copy(io.Discard, r.Body)
	}
}

func decodeIPCJSON(w http.ResponseWriter, r *http.Request, dst any, allowEmpty bool) error {
	if r.Body == nil {
		if allowEmpty {
			return nil
		}
		return webui.ErrBadRequest
	}
	r.Body = http.MaxBytesReader(w, r.Body, MaxJSONBodyBytes)
	raw, err := io.ReadAll(r.Body)
	if err != nil {
		return webui.ErrBadRequest
	}
	if len(bytes.TrimSpace(raw)) == 0 {
		if allowEmpty {
			return nil
		}
		return webui.ErrBadRequest
	}
	dec := json.NewDecoder(bytes.NewReader(raw))
	dec.DisallowUnknownFields()
	if err := dec.Decode(dst); err != nil {
		return webui.ErrBadRequest
	}
	return nil
}

func validateProbeRequest(req *webui.ProbePrinterRequest) error {
	rawHost := strings.TrimSpace(req.Host)
	if rawHost == "" {
		return webui.ErrBadRequest
	}
	if req.Port == 0 {
		if h, pStr, err := net.SplitHostPort(rawHost); err == nil {
			p, perr := strconv.Atoi(pStr)
			if perr != nil || p < 1 || p > 65535 {
				return security.ErrBlockedPort
			}
			rawHost = h
			req.Port = uint16(p)
		}
	}
	rawHost = strings.TrimPrefix(strings.TrimSuffix(rawHost, "]"), "[")
	ip, err := netip.ParseAddr(rawHost)
	if err != nil {
		return security.ErrInvalidAddr
	}
	port := req.Port
	if port == 0 {
		switch strings.ToLower(strings.TrimSpace(req.Transport)) {
		case "ipps":
			port = 443
		case "raw9100":
			port = 9100
		case "lpr515":
			port = 515
		default:
			port = 631
		}
	}
	if err := security.ValidatePrinterAddr(ip, port, false); err != nil {
		return err
	}
	req.Host = ip.String()
	req.Port = port
	if req.ResourcePath != "" {
		rp, err := security.ValidateResourcePath(req.ResourcePath)
		if err != nil {
			return webui.ErrBadRequest
		}
		req.ResourcePath = rp
	}
	return nil
}

func writeIPCJSON(w http.ResponseWriter, status int, payload any) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(payload)
}

func writeIPCError(w http.ResponseWriter, err error) {
	apiErr := toAPIError(err)
	writeIPCJSON(w, apiErr.HTTPStatus, webui.ErrorEnvelope{Error: apiErr.Detail})
}

func toAPIError(err error) *webui.APIError {
	if err == nil {
		return nil
	}
	var apiErr *webui.APIError
	if errors.As(err, &apiErr) {
		return apiErr
	}
	switch {
	case errors.Is(err, webui.ErrNotFound):
		return webui.NewAPIError(http.StatusNotFound, "not_found", err.Error(), "", "")
	case errors.Is(err, webui.ErrConflict):
		return webui.NewAPIError(http.StatusConflict, "conflict", err.Error(), "", "")
	case errors.Is(err, webui.ErrBusy):
		return webui.NewAPIError(http.StatusServiceUnavailable, "spool_busy", err.Error(), "", "")
	case errors.Is(err, webui.ErrRateLimited):
		return webui.NewAPIError(http.StatusTooManyRequests, "rate_limited", err.Error(), "", "")
	case errors.Is(err, webui.ErrBadRequest):
		return webui.NewAPIError(http.StatusBadRequest, "bad_request", err.Error(), "", "")
	case errors.Is(err, webui.ErrCertMismatch), errors.Is(err, security.ErrCertPinMismatch):
		return webui.NewAPIError(http.StatusConflict, "cert_mismatch", err.Error(), "", "")
	case errors.Is(err, webui.ErrUnavailable):
		return webui.NewAPIError(http.StatusServiceUnavailable, "unavailable", err.Error(), "", "")
	case errors.Is(err, osprint.ErrElevationRequired):
		return webui.NewAPIError(http.StatusForbidden, "elevation_required", err.Error(), "", "")
	case errors.Is(err, osprint.ErrNotOwned):
		return webui.NewAPIError(http.StatusForbidden, "queue_not_owned", err.Error(), "", "")
	case errors.Is(err, osprint.ErrCUPSUnavailable):
		return webui.NewAPIError(http.StatusServiceUnavailable, "cups_unavailable", err.Error(), "", "")
	case errors.Is(err, raster.ErrPDFRasterizerUnavailable):
		return webui.NewAPIError(http.StatusUnprocessableEntity, "pdf_raster_unavailable", err.Error(), "", "")
	case errors.Is(err, raster.ErrInvalidPageRange):
		return webui.NewAPIError(http.StatusBadRequest, "invalid_page_range", err.Error(), "", "")
	case errors.Is(err, raster.ErrInvalidNUp):
		return webui.NewAPIError(http.StatusBadRequest, "invalid_nup", err.Error(), "", "")
	case errors.Is(err, raster.ErrInvalidFormat):
		return webui.NewAPIError(http.StatusUnsupportedMediaType, "unsupported_format", err.Error(), "", "")
	case errors.Is(err, security.ErrBlockedAddr):
		return webui.NewAPIError(http.StatusBadRequest, "blocked_addr", err.Error(), "", "")
	case errors.Is(err, security.ErrBlockedPort):
		return webui.NewAPIError(http.StatusBadRequest, "blocked_port", err.Error(), "", "")
	case errors.Is(err, security.ErrInvalidAddr):
		return webui.NewAPIError(http.StatusBadRequest, "invalid_addr", err.Error(), "", "")
	default:
		return webui.NewAPIError(http.StatusInternalServerError, "internal_error", "local daemon request failed", "", "")
	}
}

type ipcWrappedError struct {
	sentinel error
	apiErr   *webui.APIError
}

func (e *ipcWrappedError) Error() string { return e.apiErr.Error() }
func (e *ipcWrappedError) Unwrap() []error {
	if e.sentinel != nil {
		return []error{e.sentinel, e.apiErr}
	}
	return []error{e.apiErr}
}

func decodeIPCError(resp *http.Response) error {
	var env webui.ErrorEnvelope
	if err := json.NewDecoder(io.LimitReader(resp.Body, 64*1024)).Decode(&env); err != nil || env.Error.Code == "" {
		return fmt.Errorf("ipc: HTTP %d", resp.StatusCode)
	}
	apiErr := &webui.APIError{HTTPStatus: resp.StatusCode, Detail: env.Error}
	var sentinel error
	switch env.Error.Code {
	case "not_found":
		sentinel = webui.ErrNotFound
	case "conflict":
		sentinel = webui.ErrConflict
	case "spool_busy":
		sentinel = webui.ErrBusy
	case "rate_limited":
		sentinel = webui.ErrRateLimited
	case "bad_request":
		sentinel = webui.ErrBadRequest
	case "cert_mismatch":
		sentinel = webui.ErrCertMismatch
	case "unavailable":
		sentinel = webui.ErrUnavailable
	case "elevation_required":
		sentinel = osprint.ErrElevationRequired
	case "queue_not_owned":
		sentinel = osprint.ErrNotOwned
	case "cups_unavailable":
		sentinel = osprint.ErrCUPSUnavailable
	case "pdf_raster_unavailable":
		sentinel = raster.ErrPDFRasterizerUnavailable
	case "invalid_page_range":
		sentinel = raster.ErrInvalidPageRange
	case "invalid_nup":
		sentinel = raster.ErrInvalidNUp
	case "unsupported_format":
		sentinel = raster.ErrInvalidFormat
	case "blocked_addr":
		sentinel = security.ErrBlockedAddr
	case "blocked_port":
		sentinel = security.ErrBlockedPort
	case "invalid_addr":
		sentinel = security.ErrInvalidAddr
	}
	return &ipcWrappedError{sentinel: sentinel, apiErr: apiErr}
}
