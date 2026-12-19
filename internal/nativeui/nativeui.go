// Package nativeui implements the primary OS-native Desktop UI for
// OpenPrinterDriver with strict CGO_ENABLED=0 portability across Windows,
// macOS, and Linux.
//
// The Native UI runs directly against a webui.Backend (in-process in portable
// desktop mode, or via internal/ipc over an OS-ACL-protected Named Pipe / Unix
// Domain Socket when attached to a background daemon) without opening any TCP
// HTTP port or launching a web browser.
package nativeui

import (
	"bufio"
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"image"
	"image/color"
	"image/draw"
	"io"
	"math"
	"net"
	"net/http"
	"net/netip"
	"os"
	"path/filepath"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/David-BOOM/OpenPrinterDriver/internal/identity"
	"github.com/David-BOOM/OpenPrinterDriver/internal/osprint"
	"github.com/David-BOOM/OpenPrinterDriver/internal/raster"
	"github.com/David-BOOM/OpenPrinterDriver/internal/security"
	"github.com/David-BOOM/OpenPrinterDriver/internal/webui"
)

const (
	// DefaultPreviewWidth is the default pixel width for live preview renders.
	DefaultPreviewWidth = 360
	// DefaultPreviewHeight is the default pixel height for live preview renders.
	DefaultPreviewHeight = 460

	maxPreviewFileBytes = 32 << 20 // 32 MiB cap when decoding local files for preview
)

// Config configures the primary Native Desktop UI application.
type Config struct {
	// Backend is the printer/job/diagnostics backend (in-process or *ipc.Client).
	Backend webui.Backend
	// Events optionally pushes live printer/job/toast notifications in-process.
	Events *webui.EventHub
	// DaemonAddr is the optional local IPC pipe/socket path displayed in status info.
	DaemonAddr string
	// IPPPort is the local loopback IPP port (default 16310) shown in status views.
	IPPPort int
	// StartMinimized launches the desktop UI minimized (e.g. to system tray on Windows).
	StartMinimized bool
	// AppVersion is displayed in window titles and about/status strips.
	AppVersion string
	// ForceTUI forces the built-in cross-platform interactive terminal UI (--tui).
	ForceTUI bool
	// DisableTray disables system tray icon creation (useful in headless tests).
	DisableTray bool
}

// App is the top-level Native Desktop UI launcher.
type App struct {
	cfg  Config
	ctrl *Controller
}

// New validates cfg and creates a Native Desktop UI App.
func New(cfg Config) (*App, error) {
	if cfg.Backend == nil {
		return nil, errors.New("nativeui: Backend is required")
	}
	if cfg.IPPPort <= 0 {
		cfg.IPPPort = webui.DefaultIPPPort
	}
	if strings.TrimSpace(cfg.AppVersion) == "" {
		cfg.AppVersion = "dev"
	}
	ctrl := NewController(cfg.Backend, cfg.Events, cfg.AppVersion, cfg.IPPPort)
	ctrl.SetDaemonAddr(cfg.DaemonAddr)
	return &App{
		cfg:  cfg,
		ctrl: ctrl,
	}, nil
}

// Controller returns the shared pure-Go view-model/controller driving the UI.
func (a *App) Controller() *Controller {
	return a.ctrl
}

// Run launches the OS-native Desktop UI directly (never launching a web browser)
// and blocks until the user exits or ctx is cancelled.
func (a *App) Run(ctx context.Context) error {
	if ctx == nil {
		ctx = context.Background()
	}
	if a.cfg.ForceTUI {
		return RunTUI(ctx, a.ctrl)
	}
	return a.runPlatform(ctx)
}

// Snapshot is an immutable point-in-time view of UI state read by frontends.
type Snapshot struct {
	Printers    []webui.PrinterView
	Jobs        []webui.JobView
	Candidates  []webui.DiscoveredPrinter
	Diagnostics *osprint.DiagnosticReport
	Health      webui.DaemonHealth
	DaemonAddr  string
	AppVersion  string
	IPPPort     int
	LastError   string
	UpdatedAt   time.Time
}

// Controller is the shared pure-Go view-model driving all OS frontends
// (Windows Win32, macOS Cocoa/JXA, Linux desktop dialogs, and cross-platform TUI).
type Controller struct {
	backend    webui.Backend
	events     *webui.EventHub
	appVersion string
	ippPort    int

	mu          sync.RWMutex
	daemonAddr  string
	printers    []webui.PrinterView
	jobs        []webui.JobView
	candidates  []webui.DiscoveredPrinter
	diagnostics *osprint.DiagnosticReport
	health      webui.DaemonHealth
	lastError   string
	updatedAt   time.Time
}

// NewController constructs a shared Controller backed by backend.
func NewController(backend webui.Backend, events *webui.EventHub, appVersion string, ippPort int) *Controller {
	if ippPort <= 0 {
		ippPort = webui.DefaultIPPPort
	}
	if appVersion == "" {
		appVersion = "dev"
	}
	return &Controller{
		backend:    backend,
		events:     events,
		appVersion: appVersion,
		ippPort:    ippPort,
	}
}

// SetDaemonAddr records the local IPC endpoint path for display.
func (c *Controller) SetDaemonAddr(addr string) {
	c.mu.Lock()
	c.daemonAddr = strings.TrimSpace(addr)
	c.mu.Unlock()
}

// Snapshot returns a defensive copy of the current cached UI state.
func (c *Controller) Snapshot() Snapshot {
	c.mu.RLock()
	defer c.mu.RUnlock()
	printers := make([]webui.PrinterView, len(c.printers))
	copy(printers, c.printers)
	jobs := make([]webui.JobView, len(c.jobs))
	copy(jobs, c.jobs)
	cands := make([]webui.DiscoveredPrinter, len(c.candidates))
	copy(cands, c.candidates)
	return Snapshot{
		Printers:    printers,
		Jobs:        jobs,
		Candidates:  cands,
		Diagnostics: c.diagnostics,
		Health:      c.health,
		DaemonAddr:  c.daemonAddr,
		AppVersion:  c.appVersion,
		IPPPort:     c.ippPort,
		LastError:   c.lastError,
		UpdatedAt:   c.updatedAt,
	}
}

// RefreshAll refreshes daemon health, printers, and active jobs in one pass.
func (c *Controller) RefreshAll(ctx context.Context) error {
	health := c.backend.DaemonStatus(ctx)
	printers, pErr := c.backend.ListPrinters(ctx)
	jobs, jErr := c.backend.ListJobs(ctx)

	sort.Slice(printers, func(i, j int) bool {
		return strings.ToLower(printers[i].DisplayName) < strings.ToLower(printers[j].DisplayName)
	})
	sort.Slice(jobs, func(i, j int) bool {
		if !jobs[i].CreatedAt.Equal(jobs[j].CreatedAt) {
			return jobs[i].CreatedAt.After(jobs[j].CreatedAt)
		}
		return jobs[i].ID > jobs[j].ID
	})

	c.mu.Lock()
	c.health = health
	if pErr == nil {
		c.printers = printers
	}
	if jErr == nil {
		c.jobs = jobs
	}
	err := errors.Join(pErr, jErr)
	if err != nil {
		c.lastError = err.Error()
	} else {
		c.lastError = ""
	}
	c.updatedAt = time.Now().UTC()
	c.mu.Unlock()
	return err
}

// RefreshDiagnostics runs a read-only OS print queue diagnostic scan.
func (c *Controller) RefreshDiagnostics(ctx context.Context) (*osprint.DiagnosticReport, error) {
	rep, err := c.backend.DiagnoseOS(ctx)
	c.mu.Lock()
	if err == nil {
		c.diagnostics = rep
		c.lastError = ""
	} else {
		c.lastError = err.Error()
	}
	c.updatedAt = time.Now().UTC()
	c.mu.Unlock()
	return rep, err
}

// DiscoverPrinters performs an explicit LAN discovery scan without auto-pairing any device.
func (c *Controller) DiscoverPrinters(ctx context.Context) (*webui.DiscoverResponse, error) {
	res, err := c.backend.DiscoverPrinters(ctx)
	if err != nil {
		c.setLastError(err)
		return nil, err
	}
	if res == nil {
		res = &webui.DiscoverResponse{}
	}
	c.mu.Lock()
	c.candidates = append([]webui.DiscoveredPrinter(nil), res.Candidates...)
	c.lastError = ""
	c.updatedAt = time.Now().UTC()
	c.mu.Unlock()
	return res, nil
}

// ProbePrinter probes a user-entered LAN IP and port after enforcing the S5 SSRF guard.
func (c *Controller) ProbePrinter(ctx context.Context, host string, port uint16, transport string) (*webui.DiscoveredPrinter, error) {
	req, err := ValidateProbeInput(host, port, transport)
	if err != nil {
		c.setLastError(err)
		return nil, err
	}
	cand, err := c.backend.ProbePrinter(ctx, req)
	if err != nil {
		c.setLastError(err)
		return nil, err
	}
	if cand != nil {
		c.mu.Lock()
		merged := false
		for i := range c.candidates {
			if c.candidates[i].ID == cand.ID {
				c.candidates[i] = *cand
				merged = true
				break
			}
		}
		if !merged {
			c.candidates = append(c.candidates, *cand)
		}
		c.lastError = ""
		c.updatedAt = time.Now().UTC()
		c.mu.Unlock()
	}
	return cand, nil
}

// ValidateProbeInput parses and validates a manual printer IP/port against the
// S5 private-LAN SSRF guard before any probe traffic is sent.
func ValidateProbeInput(host string, port uint16, transport string) (webui.ProbePrinterRequest, error) {
	rawHost := strings.TrimSpace(host)
	if rawHost == "" {
		return webui.ProbePrinterRequest{}, fmt.Errorf("%w: printer IP address is required", security.ErrInvalidAddr)
	}
	if port == 0 {
		if h, pStr, err := net.SplitHostPort(rawHost); err == nil {
			p, perr := strconv.Atoi(pStr)
			if perr != nil || p < 1 || p > 65535 {
				return webui.ProbePrinterRequest{}, fmt.Errorf("%w: invalid port %q", security.ErrBlockedPort, pStr)
			}
			rawHost = h
			port = uint16(p)
		}
	}
	rawHost = strings.TrimPrefix(strings.TrimSuffix(rawHost, "]"), "[")
	ip, err := netip.ParseAddr(rawHost)
	if err != nil {
		return webui.ProbePrinterRequest{}, fmt.Errorf("%w: enter a literal LAN IP address (e.g. 192.168.1.50)", security.ErrInvalidAddr)
	}
	t := strings.ToLower(strings.TrimSpace(transport))
	if port == 0 {
		switch t {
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
		return webui.ProbePrinterRequest{}, err
	}
	return webui.ProbePrinterRequest{
		Host:      ip.String(),
		Port:      port,
		Transport: t,
	}, nil
}

// PairCandidate pairs an explicitly user-selected DiscoveredPrinter candidate.
func (c *Controller) PairCandidate(ctx context.Context, cand webui.DiscoveredPrinter, createOSQueue bool) (*webui.PrinterView, error) {
	req := webui.AddPrinterRequest{
		CandidateID:   cand.ID,
		DisplayName:   cand.DisplayName,
		Identity:      cand.Identity,
		Endpoints:     cand.Endpoints,
		Capabilities:  cand.Capabilities,
		AcceptSPKI:    cand.SPKIFingerprint,
		CreateOSQueue: createOSQueue,
	}
	return c.PairPrinter(ctx, req)
}

// PairPrinter pairs an explicitly configured printer and refreshes printer state.
func (c *Controller) PairPrinter(ctx context.Context, req webui.AddPrinterRequest) (*webui.PrinterView, error) {
	p, err := c.backend.PairPrinter(ctx, req)
	if err != nil {
		c.setLastError(err)
		return nil, err
	}
	_ = c.RefreshAll(ctx)
	return p, nil
}

// UnpairPrinter unpairs a printer by ID and refreshes state.
func (c *Controller) UnpairPrinter(ctx context.Context, id string) error {
	if err := c.backend.UnpairPrinter(ctx, id); err != nil {
		c.setLastError(err)
		return err
	}
	_ = c.RefreshAll(ctx)
	return nil
}

// UpdateQuirks saves per-printer firmware calibration knobs.
func (c *Controller) UpdateQuirks(ctx context.Context, id string, req webui.UpdateQuirksRequest) (*webui.PrinterView, error) {
	p, err := c.backend.UpdateQuirks(ctx, id, req)
	if err != nil {
		c.setLastError(err)
		return nil, err
	}
	_ = c.RefreshAll(ctx)
	return p, nil
}

// RetrustPrinter confirms explicit user acceptance of a rotated IPPS SPKI pin.
func (c *Controller) RetrustPrinter(ctx context.Context, id string, req webui.RetrustRequest) (*webui.PrinterView, error) {
	if !req.Confirm {
		err := fmt.Errorf("%w: explicit confirmation is required to re-trust a changed certificate", webui.ErrBadRequest)
		c.setLastError(err)
		return nil, err
	}
	p, err := c.backend.RetrustPrinter(ctx, id, req)
	if err != nil {
		c.setLastError(err)
		return nil, err
	}
	_ = c.RefreshAll(ctx)
	return p, nil
}

// PrintTestPage queues a diagnostic test page on the selected printer.
func (c *Controller) PrintTestPage(ctx context.Context, id string) (*webui.JobView, error) {
	j, err := c.backend.PrintTestPage(ctx, id)
	if err != nil {
		c.setLastError(err)
		return nil, err
	}
	_ = c.RefreshAll(ctx)
	return j, nil
}

// InstallOSQueue installs an OpenPrinterDriver-owned side-by-side OS print queue.
func (c *Controller) InstallOSQueue(ctx context.Context, id, queueName string) (*webui.PrinterView, *osprint.ActionResult, error) {
	p, res, err := c.backend.InstallOSQueue(ctx, id, queueName)
	if err != nil {
		c.setLastError(err)
		return nil, nil, err
	}
	_ = c.RefreshAll(ctx)
	return p, res, nil
}

// UninstallOSQueue removes an OpenPrinterDriver-owned OS print queue.
func (c *Controller) UninstallOSQueue(ctx context.Context, id string) (*webui.PrinterView, *osprint.ActionResult, error) {
	p, res, err := c.backend.UninstallOSQueue(ctx, id)
	if err != nil {
		c.setLastError(err)
		return nil, nil, err
	}
	_ = c.RefreshAll(ctx)
	return p, res, nil
}

// SubmitDirectPrintFile validates options and streams a local file directly to
// Backend.SubmitPrintJob with zero temp-file spill.
func (c *Controller) SubmitDirectPrintFile(ctx context.Context, printerID, filePath string, opts webui.PrintOptions) (*webui.JobView, error) {
	if strings.TrimSpace(printerID) == "" {
		return nil, fmt.Errorf("%w: select a target printer first", webui.ErrBadRequest)
	}
	cleanPath := strings.TrimSpace(filePath)
	if cleanPath == "" {
		return nil, fmt.Errorf("%w: select a document file to print", webui.ErrBadRequest)
	}
	normOpts, err := NormalizePrintOptions(opts)
	if err != nil {
		c.setLastError(err)
		return nil, err
	}

	f, err := os.Open(cleanPath)
	if err != nil {
		c.setLastError(err)
		return nil, fmt.Errorf("nativeui: open file: %w", err)
	}
	defer f.Close()

	info, err := f.Stat()
	if err != nil {
		c.setLastError(err)
		return nil, fmt.Errorf("nativeui: stat file: %w", err)
	}
	if !info.Mode().IsRegular() {
		err := fmt.Errorf("%w: selected path is not a regular file", webui.ErrBadRequest)
		c.setLastError(err)
		return nil, err
	}
	if info.Size() <= 0 {
		err := fmt.Errorf("%w: selected file is empty", webui.ErrBadRequest)
		c.setLastError(err)
		return nil, err
	}
	if info.Size() > webui.MaxUploadBytes {
		err := fmt.Errorf("%w: file exceeds maximum 256 MiB direct-print limit", webui.ErrBadRequest)
		c.setLastError(err)
		return nil, err
	}

	contentType := detectFileContentType(cleanPath, f)
	if _, err := f.Seek(0, io.SeekStart); err != nil {
		c.setLastError(err)
		return nil, err
	}

	req := webui.SubmitPrintRequest{
		PrinterID:    printerID,
		DocumentName: security.StripControlAndBidi(filepath.Base(cleanPath), 128),
		ContentType:  contentType,
		Size:         info.Size(),
		Options:      normOpts,
	}
	j, err := c.backend.SubmitPrintJob(ctx, req, io.LimitReader(f, webui.MaxUploadBytes))
	if err != nil {
		c.setLastError(err)
		return nil, err
	}
	_ = c.RefreshAll(ctx)
	return j, nil
}

// CancelJob cancels an active or paused print job.
func (c *Controller) CancelJob(ctx context.Context, id string) (*webui.JobView, error) {
	j, err := c.backend.CancelJob(ctx, id)
	if err != nil {
		c.setLastError(err)
		return nil, err
	}
	_ = c.RefreshAll(ctx)
	return j, nil
}

// RetryJob retries a failed or paused job.
func (c *Controller) RetryJob(ctx context.Context, id string) (*webui.JobView, error) {
	j, err := c.backend.RetryJob(ctx, id)
	if err != nil {
		c.setLastError(err)
		return nil, err
	}
	_ = c.RefreshAll(ctx)
	return j, nil
}

// ResumeManualDuplex resumes Pass 2 of a Guided Manual Duplex job after user flips the stack.
func (c *Controller) ResumeManualDuplex(ctx context.Context, id string) (*webui.JobView, error) {
	j, err := c.backend.ResumeManualDuplex(ctx, id)
	if err != nil {
		c.setLastError(err)
		return nil, err
	}
	_ = c.RefreshAll(ctx)
	return j, nil
}

// ConfirmRetryJob confirms retry of a job whose uncertain transmission may have already printed.
func (c *Controller) ConfirmRetryJob(ctx context.Context, id string) (*webui.JobView, error) {
	j, err := c.backend.ConfirmRetryJob(ctx, id)
	if err != nil {
		c.setLastError(err)
		return nil, err
	}
	_ = c.RefreshAll(ctx)
	return j, nil
}

// WatchEvents subscribes to live events either from the in-process EventHub or
// over the local IPC event stream when Backend implements SubscribeEvents.
func (c *Controller) WatchEvents(ctx context.Context, onEvent func(webui.Event)) error {
	if onEvent == nil {
		return nil
	}
	if c.events != nil {
		return watchLocalEventHub(ctx, c.events, onEvent)
	}
	type eventSubscriber interface {
		SubscribeEvents(context.Context, func(webui.Event)) error
	}
	if sub, ok := c.backend.(eventSubscriber); ok {
		return sub.SubscribeEvents(ctx, onEvent)
	}
	<-ctx.Done()
	return ctx.Err()
}

func (c *Controller) setLastError(err error) {
	if err == nil {
		return
	}
	c.mu.Lock()
	c.lastError = err.Error()
	c.updatedAt = time.Now().UTC()
	c.mu.Unlock()
}

// --- Shared print option defaults, validation, and preview rendering ---

// DefaultPrintOptions returns sensible defaults for Direct Print.
func DefaultPrintOptions() webui.PrintOptions {
	return webui.PrintOptions{
		ColorMode:   raster.ColorModeColor,
		DitherMode:  raster.DitherFloydSteinberg,
		Duplex:      raster.DuplexSimplex,
		NUp:         1,
		NUpBorder:   false,
		NUpOrder:    raster.OrderLRTD,
		ScaleMode:   raster.ScaleFit,
		Orientation: raster.OrientationAuto,
		PageRanges:  "",
		Copies:      1,
		Collate:     true,
		Media:       "Letter",
		Quality:     4,
	}
}

// NormalizePrintOptions validates and normalizes Direct Print options.
func NormalizePrintOptions(opts webui.PrintOptions) (webui.PrintOptions, error) {
	if opts.ColorMode == "" {
		opts.ColorMode = raster.ColorModeColor
	}
	switch opts.ColorMode {
	case raster.ColorModeAuto, raster.ColorModeColor, raster.ColorModeGrayscale, raster.ColorModeBiLevel:
	default:
		opts.ColorMode = raster.ParseColorMode(string(opts.ColorMode))
	}
	if opts.DitherMode == "" {
		opts.DitherMode = raster.DitherFloydSteinberg
	}
	if opts.Duplex == "" {
		opts.Duplex = raster.DuplexSimplex
	}
	if opts.NUp == 0 {
		opts.NUp = 1
	}
	switch opts.NUp {
	case 1, 2, 4, 6, 9, 16:
	default:
		return opts, fmt.Errorf("%w: %d (allowed: 1, 2, 4, 6, 9, 16)", raster.ErrInvalidNUp, opts.NUp)
	}
	if opts.NUpOrder == "" {
		opts.NUpOrder = raster.OrderLRTD
	}
	if opts.ScaleMode == "" {
		opts.ScaleMode = raster.ScaleFit
	}
	if opts.Orientation == "" {
		opts.Orientation = raster.OrientationAuto
	}
	if opts.Copies <= 0 {
		opts.Copies = 1
	}
	if opts.Copies > 999 {
		return opts, fmt.Errorf("%w: copies must be between 1 and 999", webui.ErrBadRequest)
	}
	if strings.TrimSpace(opts.Media) == "" {
		opts.Media = "Letter"
	}
	if opts.Quality < 3 || opts.Quality > 5 {
		opts.Quality = 4
	}
	opts.PageRanges = strings.TrimSpace(opts.PageRanges)
	if opts.PageRanges != "" {
		if _, err := raster.ParsePageRanges(opts.PageRanges, raster.MaxPagesPerJob); err != nil {
			return opts, err
		}
	}
	return opts, nil
}

// RenderPreviewImage renders a live preview of filePath with opts (Color,
// Grayscale, B&W Threshold/Floyd-Steinberg/Bayer, N-up 1/2/4/6/9/16 + Cell
// Borders + Reading Order, Paper Size, Orientation, Scaling, Page Ranges) onto
// a crisp width x height *image.NRGBA sheet canvas using internal/raster.
//
// When filePath is empty, it renders a realistic 4-page synthetic preview so
// toggling N-up, borders, orientation, and color/B&W dithering updates live.
func (c *Controller) RenderPreviewImage(filePath string, opts webui.PrintOptions, width, height int) *image.NRGBA {
	img, _ := RenderPreviewImageWithError(filePath, opts, width, height)
	return img
}

// RenderPreviewImageWithError renders the live sheet preview and also reports
// any decode/validation error while still returning a clean fallback canvas.
func RenderPreviewImageWithError(filePath string, opts webui.PrintOptions, width, height int) (*image.NRGBA, error) {
	if width <= 0 {
		width = DefaultPreviewWidth
	}
	if height <= 0 {
		height = DefaultPreviewHeight
	}
	if width > 2048 {
		width = 2048
	}
	if height > 2048 {
		height = 2048
	}

	normOpts, normErr := NormalizePrintOptions(opts)
	if normErr != nil {
		normOpts = DefaultPrintOptions()
	}

	const previewDPI = 72
	ropts := normOpts.ToRasterJobOptions()
	ropts.TargetDPI = previewDPI

	var pages []raster.PageCanvas
	var decodeErr error

	cleanPath := strings.TrimSpace(filePath)
	if cleanPath != "" {
		pages, decodeErr = decodePreviewFile(cleanPath, ropts)
	} else {
		pages = generateSamplePreviewPages(ropts, maxInt(4, normOpts.NUp))
	}

	if decodeErr != nil || len(pages) == 0 {
		// Still produce a clear rendered preview sheet showing the error/info.
		fallback := raster.GenerateTestPage("Preview Fallback", filepath.Base(cleanPath), previewDPI, normOpts.Media, normOpts.ColorMode)
		sheet := applyPreviewColor(fallback.Image, normOpts)
		return framePreviewSheet(sheet, width, height), errors.Join(normErr, decodeErr)
	}

	// Apply page range filtering when specified.
	if normOpts.PageRanges != "" {
		selected, err := raster.ParsePageRanges(normOpts.PageRanges, len(pages))
		if err != nil {
			decodeErr = err
		} else {
			filtered := make([]raster.PageCanvas, 0, len(selected))
			for _, pnum := range selected {
				filtered = append(filtered, pages[pnum-1])
			}
			pages = filtered
		}
	}

	// Apply N-up imposition (or 1-up orientation/paper framing) via internal/raster.
	var firstSheet *image.NRGBA
	if normOpts.NUp > 1 {
		imposed, err := raster.ImposeNUp(pages, ropts)
		if err != nil {
			decodeErr = errors.Join(decodeErr, err)
			firstSheet = pages[0].Image
		} else if len(imposed) > 0 {
			firstSheet = imposed[0].Image
		}
	} else {
		// Compose page 1 onto the target media aspect ratio using ImposeNUp-compatible layout.
		firstSheet = composeSinglePreviewSheet(pages[0].Image, normOpts, previewDPI)
	}

	if firstSheet == nil {
		firstSheet = image.NewNRGBA(image.Rect(0, 0, width, height))
	}
	firstSheet = applyPreviewColor(firstSheet, normOpts)
	return framePreviewSheet(firstSheet, width, height), errors.Join(normErr, decodeErr)
}

func decodePreviewFile(path string, ropts raster.JobOptions) ([]raster.PageCanvas, error) {
	f, err := os.Open(path)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	info, err := f.Stat()
	if err != nil {
		return nil, err
	}
	if !info.Mode().IsRegular() {
		return nil, fmt.Errorf("%w: path is not a regular file", webui.ErrBadRequest)
	}
	mime := detectFileContentType(path, f)
	if _, err := f.Seek(0, io.SeekStart); err != nil {
		return nil, err
	}
	return raster.DecodeInput(io.LimitReader(f, maxPreviewFileBytes), mime, ropts)
}

func generateSamplePreviewPages(ropts raster.JobOptions, count int) []raster.PageCanvas {
	if count < 1 {
		count = 1
	}
	if count > 16 {
		count = 16
	}
	dpi := ropts.TargetDPI
	if dpi <= 0 {
		dpi = 72
	}
	pages := make([]raster.PageCanvas, 0, count)
	for i := 0; i < count; i++ {
		if i == 0 {
			pages = append(pages, raster.GenerateTestPage("Live Print Preview", "Page 1", dpi, ropts.MediaName, raster.ColorModeColor))
			continue
		}
		sample := fmt.Sprintf("OpenPrinterDriver Preview — Page %d\n\nMedia: %s\nN-Up: %d pages/sheet\nDuplex: %s\nColor: %s (%s)\n\nThe quick brown fox jumps over the lazy dog.\n0123456789 ABCDEFGHIJKLMNOPQRSTUVWXYZ\n",
			i+1, ropts.MediaName, maxInt(1, ropts.NUp), ropts.Duplex, ropts.ColorMode, ropts.DitherMode)
		rendered, err := raster.RenderPlainText(strings.NewReader(sample), ropts)
		if err == nil && len(rendered) > 0 {
			// Add a small distinct accent stripe per page so N-up cell order is visually unmistakable.
			accent := previewAccentColor(i)
			img := rendered[0].Image
			b := img.Bounds()
			stripeH := maxInt(12, b.Dy()/14)
			for y := 8; y < 8+stripeH && y < b.Dy()-8; y++ {
				for x := 8; x < b.Dx()-8; x++ {
					img.SetNRGBA(x, y, accent)
				}
			}
			pages = append(pages, rendered[0])
		}
	}
	return pages
}

func previewAccentColor(idx int) color.NRGBA {
	palette := []color.NRGBA{
		{R: 0x1D, G: 0x4E, B: 0xD8, A: 0xFF},
		{R: 0x05, G: 0x96, B: 0x69, A: 0xFF},
		{R: 0xD9, G: 0x77, B: 0x06, A: 0xFF},
		{R: 0xDC, G: 0x26, B: 0x26, A: 0xFF},
		{R: 0x7C, G: 0x3A, B: 0xED, A: 0xFF},
		{R: 0x08, G: 0x91, B: 0xB2, A: 0xFF},
	}
	return palette[idx%len(palette)]
}

func composeSinglePreviewSheet(src *image.NRGBA, opts webui.PrintOptions, dpi int) *image.NRGBA {
	if src == nil {
		return nil
	}
	spec := raster.LookupMedia(opts.Media)
	baseW, baseH := spec.PixelsAtDPI(dpi)
	inLandscape := src.Bounds().Dx() > src.Bounds().Dy()
	landscape := inLandscape
	switch strings.ToLower(opts.Orientation) {
	case raster.OrientationPortrait:
		landscape = false
	case raster.OrientationLandscape:
		landscape = true
	}
	sheetW, sheetH := baseW, baseH
	if landscape && sheetW < sheetH {
		sheetW, sheetH = sheetH, sheetW
	} else if !landscape && sheetW > sheetH {
		sheetW, sheetH = sheetH, sheetW
	}
	sheet := image.NewNRGBA(image.Rect(0, 0, sheetW, sheetH))
	fillSolidNRGBA(sheet, color.NRGBA{R: 0xFF, G: 0xFF, B: 0xFF, A: 0xFF})

	margin := maxInt(4, minInt(sheetW, sheetH)/24)
	dstRect := image.Rect(margin, margin, sheetW-margin, sheetH-margin)
	blitScaled(sheet, dstRect, src, opts.ScaleMode)
	return sheet
}

func applyPreviewColor(src *image.NRGBA, opts webui.PrintOptions) *image.NRGBA {
	if src == nil {
		return nil
	}
	switch opts.ColorMode {
	case raster.ColorModeGrayscale:
		return raster.ToGrayscaleNRGBA(src)
	case raster.ColorModeBiLevel:
		return raster.BiLevelToNRGBA(raster.ToBiLevel(src, opts.DitherMode))
	default:
		return src
	}
}

// framePreviewSheet places the white paper sheet centered inside a crisp neutral
// preview viewport with a subtle paper border and shadow.
func framePreviewSheet(sheet *image.NRGBA, width, height int) *image.NRGBA {
	canvas := image.NewNRGBA(image.Rect(0, 0, width, height))
	bg := color.NRGBA{R: 0xE5, G: 0xE7, B: 0xEB, A: 0xFF}
	fillSolidNRGBA(canvas, bg)
	if sheet == nil || sheet.Bounds().Empty() {
		return canvas
	}

	pad := maxInt(10, minInt(width, height)/20)
	availW := maxInt(16, width-2*pad)
	availH := maxInt(16, height-2*pad)

	sw := sheet.Bounds().Dx()
	sh := sheet.Bounds().Dy()
	scale := math.Min(float64(availW)/float64(sw), float64(availH)/float64(sh))
	if scale <= 0 {
		scale = 1
	}
	dw := maxInt(1, int(math.Round(float64(sw)*scale)))
	dh := maxInt(1, int(math.Round(float64(sh)*scale)))
	x0 := (width - dw) / 2
	y0 := (height - dh) / 2
	paperRect := image.Rect(x0, y0, x0+dw, y0+dh)

	// Drop shadow
	shadowRect := paperRect.Add(image.Pt(3, 3)).Intersect(canvas.Bounds())
	draw.Draw(canvas, shadowRect, &image.Uniform{C: color.NRGBA{R: 0xB8, G: 0xBE, B: 0xC8, A: 0xFF}}, image.Point{}, draw.Src)

	// White paper sheet + scaled content
	draw.Draw(canvas, paperRect, &image.Uniform{C: color.NRGBA{R: 0xFF, G: 0xFF, B: 0xFF, A: 0xFF}}, image.Point{}, draw.Src)
	blitScaled(canvas, paperRect, sheet, raster.ScaleFit)

	// Subtle 1px sheet outline
	borderCol := color.NRGBA{R: 0x9C, G: 0xA3, B: 0xAF, A: 0xFF}
	drawRectOutline(canvas, paperRect, borderCol)
	return canvas
}

func blitScaled(dst *image.NRGBA, dstRect image.Rectangle, src *image.NRGBA, mode raster.ScaleMode) {
	if src == nil || src.Bounds().Empty() || dstRect.Empty() {
		return
	}
	sb := src.Bounds()
	sw, sh := sb.Dx(), sb.Dy()
	dw, dh := dstRect.Dx(), dstRect.Dy()

	var targetW, targetH int
	switch mode {
	case raster.ScaleActual:
		targetW, targetH = sw, sh
	case raster.ScaleFill:
		s := math.Max(float64(dw)/float64(sw), float64(dh)/float64(sh))
		targetW = maxInt(1, int(math.Round(float64(sw)*s)))
		targetH = maxInt(1, int(math.Round(float64(sh)*s)))
	default: // ScaleFit
		s := math.Min(float64(dw)/float64(sw), float64(dh)/float64(sh))
		targetW = maxInt(1, int(math.Round(float64(sw)*s)))
		targetH = maxInt(1, int(math.Round(float64(sh)*s)))
	}

	ox := dstRect.Min.X + (dw-targetW)/2
	oy := dstRect.Min.Y + (dh-targetH)/2
	clip := dstRect.Intersect(dst.Bounds())

	for y := clip.Min.Y; y < clip.Max.Y; y++ {
		ty := y - oy
		if ty < 0 || ty >= targetH {
			continue
		}
		sy := sb.Min.Y + (ty*sh)/targetH
		if sy >= sb.Max.Y {
			sy = sb.Max.Y - 1
		}
		dRow := dst.Pix[y*dst.Stride:]
		sRow := src.Pix[(sy-sb.Min.Y)*src.Stride:]
		for x := clip.Min.X; x < clip.Max.X; x++ {
			tx := x - ox
			if tx < 0 || tx >= targetW {
				continue
			}
			sx := (tx * sw) / targetW
			if sx >= sw {
				sx = sw - 1
			}
			si := sx * 4
			di := x * 4
			dRow[di] = sRow[si]
			dRow[di+1] = sRow[si+1]
			dRow[di+2] = sRow[si+2]
			dRow[di+3] = 0xFF
		}
	}
}

func fillSolidNRGBA(img *image.NRGBA, c color.NRGBA) {
	b := img.Bounds()
	for y := b.Min.Y; y < b.Max.Y; y++ {
		row := img.Pix[(y-b.Min.Y)*img.Stride:]
		for x := 0; x < b.Dx(); x++ {
			i := x * 4
			row[i] = c.R
			row[i+1] = c.G
			row[i+2] = c.B
			row[i+3] = c.A
		}
	}
}

func drawRectOutline(img *image.NRGBA, r image.Rectangle, c color.NRGBA) {
	r = r.Intersect(img.Bounds())
	if r.Empty() {
		return
	}
	for x := r.Min.X; x < r.Max.X; x++ {
		img.SetNRGBA(x, r.Min.Y, c)
		img.SetNRGBA(x, r.Max.Y-1, c)
	}
	for y := r.Min.Y; y < r.Max.Y; y++ {
		img.SetNRGBA(r.Min.X, y, c)
		img.SetNRGBA(r.Max.X-1, y, c)
	}
}

func detectFileContentType(path string, r io.Reader) string {
	var head [16]byte
	n, _ := io.ReadFull(r, head[:])
	b := head[:n]
	switch {
	case len(b) >= 4 && string(b[:4]) == raster.PWGSyncWord:
		return raster.FormatPWGRaster
	case len(b) >= 8 && string(b[:8]) == raster.URFMagic:
		return raster.FormatURF
	case len(b) >= 8 && bytes.Equal(b[:8], []byte{0x89, 'P', 'N', 'G', '\r', '\n', 0x1A, '\n'}):
		return raster.FormatPNG
	case len(b) >= 3 && b[0] == 0xFF && b[1] == 0xD8 && b[2] == 0xFF:
		return raster.FormatJPEG
	case len(b) >= 5 && string(b[:5]) == "%PDF-":
		return raster.FormatPDF
	}
	switch strings.ToLower(filepath.Ext(path)) {
	case ".png":
		return raster.FormatPNG
	case ".jpg", ".jpeg":
		return raster.FormatJPEG
	case ".pwg":
		return raster.FormatPWGRaster
	case ".urf":
		return raster.FormatURF
	case ".pdf":
		return raster.FormatPDF
	default:
		return raster.FormatTextPlain
	}
}

// --- Shared truthful presentation & prompt builders ---

// FormatPrinterState returns the human-readable truthful 6-state label.
func FormatPrinterState(state webui.PrinterState) string {
	switch state {
	case webui.StateReady:
		return "Ready"
	case webui.StateSleeping:
		return "Sleeping (wakes on print)"
	case webui.StateBusy:
		return "Printing / Busy"
	case webui.StateAttention:
		return "Needs Attention"
	case webui.StateOffline:
		return "Offline"
	case webui.StateRelocating:
		return "Relocating (IP heal)"
	case webui.StateCertMismatchPaused:
		return "PAUSED: Certificate Changed"
	default:
		if state == "" {
			return "Unknown"
		}
		return string(state)
	}
}

// FormatSuppliesSummary formats RFC 3805 / IPP supply levels truthfully,
// explicitly handling -1 (unavailable), -2 (unknown), and -3 (OK / some left).
func FormatSuppliesSummary(supplies []webui.SupplyView) string {
	if len(supplies) == 0 {
		return "Not reported"
	}
	parts := make([]string, 0, len(supplies))
	for _, s := range supplies {
		name := security.StripControlAndBidi(s.Name, 24)
		if name == "" {
			name = "Ink"
		}
		switch {
		case s.Level >= 0 && s.Level <= 100:
			parts = append(parts, fmt.Sprintf("%s %d%%", name, s.Level))
		case s.Level == -3:
			parts = append(parts, fmt.Sprintf("%s OK", name))
		case s.Level == -2:
			parts = append(parts, fmt.Sprintf("%s ?", name))
		default:
			parts = append(parts, fmt.Sprintf("%s N/A", name))
		}
	}
	return strings.Join(parts, ", ")
}

// FormatPrinterAddress formats the active (or top ranked) network address for display.
func FormatPrinterAddress(p webui.PrinterView) string {
	if p.ActiveEndpoint != nil {
		return p.ActiveEndpoint.URI()
	}
	if len(p.Endpoints) > 0 {
		return p.Endpoints[0].URI()
	}
	return "(no endpoint)"
}

// FormatAutoHealNotice returns a concise notification message if IP auto-heal occurred.
func FormatAutoHealNotice(p webui.PrinterView) string {
	if !p.Health.IPAutoHealed {
		return ""
	}
	if p.Health.PreviousHost != "" && p.Health.CurrentHost != "" {
		return fmt.Sprintf("Auto-healed %s: IP changed %s -> %s",
			security.StripControlAndBidi(p.DisplayName, 64),
			p.Health.PreviousHost, p.Health.CurrentHost)
	}
	return fmt.Sprintf("Auto-healed %s after network change", security.StripControlAndBidi(p.DisplayName, 64))
}

// ManualDuplexPrompt produces clear, actionable Guided Manual Duplex Pass 1 Done
// flip instructions (distinguishing long-edge vs short-edge and odd-page removal).
func ManualDuplexPrompt(job webui.JobView) (title string, body string) {
	title = "Manual Duplex — Pass 1 Complete"
	md := job.ManualDuplex
	if md == nil {
		return title, fmt.Sprintf("Pass 1 for %q finished. Flip the printed stack and re-insert into the paper tray, then click Continue Pass 2.",
			security.StripControlAndBidi(job.DocumentName, 96))
	}

	var b strings.Builder
	fmt.Fprintf(&b, "Document: %s\n", security.StripControlAndBidi(job.DocumentName, 96))
	fmt.Fprintf(&b, "Pass 1 printed %d sheet(s); Pass 2 will print %d back side(s).\n\n", md.Pass1Sheets, md.Pass2Sheets)

	if strings.EqualFold(md.FlipEdge, "short") {
		b.WriteString("SHORT-EDGE FLIP (Calendar / Notepad Binding):\n")
		b.WriteString("1. Remove the printed stack from the output tray.\n")
		b.WriteString("2. Flip the stack TOP-TO-BOTTOM (along the short edge) without reordering sheets.\n")
	} else {
		b.WriteString("LONG-EDGE FLIP (Standard Book Binding):\n")
		b.WriteString("1. Remove the printed stack from the output tray.\n")
		b.WriteString("2. Flip the stack LEFT-TO-RIGHT (along the long edge, like turning a book page) without reordering sheets.\n")
	}
	if md.OddPageCount {
		b.WriteString("3. ODD PAGE COUNT: Set aside the LAST printed sheet (its back side stays blank) before reloading the remaining stack!\n")
		b.WriteString("4. Place the remaining sheets back into the input tray and continue Pass 2.\n")
	} else {
		b.WriteString("3. Place the stack back into the input tray and continue Pass 2.\n")
	}
	if extra := security.StripControlAndBidi(md.Instructions, 300); extra != "" {
		fmt.Fprintf(&b, "\nPrinter note: %s\n", extra)
	}
	return title, b.String()
}

// CertMismatchPrompt produces the explicit IPPS TOFU certificate change
// verification dialog text comparing old and new SPKI SHA-256 fingerprints.
func CertMismatchPrompt(printerName, oldSPKI, newSPKI, host string) (title string, body string) {
	title = "Security Alert — Printer TLS Certificate Changed"
	var b strings.Builder
	fmt.Fprintf(&b, "Printing to %q is PAUSED because its IPPS TLS certificate fingerprint changed.\n\n",
		security.StripControlAndBidi(printerName, 96))
	if host != "" {
		fmt.Fprintf(&b, "Address: %s\n", security.StripControlAndBidi(host, 64))
	}
	if oldSPKI == "" {
		oldSPKI = "(none recorded)"
	}
	if newSPKI == "" {
		newSPKI = "(unavailable)"
	}
	fmt.Fprintf(&b, "Previous SPKI: %s\n", oldSPKI)
	fmt.Fprintf(&b, "New SPKI:      %s\n\n", newSPKI)
	b.WriteString("Verify the new fingerprint on your printer's front panel or admin page.\n")
	b.WriteString("Only choose Re-Trust & Resume if you expect a firmware update or certificate renewal.")
	return title, b.String()
}

// --- In-process EventHub subscriber (zero TCP sockets, triggers adaptive polling) ---

type pipeEventWriter struct {
	hdr http.Header
	pw  *io.PipeWriter
}

func (w *pipeEventWriter) Header() http.Header         { return w.hdr }
func (w *pipeEventWriter) WriteHeader(int)             {}
func (w *pipeEventWriter) Write(p []byte) (int, error) { return w.pw.Write(p) }
func (w *pipeEventWriter) Flush()                      {}

func watchLocalEventHub(ctx context.Context, hub *webui.EventHub, onEvent func(webui.Event)) error {
	pr, pw := io.Pipe()
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, "http://inproc.local/events", nil)
	if err != nil {
		_ = pr.Close()
		_ = pw.Close()
		return err
	}
	w := &pipeEventWriter{hdr: make(http.Header), pw: pw}
	go func() {
		defer pw.Close()
		hub.ServeHTTP(w, req)
	}()
	go func() {
		<-ctx.Done()
		_ = pr.Close()
	}()

	scanner := bufio.NewScanner(pr)
	scanner.Buffer(make([]byte, 4096), 256*1024)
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
	if ctx.Err() != nil {
		return ctx.Err()
	}
	return scanner.Err()
}

func minInt(a, b int) int {
	if a < b {
		return a
	}
	return b
}

func maxInt(a, b int) int {
	if a > b {
		return a
	}
	return b
}

// Helper ensuring identity import stays used across build tags cleanly.
var _ = identity.TransportIPPS
