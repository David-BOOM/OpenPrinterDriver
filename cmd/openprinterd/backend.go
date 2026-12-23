package main

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/netip"
	"path/filepath"
	"runtime"
	"slices"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/David-BOOM/OpenPrinterDriver/internal/discovery"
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

// Compile-time check that Daemon implements webui.Backend cleanly.
var _ webui.Backend = (*Daemon)(nil)

// DaemonOptions configures dependencies and test hooks for StartDaemon.
type DaemonOptions struct {
	Config           Config
	DiscoveryManager *discovery.Manager
	MockPrinter      *mockprinter.MockPrinter
	QueueManager     osprint.QueueManager
	ServiceManager   osprint.ServiceManager
	WatchdogOptions  func(*health.WatchdogOptions)
	SpoolOptions     func(*spool.ManagerOptions)
	// DisableLiveDiscovery disables multicast mDNS/WSD LAN scans (useful in automated tests).
	DisableLiveDiscovery bool
}

type autoHealState struct {
	previousHost string
	currentHost  string
	healed       bool
}

// Daemon wires all OpenPrinterDriver subsystems into a single graceful lifecycle:
// Identity Store, Discovery Manager, IPP Client, Transport Sender, Health Watchdog,
// Encrypted WAL Spool Manager, Loopback IPP Everywhere Server, OS-ACL Local IPC
// Server, and optional opt-in Loopback Web UI Server.
type Daemon struct {
	cfg           Config
	stateDir      string
	allowLoopback bool
	disableLive   bool
	startedAt     time.Time

	store       *identity.Store
	discovery   *discovery.Manager
	ippClient   *ipp.Client
	sender      *transport.Sender
	watchdog    *health.Watchdog
	spool       *spool.Manager
	queues      osprint.QueueManager
	services    osprint.ServiceManager
	events      *webui.EventHub
	ippSubs     *ipp.SubscriptionStore
	ippServer   *ipp.Server
	ippHTTP     *http.Server
	ippLn       net.Listener
	ippPort     int
	ipcServer   *ipc.Server
	webServer   *webui.Server
	mockPrinter *mockprinter.MockPrinter
	ownsMock    bool

	ctx    context.Context
	cancel context.CancelFunc
	wg     sync.WaitGroup

	mu         sync.RWMutex
	lastHosts  map[string]string
	autoHealed map[string]autoHealState
	shutOnce   sync.Once
}

// StartDaemon initializes and starts all configured daemon subsystems, failing
// fast with clean resource teardown if any port or storage initialization fails.
func StartDaemon(parentCtx context.Context, opts DaemonOptions) (*Daemon, error) {
	if parentCtx == nil {
		parentCtx = context.Background()
	}
	cfg, err := opts.Config.Normalize()
	if err != nil {
		return nil, err
	}
	stateDir, err := ResolveStateDir(cfg.StateDir, true)
	if err != nil {
		return nil, err
	}
	cfg.StateDir = stateDir

	ctx, cancel := context.WithCancel(parentCtx)
	d := &Daemon{
		cfg:           cfg,
		stateDir:      stateDir,
		allowLoopback: cfg.MockPrinter || opts.MockPrinter != nil,
		disableLive:   opts.DisableLiveDiscovery,
		startedAt:     time.Now().UTC(),
		ctx:           ctx,
		cancel:        cancel,
		lastHosts:     make(map[string]string),
		autoHealed:    make(map[string]autoHealState),
	}

	cleanupOnErr := func() {
		shutCtx, shutCancel := context.WithTimeout(context.Background(), 3*time.Second)
		defer shutCancel()
		_ = d.Shutdown(shutCtx)
	}

	// 1. Optional zero-hardware --mock-printer mode.
	if opts.MockPrinter != nil {
		d.mockPrinter = opts.MockPrinter
	} else if cfg.MockPrinter {
		mp, err := mockprinter.Start(mockprinter.ProfileHPSmartTank())
		if err != nil {
			cleanupOnErr()
			return nil, fmt.Errorf("start mock printer: %w", err)
		}
		d.mockPrinter = mp
		d.ownsMock = true
	}

	// 2. Identity Graph store (printers.json).
	d.store = identity.NewStore(filepath.Join(stateDir, PrintersFileName))
	if err := d.store.Load(); err != nil {
		cleanupOnErr()
		return nil, fmt.Errorf("load identity store: %w", err)
	}

	// 3. Discovery manager (+ mock printer live prober when enabled).
	if opts.DiscoveryManager != nil {
		d.discovery = opts.DiscoveryManager
	} else {
		d.discovery = discovery.NewManager()
	}
	if d.allowLoopback {
		d.discovery.AllowLoopbackForTests = true
	}
	if d.mockPrinter != nil {
		mp := d.mockPrinter
		d.discovery.ExtraProbers = append(d.discovery.ExtraProbers, discovery.ProberFunc(func(_ context.Context) ([]identity.Observation, error) {
			return mp.Observations(), nil
		}))
	}

	// 4. Hardened IPP client & transport sender.
	d.ippClient = ipp.NewClient(ipp.ClientOptions{
		AllowLoopbackForTests: d.allowLoopback,
	})
	d.sender = transport.NewSender(d.ippClient, d.allowLoopback)

	// 5. Non-destructive OS queue & service managers.
	if opts.QueueManager != nil {
		d.queues = opts.QueueManager
	} else {
		qm, err := osprint.NewQueueManager(osprint.Options{
			StateDir: stateDir,
			DryRun:   cfg.DryRunOS,
		})
		if err != nil {
			cleanupOnErr()
			return nil, fmt.Errorf("init OS queue manager: %w", err)
		}
		d.queues = qm
	}
	if opts.ServiceManager != nil {
		d.services = opts.ServiceManager
	} else {
		sm, err := osprint.NewServiceManager(osprint.Options{
			StateDir: stateDir,
			DryRun:   cfg.DryRunOS,
		})
		if err != nil {
			cleanupOnErr()
			return nil, fmt.Errorf("init OS service manager: %w", err)
		}
		d.services = sm
	}

	// 6. Live EventHub (IPC/Native UI) & RFC 3995/3996 IPP SubscriptionStore.
	d.events = webui.NewEventHub(webui.MaxSSEClients, 0, func(_ int) {
		d.syncUIClientCount()
	})
	d.ippSubs = ipp.NewSubscriptionStore()

	// 7. Truthful 6-State Health Watchdog.
	wdOpts := health.WatchdogOptions{
		Store:                 d.store,
		IPPClient:             d.ippClient,
		Discovery:             d.discovery,
		AllowLoopbackForTests: d.allowLoopback,
		EnableSNMPFallback:    true,
		OnChange:              d.onHealthChange,
		QueuedCountFunc: func(printerID string) int {
			if d.spool == nil {
				return 0
			}
			return d.spool.QueuedCount(printerID)
		},
		ActiveJobFunc: func(printerID string) bool {
			return d.hasActiveJob(printerID)
		},
	}
	if opts.WatchdogOptions != nil {
		opts.WatchdogOptions(&wdOpts)
	}
	d.watchdog = health.NewWatchdog(wdOpts)

	// 8. Encrypted WAL Spool Manager (F1-F5, F7, F10).
	spOpts := spool.ManagerOptions{
		StateDir:              stateDir,
		Store:                 d.store,
		IPPClient:             d.ippClient,
		Sender:                d.sender,
		Discovery:             d.discovery,
		Watchdog:              d.watchdog,
		AllowLoopbackForTests: d.allowLoopback,
		OnEvent:               d.onJobChange,
	}
	if opts.SpoolOptions != nil {
		opts.SpoolOptions(&spOpts)
	}
	spMgr, err := spool.NewManager(spOpts)
	if err != nil {
		cleanupOnErr()
		return nil, fmt.Errorf("init spool manager: %w", err)
	}
	d.spool = spMgr

	// Start Health Watchdog adaptive scheduler & passive Hello subscriber.
	d.watchdog.Start(d.ctx)

	// 9. Loopback IPP Everywhere Server (strictly 127.0.0.1:<ippPort>, never 0.0.0.0).
	ippLn, err := net.Listen("tcp4", fmt.Sprintf("127.0.0.1:%d", cfg.IPPPort))
	if err != nil {
		cleanupOnErr()
		return nil, &portConflictError{
			Port: cfg.IPPPort,
			Flag: "--ipp-port",
			Kind: "IPP Everywhere loopback server",
			Err:  err,
		}
	}
	d.ippLn = ippLn
	if ta, ok := ippLn.Addr().(*net.TCPAddr); ok {
		d.ippPort = ta.Port
	} else {
		d.ippPort = cfg.IPPPort
	}

	d.ippServer = ipp.NewServer(d.watchdog, d.spool, d.ippSubs, d.ippPort)
	d.ippHTTP = &http.Server{
		Handler:           d.ippServer.Handler(),
		ReadHeaderTimeout: 10 * time.Second,
		IdleTimeout:       60 * time.Second,
		MaxHeaderBytes:    64 << 10,
	}
	d.wg.Add(1)
	go func() {
		defer d.wg.Done()
		_ = d.ippHTTP.Serve(ippLn)
	}()

	// 10. OS-ACL Local IPC Server (Named Pipe / Unix Socket; zero TCP port).
	ipcSrv, err := ipc.NewServer(ipc.ServerConfig{
		Addr:     cfg.IPCAddr,
		StateDir: stateDir,
		Backend:  d,
		Events:   d.events,
	})
	if err != nil {
		cleanupOnErr()
		return nil, fmt.Errorf("init local IPC server: %w", err)
	}
	if err := ipcSrv.Listen(); err != nil {
		cleanupOnErr()
		return nil, fmt.Errorf("listen local IPC %s: %w", ipcSrv.Addr(), err)
	}
	d.ipcServer = ipcSrv
	d.wg.Add(1)
	go func() {
		defer d.wg.Done()
		_ = ipcSrv.Serve(d.ctx)
	}()

	// 11. Opt-in Loopback Web UI Server (STRICTLY disabled by default!).
	if cfg.EnableWebUI || cfg.OpenWebUI {
		tokens, err := LoadOrCreateAPIToken(stateDir)
		if err != nil {
			cleanupOnErr()
			return nil, err
		}
		webSrv, err := webui.NewServer(webui.Config{
			Port:                       cfg.UIPort,
			EphemeralPort:              cfg.EphemeralUIPort,
			Tokens:                     tokens,
			Backend:                    d,
			OnClientCountChange:        func(_ int) { d.syncUIClientCount() },
			AllowLoopbackProbeForTests: d.allowLoopback,
		})
		if err != nil {
			cleanupOnErr()
			return nil, fmt.Errorf("init Web UI server: %w", err)
		}
		if _, err := webSrv.Listen(); err != nil {
			cleanupOnErr()
			return nil, &portConflictError{
				Port: cfg.UIPort,
				Flag: "--ui-port",
				Kind: "opt-in Web UI server",
				Err:  err,
			}
		}
		d.webServer = webSrv
		d.wg.Add(1)
		go func() {
			defer d.wg.Done()
			_ = webSrv.Serve(d.ctx)
		}()
	}

	return d, nil
}

type portConflictError struct {
	Port int
	Flag string
	Kind string
	Err  error
}

func (e *portConflictError) Error() string {
	return fmt.Sprintf("could not bind %s on 127.0.0.1:%d: %v", e.Kind, e.Port, e.Err)
}

func (e *portConflictError) Unwrap() error {
	return e.Err
}

// Shutdown gracefully stops all servers, Watchdog, Spool Manager (including KeyProtector),
// EventHub, and any daemon-owned MockPrinter with zero leaked goroutines. Idempotent.
func (d *Daemon) Shutdown(ctx context.Context) error {
	var firstErr error
	recordErr := func(err error) {
		if err != nil && firstErr == nil && !errors.Is(err, context.Canceled) && !errors.Is(err, http.ErrServerClosed) && !errors.Is(err, net.ErrClosed) {
			firstErr = err
		}
	}

	d.shutOnce.Do(func() {
		if ctx == nil {
			var cancel context.CancelFunc
			ctx, cancel = context.WithTimeout(context.Background(), 5*time.Second)
			defer cancel()
		} else if _, hasDeadline := ctx.Deadline(); !hasDeadline {
			var cancel context.CancelFunc
			ctx, cancel = context.WithTimeout(ctx, 5*time.Second)
			defer cancel()
		}

		if d.cancel != nil {
			d.cancel()
		}
		if d.webServer != nil {
			recordErr(d.webServer.Shutdown(ctx))
		}
		if d.ipcServer != nil {
			recordErr(d.ipcServer.Shutdown(ctx))
		}
		if d.ippHTTP != nil {
			recordErr(d.ippHTTP.Shutdown(ctx))
		} else if d.ippLn != nil {
			_ = d.ippLn.Close()
		}
		if d.events != nil {
			d.events.Close()
		}
		if d.watchdog != nil {
			d.watchdog.Stop()
		}
		if d.spool != nil {
			recordErr(d.spool.Close())
		}
		if d.ownsMock && d.mockPrinter != nil {
			recordErr(d.mockPrinter.Close())
		}
		d.wg.Wait()
	})
	return firstErr
}

// IPPPort returns the active loopback IPP port.
func (d *Daemon) IPPPort() int { return d.ippPort }

// UIPort returns the active opt-in Web UI port, or 0 when Web UI is disabled.
func (d *Daemon) UIPort() int {
	if d.webServer == nil {
		return 0
	}
	return d.webServer.Port()
}

// IPCAddr returns the active local Named Pipe or Unix Domain Socket address.
func (d *Daemon) IPCAddr() string {
	if d.ipcServer == nil {
		return ""
	}
	return d.ipcServer.Addr()
}

// Events returns the daemon's live EventHub (used by Native UI & IPC).
func (d *Daemon) Events() *webui.EventHub { return d.events }

// Store returns the Identity Graph store.
func (d *Daemon) Store() *identity.Store { return d.store }

// Watchdog returns the Health Watchdog.
func (d *Daemon) Watchdog() *health.Watchdog { return d.watchdog }

// Spool returns the encrypted WAL Spool Manager.
func (d *Daemon) Spool() *spool.Manager { return d.spool }

// WebServer returns the optional opt-in Web UI server (nil when disabled).
func (d *Daemon) WebServer() *webui.Server { return d.webServer }

// MockPrinter returns the active in-process MockPrinter when --mock-printer is enabled.
func (d *Daemon) MockPrinter() *mockprinter.MockPrinter { return d.mockPrinter }

// WebRedeemURL mints a fresh 60s single-use browser auth URL when Web UI is enabled.
func (d *Daemon) WebRedeemURL() (string, error) {
	if d.webServer == nil {
		return "", webui.ErrUnavailable
	}
	return d.webServer.RedeemURL()
}

// --- Event bridging ---

func (d *Daemon) syncUIClientCount() {
	if d.watchdog == nil {
		return
	}
	d.watchdog.SetUIClients(d.totalUIClients())
}

func (d *Daemon) totalUIClients() int {
	n := 0
	if d.events != nil {
		n += d.events.ClientCount()
	}
	if d.webServer != nil && d.webServer.Events() != nil {
		n += d.webServer.Events().ClientCount()
	}
	return n
}

func (d *Daemon) publishEvent(ev webui.Event) {
	if d.events != nil {
		d.events.Publish(ev)
	}
	if d.webServer != nil && d.webServer.Events() != nil {
		d.webServer.Events().Publish(ev)
	}
}

func (d *Daemon) publishToast(level, title, message string) {
	if d.events != nil {
		d.events.PublishToast(level, title, message)
	}
	if d.webServer != nil && d.webServer.Events() != nil {
		d.webServer.Events().PublishToast(level, title, message)
	}
}

func (d *Daemon) onHealthChange(snap health.HealthSnapshot) {
	// 1. Bridge to RFC 3995/3996 IPP SubscriptionStore.
	if d.ippSubs != nil {
		ippState, ippReasons, _ := health.ToLoopbackIPP(snap)
		printerName := snap.PrinterID
		if rec, ok := d.store.Get(snap.PrinterID); ok && rec.DisplayName != "" {
			printerName = rec.DisplayName
		}
		d.ippSubs.Publish(snap.PrinterID, ipp.Event{
			EventName:           "printer-state-changed",
			PrinterURI:          fmt.Sprintf("ipp://127.0.0.1:%d/ipp/printers/%s", d.ippPort, snap.PrinterID),
			PrinterName:         printerName,
			PrinterState:        ippState,
			PrinterStateReasons: ippReasons,
			Timestamp:           time.Now().UTC(),
		})
	}

	// 2. Detect IP / endpoint auto-heal transitions for UI toast & badge.
	if snap.ActiveEndpoint.Host != "" && snap.State != health.StateOffline && snap.State != health.StateRelocating {
		d.recordActiveEndpoint(snap.PrinterID, snap.ActiveEndpoint)
	}

	// 3. Bridge to IPC + SSE EventHub.
	var freshEP *identity.Endpoint
	if rec, ok := d.store.Get(snap.PrinterID); ok {
		if ranked := rec.RankedEndpoints(); len(ranked) > 0 {
			ep := ranked[0]
			freshEP = &ep
		}
	}
	hv := d.healthSnapshotToView(snap, freshEP)
	d.publishEvent(webui.Event{
		Type:      webui.EventHealth,
		Timestamp: time.Now().UTC(),
		Data: map[string]any{
			"printer_id": snap.PrinterID,
			"health":     hv,
		},
	})
	if rec, ok := d.store.Get(snap.PrinterID); ok && rec.Paired {
		pv := d.printerToView(rec)
		d.publishEvent(webui.Event{
			Type:      webui.EventPrinter,
			Timestamp: time.Now().UTC(),
			Data:      pv,
		})
	}
}

func (d *Daemon) recordActiveEndpoint(printerID string, ep identity.Endpoint) {
	if printerID == "" || ep.Host == "" {
		return
	}
	curAddr := net.JoinHostPort(ep.Host, strconv.Itoa(int(ep.Port)))
	var toastMsg string
	d.mu.Lock()
	prevAddr := d.lastHosts[printerID]
	if prevAddr != "" && prevAddr != curAddr {
		d.autoHealed[printerID] = autoHealState{
			previousHost: prevAddr,
			currentHost:  curAddr,
			healed:       true,
		}
		toastMsg = fmt.Sprintf("Reconnected automatically at %s (was %s).", curAddr, prevAddr)
	}
	d.lastHosts[printerID] = curAddr
	d.mu.Unlock()

	if toastMsg != "" {
		if rec, ok := d.store.Get(printerID); ok && rec.Paired {
			d.publishToast("success", "Auto-healed "+rec.DisplayName, toastMsg)
		}
	}
}

func (d *Daemon) onJobChange(job spool.Job) {
	// If spooler relocated and succeeded on a new endpoint, update auto-heal tracking immediately.
	if job.State == spool.StateStreaming || job.State == spool.StateCompleted {
		if rec, ok := d.store.Get(job.PrinterID); ok {
			if ranked := rec.RankedEndpoints(); len(ranked) > 0 && ranked[0].FailureCount == 0 {
				d.recordActiveEndpoint(job.PrinterID, ranked[0])
			}
		}
	}

	// 1. Bridge to RFC 3995/3996 IPP SubscriptionStore.
	if d.ippSubs != nil {
		d.ippSubs.Publish(job.PrinterID, ipp.Event{
			EventName:       "job-state-changed",
			PrinterURI:      fmt.Sprintf("ipp://127.0.0.1:%d/ipp/printers/%s", d.ippPort, job.PrinterID),
			JobID:           job.LocalJobNum,
			JobState:        spoolStateToIPPJobState(job.State),
			JobStateReasons: []string{string(job.State)},
			Timestamp:       time.Now().UTC(),
		})
	}
	// 2. Bridge to IPC + SSE EventHub.
	jv := d.jobToView(job)
	d.publishEvent(webui.Event{
		Type:      webui.EventJob,
		Timestamp: time.Now().UTC(),
		Data:      jv,
	})
}

func (d *Daemon) hasActiveJob(printerID string) bool {
	if d.spool == nil {
		return false
	}
	for _, j := range d.spool.ListJobs(printerID) {
		switch j.State {
		case spool.StatePreflight, spool.StateSubmitting, spool.StateStreaming, spool.StateMonitoring, spool.StateReconciling:
			return true
		}
	}
	return false
}

func (d *Daemon) activeJobCount() int {
	if d.spool == nil {
		return 0
	}
	count := 0
	for _, j := range d.spool.ListJobs("") {
		if !j.State.IsTerminal() {
			count++
		}
	}
	return count
}

// --- webui.DaemonStatusProvider ---

func (d *Daemon) DaemonStatus(_ context.Context) webui.DaemonHealth {
	return webui.DaemonHealth{
		Status:           "ok",
		Version:          AppVersion,
		IPPPort:          d.IPPPort(),
		IPPListening:     d.IPPPort() > 0,
		UIPort:           d.UIPort(),
		PairedCount:      len(d.store.ListPaired()),
		ActiveJobs:       d.activeJobCount(),
		PDFRasterEnabled: isPDFRasterEnabled(),
		SSEClients:       d.totalUIClients(),
		UptimeSeconds:    int64(time.Since(d.startedAt).Seconds()),
		CheckedAt:        time.Now().UTC(),
	}
}

// --- webui.PrinterBackend ---

func (d *Daemon) ListPrinters(_ context.Context) ([]webui.PrinterView, error) {
	recs := d.store.ListPaired()
	out := make([]webui.PrinterView, 0, len(recs))
	for _, rec := range recs {
		out = append(out, d.printerToView(rec))
	}
	return out, nil
}

func (d *Daemon) GetPrinter(_ context.Context, id string) (*webui.PrinterView, error) {
	rec, ok := d.resolvePrinter(id)
	if !ok {
		return nil, webui.ErrNotFound
	}
	pv := d.printerToView(rec)
	return &pv, nil
}

func (d *Daemon) DiscoverPrinters(ctx context.Context) (*webui.DiscoverResponse, error) {
	opts := discovery.DefaultDiscoverOptions()
	opts.AllowLoopbackForTests = d.allowLoopback
	if d.disableLive {
		opts.EnableMDNS = false
		opts.EnableWSD = false
		opts.EnableSNMP = false
		opts.EnableSubnetFallback = false
	}
	obs, err := d.discovery.Discover(ctx, opts)
	var warnings []string
	if err != nil {
		warnings = append(warnings, err.Error())
	}
	cands := observationsToDiscovered(obs, d.store)
	return &webui.DiscoverResponse{
		Candidates: cands,
		Warnings:   warnings,
		ScannedAt:  time.Now().UTC(),
	}, nil
}

func (d *Daemon) ProbePrinter(ctx context.Context, req webui.ProbePrinterRequest) (*webui.DiscoveredPrinter, error) {
	rawHost := strings.TrimSpace(req.Host)
	if rawHost == "" {
		return nil, fmt.Errorf("%w: printer IP address is required", security.ErrInvalidAddr)
	}
	port := req.Port
	if port == 0 {
		if h, pStr, err := net.SplitHostPort(rawHost); err == nil {
			p, perr := strconv.Atoi(pStr)
			if perr != nil || p < 1 || p > 65535 {
				return nil, fmt.Errorf("%w: invalid port %q", security.ErrBlockedPort, pStr)
			}
			rawHost = h
			port = uint16(p)
		}
	}
	rawHost = strings.TrimPrefix(strings.TrimSuffix(rawHost, "]"), "[")
	addr, err := netip.ParseAddr(rawHost)
	if err != nil {
		return nil, fmt.Errorf("%w: %q is not a literal IP address", security.ErrInvalidAddr, rawHost)
	}
	addr = addr.WithZone("").Unmap()

	kind := normalizeTransportInput(req.Transport, port)
	if port == 0 {
		port = kind.DefaultPort()
	}
	if err := d.validatePrinterEndpoint(addr, port); err != nil {
		return nil, err
	}

	rp := strings.TrimSpace(req.ResourcePath)
	if rp != "" {
		cleanRP, err := security.ValidateResourcePath(rp)
		if err != nil {
			return nil, fmt.Errorf("%w: %v", webui.ErrBadRequest, err)
		}
		rp = cleanRP
	} else if kind == identity.TransportIPP || kind == identity.TransportIPPS {
		rp = "ipp/print"
	}

	ep := identity.Endpoint{
		Transport:    kind,
		Host:         addr.String(),
		Port:         port,
		ResourcePath: rp,
		LastSeen:     time.Now().UTC(),
	}

	probeCtx, cancel := context.WithTimeout(ctx, 8*time.Second)
	defer cancel()

	var (
		ident        identity.PrinterIdentity
		caps         identity.Capabilities
		observedSPKI string
	)
	ident.Hostname = addr.String()

	switch kind {
	case identity.TransportIPPS, identity.TransportIPP:
		status, err := d.ippClient.GetPrinterAttributes(probeCtx, ep, identity.QuirkProfile{}, "", func(spki string) {
			observedSPKI = spki
		})
		if err != nil {
			return nil, err
		}
		ident.UUID = identity.NormalizeUUID(status.PrinterUUID)
		ident.MakeAndModel = security.StripControlAndBidi(status.MakeAndModel, 128)
		if observedSPKI == "" {
			observedSPKI = status.ObservedSPKI
		}
		ident.TLSSPKISHA256 = security.NormalizeSPKIPin(observedSPKI)
		caps = status.Capabilities

	case identity.TransportRAW9100, identity.TransportLPR515:
		dialFn := security.SafeDialContext(d.allowLoopback, extraPortsForLoopback(d.allowLoopback, addr, port)...)
		conn, err := dialFn(probeCtx, "tcp", net.JoinHostPort(addr.String(), strconv.Itoa(int(port))))
		if err != nil {
			return nil, err
		}
		_ = conn.Close()
		if snmpRes, sErr := discovery.ProbeSNMP(probeCtx, addr, discovery.SNMPOptions{
			AllowLoopbackForTests: d.allowLoopback,
		}); sErr == nil && snmpRes != nil {
			obs := snmpRes.ToObservation(ep, time.Now().UTC())
			ident = obs.Identity
		}
	default:
		return nil, fmt.Errorf("%w: unsupported transport %q", webui.ErrBadRequest, req.Transport)
	}

	obs := identity.Observation{
		Identity:     ident,
		Endpoint:     ep,
		Capabilities: &caps,
		Source:       "manual-probe",
		ObservedAt:   time.Now().UTC(),
	}
	cands := observationsToDiscovered([]identity.Observation{obs}, d.store)
	if len(cands) == 0 {
		return nil, webui.ErrNotFound
	}
	cand := cands[0]
	if observedSPKI != "" && cand.SPKIFingerprint == "" {
		cand.SPKIFingerprint = security.NormalizeSPKIPin(observedSPKI)
	}
	return &cand, nil
}

func (d *Daemon) PairPrinter(ctx context.Context, req webui.AddPrinterRequest) (*webui.PrinterView, error) {
	if len(req.Endpoints) == 0 {
		return nil, fmt.Errorf("%w: at least one printer endpoint is required", webui.ErrBadRequest)
	}

	now := time.Now().UTC()
	validatedEPs := make([]identity.Endpoint, 0, len(req.Endpoints))
	for _, ep := range req.Endpoints {
		if ep.Transport == "" {
			ep.Transport = normalizeTransportInput("", ep.Port)
		}
		if ep.Port == 0 {
			ep.Port = ep.Transport.DefaultPort()
		}
		addr, err := netip.ParseAddr(strings.Trim(strings.TrimSpace(ep.Host), "[]"))
		if err != nil {
			return nil, fmt.Errorf("%w: invalid endpoint host %q", security.ErrInvalidAddr, ep.Host)
		}
		addr = addr.WithZone("").Unmap()
		if err := d.validatePrinterEndpoint(addr, ep.Port); err != nil {
			return nil, err
		}
		ep.Host = addr.String()
		if strings.TrimSpace(ep.ResourcePath) != "" {
			rp, err := security.ValidateResourcePath(ep.ResourcePath)
			if err != nil {
				return nil, fmt.Errorf("%w: %v", webui.ErrBadRequest, err)
			}
			ep.ResourcePath = rp
		}
		if ep.LastSeen.IsZero() {
			ep.LastSeen = now
		}
		validatedEPs = append(validatedEPs, ep)
	}
	validatedEPs = identity.RankEndpoints(validatedEPs)

	ident := req.Identity
	ident.UUID = identity.NormalizeUUID(ident.UUID)
	ident.Serial = identity.NormalizeSerial(ident.Serial)
	ident.MACs = identity.NormalizeMACs(ident.MACs)
	ident.WSDUUID = identity.NormalizeUUID(ident.WSDUUID)
	ident.TLSSPKISHA256 = security.NormalizeSPKIPin(ident.TLSSPKISHA256)
	ident.MakeAndModel = security.StripControlAndBidi(ident.MakeAndModel, 128)
	ident.MDNSInstance = security.StripControlAndBidi(ident.MDNSInstance, 128)
	ident.Hostname = security.StripControlAndBidi(ident.Hostname, 253)

	caps := req.Capabilities
	pinnedSPKI := security.NormalizeSPKIPin(req.AcceptSPKI)
	if pinnedSPKI == "" && ident.TLSSPKISHA256 != "" {
		pinnedSPKI = ident.TLSSPKISHA256
	}

	// CSO-01: When IPPS is available or a TLS SPKI pin is established, retain
	// ONLY TransportIPPS endpoints so pairing and subsequent delivery never
	// silently downgrade to plaintext IPP/RAW9100/LPR515.
	if pinnedSPKI != "" || hasTransport(validatedEPs, identity.TransportIPPS) {
		var ippsOnly []identity.Endpoint
		for _, ep := range validatedEPs {
			if ep.Transport == identity.TransportIPPS {
				ippsOnly = append(ippsOnly, ep)
			}
		}
		if len(ippsOnly) == 0 {
			return nil, fmt.Errorf("%w: pinned TLS certificate requires at least one IPPS endpoint", webui.ErrBadRequest)
		}
		validatedEPs = ippsOnly
	}

	// Best-effort live IPP enrichment if capabilities or SPKI pin are missing on IPP/IPPS.
	if len(caps.DocumentFormats) == 0 || (pinnedSPKI == "" && hasTransport(validatedEPs, identity.TransportIPPS)) {
		probeCtx, cancel := context.WithTimeout(ctx, 4*time.Second)
		for _, ep := range validatedEPs {
			if ep.Transport != identity.TransportIPPS && ep.Transport != identity.TransportIPP {
				continue
			}
			var seenSPKI string
			st, err := d.ippClient.GetPrinterAttributes(probeCtx, ep, identity.DefaultQuirksForModel(ident.MakeAndModel), pinnedSPKI, func(s string) {
				seenSPKI = s
			})
			if err != nil {
				continue
			}
			if ident.UUID == "" && st.PrinterUUID != "" {
				ident.UUID = identity.NormalizeUUID(st.PrinterUUID)
			}
			if ident.MakeAndModel == "" && st.MakeAndModel != "" {
				ident.MakeAndModel = security.StripControlAndBidi(st.MakeAndModel, 128)
			}
			if len(caps.DocumentFormats) == 0 {
				caps = st.Capabilities
			}
			if pinnedSPKI == "" && seenSPKI != "" {
				pinnedSPKI = security.NormalizeSPKIPin(seenSPKI)
				ident.TLSSPKISHA256 = pinnedSPKI
			}
			break
		}
		cancel()
	}

	displayName := security.StripControlAndBidi(strings.TrimSpace(req.DisplayName), 128)
	if displayName == "" {
		displayName = ident.MakeAndModel
	}
	if displayName == "" {
		displayName = ident.MDNSInstance
	}
	if displayName == "" {
		displayName = "Printer " + validatedEPs[0].Host
	}

	// Reuse existing matching record ID if already known in Identity Graph.
	slug := strings.TrimSpace(req.Slug)
	var existingRec *identity.PrinterRecord
	if slug != "" {
		if err := security.ValidatePrinterSlug(slug); err != nil {
			return nil, fmt.Errorf("%w: %v", webui.ErrBadRequest, err)
		}
		if rec, ok := d.store.Get(slug); ok {
			existingRec = &rec
		}
	} else {
		obs := identity.Observation{Identity: ident, Endpoint: validatedEPs[0], ObservedAt: now}
		if matched, _, ambiguous := d.store.Match(obs); matched != nil && !ambiguous {
			existingRec = matched
			slug = matched.ID
		} else {
			slugIdent := ident
			if slugIdent.MakeAndModel == "" && slugIdent.MDNSInstance == "" {
				slugIdent.MakeAndModel = displayName
			}
			baseSlug := identity.GenerateSlug(slugIdent, validatedEPs[0])
			slug = uniquePrinterSlug(baseSlug, d.store)
		}
	}

	quirks := identity.DefaultQuirksForModel(ident.MakeAndModel)
	if existingRec != nil {
		quirks = existingRec.Quirks
	}
	if req.Quirks != nil {
		quirks = *req.Quirks
	}

	createdAt := now
	osQueueName := ""
	if existingRec != nil {
		if !existingRec.CreatedAt.IsZero() {
			createdAt = existingRec.CreatedAt
		}
		osQueueName = existingRec.OSQueueName
	}

	rec := identity.PrinterRecord{
		ID:           slug,
		DisplayName:  displayName,
		Paired:       true,
		OSQueueName:  osQueueName,
		Identity:     ident,
		Endpoints:    validatedEPs,
		Capabilities: caps,
		Quirks:       quirks,
		PinnedSPKI:   pinnedSPKI,
		CreatedAt:    createdAt,
		UpdatedAt:    now,
	}
	if err := d.store.Upsert(rec); err != nil {
		return nil, fmt.Errorf("persist paired printer: %w", err)
	}

	// Immediate health verification so the UI/CLI sees live truthful Ready state right away.
	probeCtx, cancel := context.WithTimeout(ctx, 4*time.Second)
	_, _ = d.watchdog.ProbeNow(probeCtx, rec.ID)
	cancel()

	if req.CreateOSQueue {
		if pv, _, err := d.InstallOSQueue(ctx, rec.ID, req.OSQueueName); err == nil && pv != nil {
			return pv, nil
		} else if err != nil {
			return nil, err
		}
	}

	fresh, _ := d.store.Get(rec.ID)
	pv := d.printerToView(fresh)
	d.publishEvent(webui.Event{
		Type:      webui.EventPrinter,
		Timestamp: time.Now().UTC(),
		Data:      pv,
	})
	return &pv, nil
}

func (d *Daemon) UnpairPrinter(ctx context.Context, id string) error {
	rec, ok := d.resolvePrinter(id)
	if !ok {
		return webui.ErrNotFound
	}

	// F6 Safety: remove ONLY OPD-owned OS queue if one is registered for this printer.
	if rec.OSQueueName != "" && d.queues != nil {
		if _, err := d.queues.UninstallQueue(ctx, rec.OSQueueName); err != nil && !errors.Is(err, osprint.ErrNotOwned) {
			return err
		}
	}

	// Cancel any non-terminal jobs belonging to this printer cleanly.
	if d.spool != nil {
		for _, j := range d.spool.ListJobs(rec.ID) {
			if !j.State.IsTerminal() {
				_ = d.spool.Cancel(ctx, j.ID)
			}
		}
	}

	if err := d.store.Delete(rec.ID); err != nil {
		return err
	}

	d.mu.Lock()
	delete(d.lastHosts, rec.ID)
	delete(d.autoHealed, rec.ID)
	d.mu.Unlock()

	d.publishEvent(webui.Event{
		Type:      webui.EventPrinter,
		Timestamp: time.Now().UTC(),
		Data:      map[string]any{"id": rec.ID, "deleted": true},
	})
	return nil
}

func (d *Daemon) UpdateQuirks(_ context.Context, id string, req webui.UpdateQuirksRequest) (*webui.PrinterView, error) {
	rec, ok := d.resolvePrinter(id)
	if !ok {
		return nil, webui.ErrNotFound
	}
	if req.DisableExpect100Continue != nil {
		rec.Quirks.DisableExpect100Continue = *req.DisableExpect100Continue
	}
	if req.ForceBufferedContentLength != nil {
		rec.Quirks.ForceBufferedContentLength = *req.ForceBufferedContentLength
	}
	if req.ForceConnectionClose != nil {
		rec.Quirks.ForceConnectionClose = *req.ForceConnectionClose
	}
	if req.ForceIPP11 != nil {
		rec.Quirks.ForceIPP11 = *req.ForceIPP11
	}
	if req.DisableCreateJob != nil {
		rec.Quirks.DisableCreateJob = *req.DisableCreateJob
	}
	if req.WakeRetryDelayMS != nil {
		if *req.WakeRetryDelayMS < 0 || *req.WakeRetryDelayMS > 30000 {
			return nil, fmt.Errorf("%w: wake_retry_delay_ms out of range (0..30000)", webui.ErrBadRequest)
		}
		rec.Quirks.WakeRetryDelayMS = *req.WakeRetryDelayMS
	}
	if req.SheetBackOverride != nil {
		v := strings.ToLower(strings.TrimSpace(*req.SheetBackOverride))
		switch v {
		case "", "normal", "flipped", "rotated", "manual-tumble":
			rec.Quirks.SheetBackOverride = v
		default:
			return nil, fmt.Errorf("%w: invalid sheet_back_override %q", webui.ErrBadRequest, v)
		}
	}
	if req.PreferredFormat != nil {
		v := strings.TrimSpace(*req.PreferredFormat)
		switch v {
		case "", raster.FormatPWGRaster, raster.FormatURF, raster.FormatPCLm, raster.FormatPDF, raster.FormatPCL5e:
			rec.Quirks.PreferredFormat = v
		default:
			return nil, fmt.Errorf("%w: invalid preferred_format %q", webui.ErrBadRequest, v)
		}
	}
	rec.UpdatedAt = time.Now().UTC()
	if err := d.store.Upsert(rec); err != nil {
		return nil, err
	}
	pv := d.printerToView(rec)
	d.publishEvent(webui.Event{
		Type:      webui.EventPrinter,
		Timestamp: time.Now().UTC(),
		Data:      pv,
	})
	return &pv, nil
}

func (d *Daemon) RetrustPrinter(ctx context.Context, id string, req webui.RetrustRequest) (*webui.PrinterView, error) {
	rec, ok := d.resolvePrinter(id)
	if !ok {
		return nil, webui.ErrNotFound
	}
	if !req.Confirm {
		return nil, fmt.Errorf("%w: explicit confirmation required to trust new certificate", webui.ErrBadRequest)
	}
	newPin := security.NormalizeSPKIPin(req.NewSPKI)
	if len(newPin) != 64 {
		return nil, fmt.Errorf("%w: new_spki must be a 64-character SHA-256 hex digest", webui.ErrBadRequest)
	}
	if req.ExpectedOldSPKI != "" && rec.PinnedSPKI != "" {
		if security.NormalizeSPKIPin(req.ExpectedOldSPKI) != security.NormalizeSPKIPin(rec.PinnedSPKI) {
			return nil, fmt.Errorf("%w: expected_old_spki does not match currently pinned certificate", webui.ErrConflict)
		}
	}

	if err := d.spool.RetrustCertAndResume(ctx, rec.ID, newPin); err != nil {
		return nil, err
	}
	probeCtx, cancel := context.WithTimeout(ctx, 4*time.Second)
	_, _ = d.watchdog.ProbeNow(probeCtx, rec.ID)
	cancel()

	fresh, _ := d.store.Get(rec.ID)
	pv := d.printerToView(fresh)
	d.publishEvent(webui.Event{
		Type:      webui.EventPrinter,
		Timestamp: time.Now().UTC(),
		Data:      pv,
	})
	return &pv, nil
}

func (d *Daemon) PrintTestPage(ctx context.Context, id string) (*webui.JobView, error) {
	rec, ok := d.resolvePrinter(id)
	if !ok {
		return nil, webui.ErrNotFound
	}

	colorMode := raster.ColorModeGrayscale
	if printerSupportsColor(rec) {
		colorMode = raster.ColorModeColor
	}
	media := rec.Capabilities.MediaDefault
	if media == "" {
		media = "na_letter_8.5x11in"
	}

	page := raster.GenerateTestPage(rec.DisplayName, rec.ID, 300, media, colorMode)
	rOpts := raster.JobOptions{
		ColorMode:      colorMode,
		Duplex:         raster.DuplexSimplex,
		NUp:            1,
		Copies:         1,
		TargetDPI:      300,
		MediaName:      media,
		Quality:        4,
		OutputFormat:   raster.FormatPWGRaster,
		SupportsBlack1: slices.Contains(rec.Capabilities.PWGRasterSpaces, "black_1"),
	}
	var buf bytes.Buffer
	if err := raster.EncodePWG(&buf, []raster.PageCanvas{page}, rOpts); err != nil {
		return nil, fmt.Errorf("encode diagnostic test page: %w", err)
	}

	job, err := d.spool.Submit(ctx, rec.ID, "OpenPrinterDriver Test Page", raster.FormatPWGRaster, rOpts, &buf)
	if err != nil {
		return nil, mapSpoolError(err)
	}
	jv := d.jobToView(*job)
	return &jv, nil
}

func (d *Daemon) InstallOSQueue(ctx context.Context, id string, queueName string) (*webui.PrinterView, *osprint.ActionResult, error) {
	rec, ok := d.resolvePrinter(id)
	if !ok {
		return nil, nil, webui.ErrNotFound
	}
	if d.queues == nil {
		return nil, nil, webui.ErrUnavailable
	}

	spec, err := buildOSQueueSpec(rec, queueName, d.IPPPort())
	if err != nil {
		return nil, nil, fmt.Errorf("%w: %v", webui.ErrBadRequest, err)
	}
	res, err := d.queues.InstallQueue(ctx, spec)
	if err != nil {
		return nil, nil, err
	}
	if !res.DryRun {
		rec.OSQueueName = spec.QueueName
		rec.UpdatedAt = time.Now().UTC()
		if err := d.store.Upsert(rec); err != nil {
			return nil, res, err
		}
	}

	pv := d.printerToView(rec)
	if !res.DryRun {
		d.publishEvent(webui.Event{
			Type:      webui.EventPrinter,
			Timestamp: time.Now().UTC(),
			Data:      pv,
		})
	}
	return &pv, res, nil
}

func (d *Daemon) UninstallOSQueue(ctx context.Context, id string) (*webui.PrinterView, *osprint.ActionResult, error) {
	rec, ok := d.resolvePrinter(id)
	if !ok {
		return nil, nil, webui.ErrNotFound
	}
	if d.queues == nil {
		return nil, nil, webui.ErrUnavailable
	}

	qName := rec.OSQueueName
	if qName == "" {
		if owned, err := d.queues.ListOwnedQueues(); err == nil {
			for _, oq := range owned {
				if oq.PrinterID == rec.ID {
					qName = oq.QueueName
					break
				}
			}
		}
	}
	if qName == "" {
		return nil, nil, fmt.Errorf("%w: printer %q has no OpenPrinterDriver-owned OS queue", webui.ErrNotFound, rec.ID)
	}

	res, err := d.queues.UninstallQueue(ctx, qName)
	if err != nil {
		return nil, nil, err
	}
	if !res.DryRun {
		rec.OSQueueName = ""
		rec.UpdatedAt = time.Now().UTC()
		if err := d.store.Upsert(rec); err != nil {
			return nil, res, err
		}
	}

	pv := d.printerToView(rec)
	if !res.DryRun {
		d.publishEvent(webui.Event{
			Type:      webui.EventPrinter,
			Timestamp: time.Now().UTC(),
			Data:      pv,
		})
	}
	return &pv, res, nil
}

// --- webui.JobBackend ---

func (d *Daemon) ListJobs(_ context.Context) ([]webui.JobView, error) {
	jobs := d.spool.ListJobs("")
	out := make([]webui.JobView, 0, len(jobs))
	for _, j := range jobs {
		out = append(out, d.jobToView(j))
	}
	return out, nil
}

func (d *Daemon) SubmitPrintJob(ctx context.Context, req webui.SubmitPrintRequest, body io.Reader) (*webui.JobView, error) {
	rec, ok := d.resolvePrinter(req.PrinterID)
	if !ok {
		return nil, webui.ErrNotFound
	}
	if body == nil {
		return nil, fmt.Errorf("%w: empty document stream", webui.ErrBadRequest)
	}

	rOpts := req.Options.ToRasterJobOptions()
	if rOpts.Copies == 0 {
		rOpts.Copies = 1
	}
	if rOpts.Copies < 1 || rOpts.Copies > 999 {
		return nil, fmt.Errorf("%w: copies must be between 1 and 999 (got %d)", webui.ErrBadRequest, rOpts.Copies)
	}
	if rOpts.NUp <= 0 {
		rOpts.NUp = 1
	}
	if rOpts.Quality <= 0 {
		rOpts.Quality = 4
	}
	if rOpts.MediaName == "" {
		rOpts.MediaName = rec.Capabilities.MediaDefault
		if rOpts.MediaName == "" {
			rOpts.MediaName = "na_letter_8.5x11in"
		}
	}
	if rOpts.TargetDPI <= 0 {
		rOpts.TargetDPI = 300
	}

	docFormat := strings.TrimSpace(req.ContentType)
	if docFormat == "" || strings.EqualFold(docFormat, "application/octet-stream") {
		docFormat = raster.DetectFormat(req.DocumentName, nil)
	}
	docName := security.StripControlAndBidi(strings.TrimSpace(req.DocumentName), 128)
	if docName == "" {
		docName = "Untitled Document"
	}

	job, err := d.spool.Submit(ctx, rec.ID, docName, docFormat, rOpts, body)
	if err != nil {
		return nil, mapSpoolError(err)
	}
	jv := d.jobToView(*job)
	return &jv, nil
}

func (d *Daemon) runJobAction(id string, fn func() error) (*webui.JobView, error) {
	if err := fn(); err != nil {
		return nil, mapSpoolError(err)
	}
	j, ok := d.spool.GetJob(id)
	if !ok {
		return nil, webui.ErrNotFound
	}
	jv := d.jobToView(j)
	return &jv, nil
}

func (d *Daemon) CancelJob(ctx context.Context, id string) (*webui.JobView, error) {
	return d.runJobAction(id, func() error { return d.spool.Cancel(ctx, id) })
}

func (d *Daemon) RetryJob(ctx context.Context, id string) (*webui.JobView, error) {
	return d.runJobAction(id, func() error { return d.spool.RetryNow(ctx, id) })
}

func (d *Daemon) ResumeManualDuplex(ctx context.Context, id string) (*webui.JobView, error) {
	return d.runJobAction(id, func() error { return d.spool.ResumeManualDuplex(ctx, id) })
}

func (d *Daemon) ConfirmRetryJob(ctx context.Context, id string) (*webui.JobView, error) {
	return d.runJobAction(id, func() error { return d.spool.ConfirmRetry(ctx, id) })
}

// --- webui.DiagnosticsBackend ---

func (d *Daemon) DiagnoseOS(ctx context.Context) (*osprint.DiagnosticReport, error) {
	if d.queues == nil {
		return nil, webui.ErrUnavailable
	}
	return d.queues.Diagnose(ctx)
}

// --- Internal conversion & validation helpers ---

func (d *Daemon) resolvePrinter(id string) (identity.PrinterRecord, bool) {
	if d.store == nil || strings.TrimSpace(id) == "" {
		return identity.PrinterRecord{}, false
	}
	if rec, ok := d.store.Get(id); ok && rec.Paired {
		return rec, true
	}
	for _, rec := range d.store.ListPaired() {
		if strings.EqualFold(rec.ID, id) || (rec.OSQueueName != "" && strings.EqualFold(rec.OSQueueName, id)) {
			return rec, true
		}
	}
	return identity.PrinterRecord{}, false
}

func (d *Daemon) validatePrinterEndpoint(addr netip.Addr, port uint16) error {
	extra := extraPortsForLoopback(d.allowLoopback, addr, port)
	return security.ValidatePrinterAddrWithPorts(addr, port, d.allowLoopback, extra...)
}

func extraPortsForLoopback(allowLoopback bool, addr netip.Addr, port uint16) []uint16 {
	if allowLoopback && addr.Unmap().IsLoopback() && port >= 32768 {
		return []uint16{port}
	}
	return nil
}

func (d *Daemon) printerToView(rec identity.PrinterRecord) webui.PrinterView {
	ranked := rec.RankedEndpoints()
	var activeEP *identity.Endpoint
	if len(ranked) > 0 {
		ep := ranked[0]
		activeEP = &ep
	}

	snap := health.HealthSnapshot{
		PrinterID: rec.ID,
		State:     health.StateChecking,
		Summary:   "Checking printer status...",
	}
	if d.watchdog != nil {
		snap = d.watchdog.Snapshot(rec.ID)
	}
	// Prefer the Identity Graph's highest-ranked healthy endpoint (which reflects
	// spooler relocations immediately), falling back to Watchdog's cached endpoint
	// only when no endpoints exist in rec.
	if activeEP == nil && snap.ActiveEndpoint.Host != "" {
		ep := snap.ActiveEndpoint
		activeEP = &ep
	}

	hv := d.healthSnapshotToView(snap, activeEP)
	if snap.CertMismatchSPKI != "" && rec.PinnedSPKI != "" {
		hv.OldSPKI = rec.PinnedSPKI
	}

	tier, tierLabel, _ := classifyPrinterTier(rec.Capabilities, ranked)

	osQueueActive := false
	if rec.OSQueueName != "" {
		osQueueActive = true
		if d.queues != nil {
			if owned, err := d.queues.ListOwnedQueues(); err == nil {
				found := false
				for _, oq := range owned {
					if oq.PrinterID == rec.ID || oq.QueueName == rec.OSQueueName {
						found = true
						break
					}
				}
				osQueueActive = found || rec.OSQueueName != ""
			}
		}
	}

	loopbackURL := ""
	if d.IPPPort() > 0 {
		loopbackURL = fmt.Sprintf("http://127.0.0.1:%d/ipp/printers/%s", d.IPPPort(), rec.ID)
	}

	return webui.PrinterView{
		ID:             rec.ID,
		DisplayName:    rec.DisplayName,
		Paired:         rec.Paired,
		OSQueueName:    rec.OSQueueName,
		OSQueueActive:  osQueueActive,
		LoopbackIPPURL: loopbackURL,
		Identity:       rec.Identity,
		ActiveEndpoint: activeEP,
		Endpoints:      ranked,
		Capabilities:   rec.Capabilities,
		Quirks:         rec.Quirks,
		PinnedSPKI:     rec.PinnedSPKI,
		PendingSPKI:    snap.CertMismatchSPKI,
		Tier:           tier,
		TierLabel:      tierLabel,
		Health:         hv,
		CreatedAt:      rec.CreatedAt,
		UpdatedAt:      rec.UpdatedAt,
	}
}

func (d *Daemon) healthSnapshotToView(snap health.HealthSnapshot, activeEP *identity.Endpoint) webui.HealthView {
	state := mapHealthState(snap)
	reasons := make([]string, 0, len(snap.BlockingReasons)+len(snap.WarningReasons))
	reasons = append(reasons, snap.BlockingReasons...)
	reasons = append(reasons, snap.WarningReasons...)

	supplies := make([]webui.SupplyView, 0, len(snap.Supplies))
	for _, s := range snap.Supplies {
		supplies = append(supplies, webui.SupplyView{
			Name:     s.Name,
			Type:     s.Type,
			ColorHex: s.ColorHex,
			Level:    s.Level,
			Max:      100,
		})
	}

	hv := webui.HealthView{
		State:         state,
		Summary:       snap.Summary,
		Reasons:       reasons,
		Supplies:      supplies,
		NewSPKI:       snap.CertMismatchSPKI,
		LastCheckedAt: snap.LastVerified,
	}
	if activeEP != nil && activeEP.Host != "" {
		hv.CurrentHost = net.JoinHostPort(activeEP.Host, strconv.Itoa(int(activeEP.Port)))
	} else if snap.ActiveEndpoint.Host != "" {
		hv.CurrentHost = net.JoinHostPort(snap.ActiveEndpoint.Host, strconv.Itoa(int(snap.ActiveEndpoint.Port)))
	}
	d.mu.RLock()
	if ah, ok := d.autoHealed[snap.PrinterID]; ok && ah.healed {
		hv.IPAutoHealed = true
		hv.PreviousHost = ah.previousHost
		if hv.CurrentHost == "" {
			hv.CurrentHost = ah.currentHost
		}
	}
	d.mu.RUnlock()
	return hv
}

func (d *Daemon) jobToView(j spool.Job) webui.JobView {
	printerName := j.PrinterID
	var pinnedSPKI, host string
	if rec, ok := d.store.Get(j.PrinterID); ok {
		if rec.DisplayName != "" {
			printerName = rec.DisplayName
		}
		pinnedSPKI = rec.PinnedSPKI
		if eps := rec.RankedEndpoints(); len(eps) > 0 {
			host = eps[0].Host
		}
	}

	pct := 0
	switch {
	case j.State == spool.StateCompleted:
		pct = 100
	case j.TotalPages > 0 && j.ImpressionsCompleted > 0:
		pct = (j.ImpressionsCompleted * 100) / j.TotalPages
		if pct > 99 {
			pct = 99
		}
	case j.State == spool.StateStreaming || j.State == spool.StateMonitoring:
		pct = 50
	case j.State == spool.StateSubmitting:
		pct = 20
	}

	jv := webui.JobView{
		ID:           j.ID,
		PrinterID:    j.PrinterID,
		PrinterName:  printerName,
		DocumentName: j.Name,
		State:        string(j.State),
		StateMessage: j.StatusMessage,
		PagesTotal:   j.TotalPages,
		PagesDone:    j.ImpressionsCompleted,
		ProgressPct:  pct,
		ColorMode:    string(j.Options.ColorMode),
		Duplex:       string(j.Options.Duplex),
		NUp:          j.Options.NUp,
		Copies:       j.Options.Copies,
		Media:        j.Options.MediaName,
		CreatedAt:    j.CreatedAt,
		UpdatedAt:    j.UpdatedAt,
	}

	if j.State == spool.StateManualDuplexWait {
		flipEdge := "long"
		if j.Options.Duplex.IsShortEdge() {
			flipEdge = "short"
		}
		pass1 := (j.TotalPages + 1) / 2
		pass2 := j.TotalPages / 2
		instr := fmt.Sprintf("Flip the printed stack along the %s edge and reinsert it into the input tray, then click Continue Pass 2.", flipEdge)
		if j.ManualDuplexRemoveLastOdd {
			instr = fmt.Sprintf("Set aside the last single-sided sheet, flip the remaining stack along the %s edge, reinsert into the tray, and click Continue Pass 2.", flipEdge)
		}
		jv.ManualDuplex = &webui.ManualDuplexState{
			WaitingForPass2: true,
			FlipEdge:        flipEdge,
			OddPageCount:    j.ManualDuplexRemoveLastOdd,
			Pass1Sheets:     pass1,
			Pass2Sheets:     pass2,
			Instructions:    instr,
		}
	}

	if j.State == spool.StateCertMismatchPaused {
		jv.CertMismatch = &webui.CertMismatchInfo{
			OldSPKI: pinnedSPKI,
			NewSPKI: j.CertMismatchSPKI,
			Host:    host,
		}
	}
	return jv
}

func mapHealthState(snap health.HealthSnapshot) webui.PrinterState {
	if snap.CertMismatchSPKI != "" {
		return webui.StateCertMismatchPaused
	}
	switch snap.State {
	case health.StateReady, health.StateChecking:
		return webui.StateReady
	case health.StatePrinting:
		return webui.StateBusy
	case health.StateSleeping:
		return webui.StateSleeping
	case health.StateAttention:
		return webui.StateAttention
	case health.StateRelocating:
		return webui.StateRelocating
	default:
		return webui.StateOffline
	}
}

func spoolStateToIPPJobState(s spool.JobState) int {
	switch s {
	case spool.StateSpooled, spool.StatePreflight:
		return 3 // pending
	case spool.StateBlockedWait, spool.StateRebinding, spool.StateBackoffWait,
		spool.StateManualDuplexWait, spool.StateNeedsUserConfirm, spool.StateCertMismatchPaused:
		return 4 // pending-held
	case spool.StateSubmitting, spool.StateStreaming, spool.StateMonitoring, spool.StateReconciling, spool.StateCanceling:
		return 5 // processing
	case spool.StateCanceled:
		return 7 // canceled
	case spool.StateFailed:
		return 8 // aborted
	case spool.StateCompleted:
		return 9 // completed
	default:
		return 3
	}
}

func mapSpoolError(err error) error {
	if err == nil {
		return nil
	}
	switch {
	case errors.Is(err, spool.ErrJobNotFound):
		return webui.ErrNotFound
	case errors.Is(err, spool.ErrJobTooLarge):
		return webui.NewAPIError(http.StatusRequestEntityTooLarge, "job_too_large",
			"Print job exceeds the 256 MiB safety limit.",
			err.Error(),
			"Print a smaller file or split the document into page ranges.")
	case errors.Is(err, spool.ErrSpoolQuotaExceeded):
		return webui.NewAPIError(http.StatusInsufficientStorage, "spool_quota_exceeded",
			"Local encrypted spool quota (1 GiB) is full.",
			err.Error(),
			"Wait for active jobs to finish or cancel queued jobs.")
	case errors.Is(err, security.ErrCertPinMismatch):
		return fmt.Errorf("%w: %v", webui.ErrCertMismatch, err)
	default:
		return err
	}
}

func observationsToDiscovered(obs []identity.Observation, store *identity.Store) []webui.DiscoveredPrinter {
	if len(obs) == 0 {
		return []webui.DiscoveredPrinter{}
	}
	g := identity.NewGraph()
	sourcesByID := make(map[string][]string)
	for _, o := range obs {
		rec, _, _, _ := g.MergeObservation(o)
		if rec != nil && o.Source != "" {
			if !slices.Contains(sourcesByID[rec.ID], o.Source) {
				sourcesByID[rec.ID] = append(sourcesByID[rec.ID], o.Source)
			}
		}
	}

	recs := g.List()
	out := make([]webui.DiscoveredPrinter, 0, len(recs))
	for _, rec := range recs {
		eps := rec.RankedEndpoints()
		if len(eps) == 0 {
			continue
		}
		tier, label, warn := classifyPrinterTier(rec.Capabilities, eps)
		protocols := collectProtocols(eps)

		alreadyPaired := false
		pairedID := ""
		if store != nil {
			if matched, _, amb := store.Match(identity.Observation{
				Identity: rec.Identity,
				Endpoint: eps[0],
			}); matched != nil && !amb && matched.Paired {
				alreadyPaired = true
				pairedID = matched.ID
			}
		}

		name := rec.DisplayName
		if name == "" {
			name = rec.Identity.MakeAndModel
		}
		if name == "" {
			name = rec.Identity.MDNSInstance
		}
		if name == "" {
			name = "Network Printer (" + eps[0].Host + ")"
		}

		out = append(out, webui.DiscoveredPrinter{
			ID:              rec.ID,
			DisplayName:     name,
			AlreadyPaired:   alreadyPaired,
			PairedID:        pairedID,
			Identity:        rec.Identity,
			Endpoints:       eps,
			Capabilities:    rec.Capabilities,
			Tier:            tier,
			TierLabel:       label,
			TierWarning:     warn,
			Protocols:       protocols,
			SPKIFingerprint: rec.Identity.TLSSPKISHA256,
			Sources:         sourcesByID[rec.ID],
		})
	}

	sort.Slice(out, func(i, j int) bool {
		if out[i].Tier != out[j].Tier {
			return out[i].Tier < out[j].Tier
		}
		return strings.ToLower(out[i].DisplayName) < strings.ToLower(out[j].DisplayName)
	})
	return out
}

func classifyPrinterTier(caps identity.Capabilities, eps []identity.Endpoint) (tier int, label string, warning string) {
	hasIPP := hasTransport(eps, identity.TransportIPPS) || hasTransport(eps, identity.TransportIPP)
	hasLegacyPort := hasTransport(eps, identity.TransportRAW9100) || hasTransport(eps, identity.TransportLPR515)

	var hasPWG, hasPDF, hasURF, hasPCLm, hasPCL bool
	if caps.NativePDF {
		hasPDF = true
	}
	if len(caps.URFSupported) > 0 {
		hasURF = true
	}
	for _, raw := range caps.DocumentFormats {
		f := strings.ToLower(strings.TrimSpace(raw))
		switch {
		case strings.HasPrefix(f, "image/pwg-raster"):
			hasPWG = true
		case strings.HasPrefix(f, "application/pdf"):
			hasPDF = true
		case strings.HasPrefix(f, "image/urf"):
			hasURF = true
		case strings.HasPrefix(f, "application/pclm"):
			hasPCLm = true
		case strings.Contains(f, "hp-pcl") || strings.Contains(f, "pclxl"):
			hasPCL = true
		}
	}

	switch {
	case hasPWG || hasPDF:
		return 1, "Tier 1 — Driverless IPP Everywhere", ""
	case hasURF || hasPCLm:
		return 2, "Tier 2 — AirPrint / Mopria Raster", ""
	case hasPCL:
		return 3, "Tier 3 — Legacy PCL 5e/6", ""
	case hasIPP && len(caps.DocumentFormats) == 0:
		return 1, "Tier 1 — IPP Network Printer", ""
	case hasLegacyPort && len(caps.DocumentFormats) == 0:
		return 4, "Tier 4 — Legacy Network Port (RAW/LPR)", ""
	default:
		return 5, "Tier 5 — Proprietary Host-Based (Not Supported)",
			"Proprietary host-based printer (GDI/CAPT/SPL). OpenPrinterDriver refuses to send raw bytes to avoid wasting paper."
	}
}

func collectProtocols(eps []identity.Endpoint) []string {
	out := make([]string, 0, len(eps))
	for _, ep := range eps {
		p := strings.ToUpper(string(ep.Transport))
		if p != "" && !slices.Contains(out, p) {
			out = append(out, p)
		}
	}
	return out
}

func hasTransport(eps []identity.Endpoint, kind identity.TransportKind) bool {
	for _, ep := range eps {
		if ep.Transport == kind {
			return true
		}
	}
	return false
}

func normalizeTransportInput(raw string, port uint16) identity.TransportKind {
	switch strings.ToLower(strings.TrimSpace(raw)) {
	case "ipps", "https":
		return identity.TransportIPPS
	case "ipp", "http":
		return identity.TransportIPP
	case "raw9100", "raw", "socket", "jetdirect":
		return identity.TransportRAW9100
	case "lpr515", "lpr", "lpd":
		return identity.TransportLPR515
	}
	switch port {
	case 443, 8443:
		return identity.TransportIPPS
	case 9100, 9101, 9102, 9103:
		return identity.TransportRAW9100
	case 515:
		return identity.TransportLPR515
	default:
		return identity.TransportIPP
	}
}

func printerSupportsColor(rec identity.PrinterRecord) bool {
	if len(rec.Capabilities.ColorModes) == 0 {
		return true
	}
	for _, m := range rec.Capabilities.ColorModes {
		if strings.EqualFold(strings.TrimSpace(m), "color") {
			return true
		}
	}
	return false
}

func buildOSQueueSpec(rec identity.PrinterRecord, requestedName string, ippPort int) (osprint.QueueSpec, error) {
	if ippPort <= 0 {
		ippPort = DefaultIPPPort
	}
	ippURL := fmt.Sprintf("http://127.0.0.1:%d/ipp/printers/%s", ippPort, rec.ID)
	display := sanitizeQueueLabel(rec.DisplayName)
	if display == "" {
		display = "OPD " + rec.ID
	}

	var qName string
	if runtime.GOOS == "windows" {
		if strings.TrimSpace(requestedName) != "" {
			qName = strings.TrimSpace(requestedName)
		} else {
			qName = sanitizeQueueLabel(rec.DisplayName + " OpenPrinterDriver")
			if qName == "" {
				qName = "OPD " + rec.ID
			}
		}
		if err := security.ValidateQueueName(qName); err != nil {
			return osprint.QueueSpec{}, err
		}
	} else {
		// macOS / Linux CUPS requires ^opd-[a-z0-9-]{1,48}$ (S11).
		if strings.TrimSpace(requestedName) != "" {
			cand := strings.ToLower(strings.TrimSpace(requestedName))
			if !strings.HasPrefix(cand, "opd-") {
				display = sanitizeQueueLabel(requestedName)
				cand = "opd-" + identity.GenerateSlug(identity.PrinterIdentity{MakeAndModel: cand}, identity.Endpoint{})
			}
			qName = trimCUPSQueueID(cand)
		} else {
			qName = trimCUPSQueueID("opd-" + rec.ID)
		}
		if err := security.ValidateCUPSQueueID(qName); err != nil {
			return osprint.QueueSpec{}, err
		}
	}

	modelHint := sanitizeQueueLabel(rec.Identity.MakeAndModel)
	spec := osprint.QueueSpec{
		PrinterID:   rec.ID,
		QueueName:   qName,
		DisplayName: display,
		IPPURL:      ippURL,
		ModelHint:   modelHint,
	}
	if err := osprint.ValidateQueueSpec(spec, runtime.GOOS != "windows"); err != nil {
		return osprint.QueueSpec{}, err
	}
	return spec, nil
}

func trimCUPSQueueID(s string) string {
	const maxTotal = 52 // "opd-" (4) + 48
	if len(s) > maxTotal {
		s = strings.TrimRight(s[:maxTotal], "-")
	}
	return s
}

func sanitizeQueueLabel(raw string) string {
	cleaned := security.StripControlAndBidi(strings.TrimSpace(raw), 64)
	var b strings.Builder
	for _, r := range cleaned {
		if (r >= 'A' && r <= 'Z') || (r >= 'a' && r <= 'z') || (r >= '0' && r <= '9') || r == ' ' || r == '_' || r == '.' || r == '-' {
			b.WriteRune(r)
		} else {
			b.WriteByte(' ')
		}
	}
	out := strings.Join(strings.Fields(b.String()), " ")
	out = strings.TrimLeft(out, "-.")
	out = strings.ReplaceAll(out, "..", ".")
	if len(out) > 64 {
		out = strings.TrimSpace(out[:64])
	}
	if security.ValidateQueueName(out) != nil {
		return ""
	}
	return out
}

func uniquePrinterSlug(base string, store *identity.Store) string {
	if base == "" || !identity.ValidSlug(base) {
		base = "printer"
	}
	if store == nil {
		return base
	}
	if _, exists := store.Get(base); !exists {
		return base
	}
	for n := 2; n < 1000; n++ {
		suffix := fmt.Sprintf("-%d", n)
		prefix := base
		if len(prefix)+len(suffix) > 48 {
			prefix = strings.TrimRight(prefix[:48-len(suffix)], "-")
			if prefix == "" {
				prefix = "p"
			}
		}
		cand := prefix + suffix
		if _, exists := store.Get(cand); !exists {
			return cand
		}
	}
	return base
}

func isPDFRasterEnabled() bool {
	if raster.RenderPDFHook == nil {
		return false
	}
	_, err := raster.RenderPDFHook(bytes.NewReader(nil), raster.JobOptions{})
	return !errors.Is(err, raster.ErrPDFRasterizerUnavailable)
}
