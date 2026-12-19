package main

import (
	"context"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"time"

	"github.com/David-BOOM/OpenPrinterDriver/internal/identity"
	"github.com/David-BOOM/OpenPrinterDriver/internal/ipc"
	"github.com/David-BOOM/OpenPrinterDriver/internal/nativeui"
	"github.com/David-BOOM/OpenPrinterDriver/internal/osprint"
	"github.com/David-BOOM/OpenPrinterDriver/internal/webui"
)

func parseDaemonRunFlags(cmdName string, args []string, defaultMinimized bool) (Config, bool, *CLIError) {
	fs := flag.NewFlagSet(cmdName, flag.ContinueOnError)
	fs.SetOutput(io.Discard)

	cfg := DefaultConfig()
	cfg.StartMinimized = defaultMinimized
	var (
		ippPort     int
		uiPort      int
		stateDir    string
		ipcAddr     string
		enableWebUI bool
		openWebUI   bool
		mockPrinter bool
		headless    bool
		forceTUI    bool
		minimized   bool
		showHelp    bool
	)

	fs.IntVar(&ippPort, "ipp-port", DefaultIPPPort, "Loopback IPP Everywhere port (127.0.0.1)")
	fs.IntVar(&uiPort, "ui-port", DefaultUIPort, "Opt-in loopback Web UI port (127.0.0.1)")
	fs.StringVar(&stateDir, "state-dir", "", "Private state directory")
	fs.StringVar(&ipcAddr, "ipc-addr", "", "Local OS-ACL IPC address (Named Pipe / Unix Socket)")
	fs.BoolVar(&enableWebUI, "web-ui", false, "Enable opt-in loopback Web UI on 127.0.0.1:<ui-port>")
	fs.BoolVar(&openWebUI, "open-ui", false, "Enable opt-in Web UI and open browser via 60s single-use auth URL")
	fs.BoolVar(&mockPrinter, "mock-printer", false, "Start in-process HP Smart Tank virtual printer for zero-hardware demos/tests")
	fs.BoolVar(&headless, "headless", false, "Run daemon headless without launching Native UI")
	fs.BoolVar(&forceTUI, "tui", false, "Use built-in cross-platform Native Terminal UI")
	fs.BoolVar(&minimized, "minimized", defaultMinimized, "Start Native UI minimized to tray")
	fs.BoolVar(&showHelp, "help", false, "Show command usage")
	fs.BoolVar(&showHelp, "h", false, "Show command usage")

	if err := fs.Parse(args); err != nil {
		return cfg, false, newInvalidArgsError(err.Error(), fmt.Sprintf("Run 'openprinterd %s --help' to view supported flags.", cmdName))
	}
	if showHelp {
		return cfg, true, nil
	}
	if fs.NArg() > 0 {
		return cfg, false, newInvalidArgsError(
			fmt.Sprintf("unexpected positional argument %q", fs.Arg(0)),
			fmt.Sprintf("Run 'openprinterd %s --help' to view usage.", cmdName),
		)
	}

	resolvedDir, err := ResolveStateDir(stateDir, false)
	if err != nil {
		return cfg, false, classifyError(err)
	}
	if loaded, lerr := LoadConfig(resolvedDir); lerr == nil {
		cfg = loaded
	}

	// Apply explicit CLI flag overrides on top of config.json defaults.
	setFlags := make(map[string]bool)
	fs.Visit(func(f *flag.Flag) { setFlags[f.Name] = true })

	if setFlags["ipp-port"] {
		cfg.IPPPort = ippPort
	}
	if setFlags["ui-port"] {
		cfg.UIPort = uiPort
	}
	cfg.StateDir = resolvedDir
	if setFlags["ipc-addr"] {
		cfg.IPCAddr = ipcAddr
	}
	if setFlags["web-ui"] {
		cfg.EnableWebUI = enableWebUI
	}
	if setFlags["open-ui"] {
		cfg.OpenWebUI = openWebUI
		if openWebUI {
			cfg.EnableWebUI = true
		}
	}
	if setFlags["mock-printer"] {
		cfg.MockPrinter = mockPrinter
	}
	if setFlags["headless"] {
		cfg.Headless = headless
	}
	if setFlags["tui"] {
		cfg.ForceTUI = forceTUI
	}
	if setFlags["minimized"] || defaultMinimized {
		cfg.StartMinimized = minimized
	}

	norm, err := cfg.Normalize()
	if err != nil {
		return cfg, false, newInvalidArgsError(err.Error(), "Use port numbers between 1 and 65535.")
	}
	return norm, false, nil
}

// cmdUI implements default zero-args (`openprinterd`) and `openprinterd ui`:
// attaches Native Desktop UI to an already-running local daemon over OS-ACL IPC,
// or starts an in-process daemon + Native Desktop UI directly (Web UI disabled by default).
func cmdUI(ctx context.Context, args []string, stdout, stderr io.Writer) int {
	cfg, help, cliErr := parseDaemonRunFlags("ui", args, false)
	if cliErr != nil {
		writeCLIError(stderr, false, cliErr)
		return cliErr.ExitCode
	}
	if help {
		fmt.Fprint(stdout, uiUsageText)
		return ExitOK
	}
	return runInteractiveDesktop(ctx, cfg, stdout, stderr)
}

// cmdRun implements `openprinterd run`:
//   - Detects an already-running daemon over local IPC cleanly (never crashes with EADDRINUSE).
//   - If --headless or --web-ui/--open-ui (without --tui), runs daemon until SIGINT/SIGTERM.
//   - Otherwise launches Native Desktop UI alongside the daemon.
func cmdRun(ctx context.Context, args []string, stdout, stderr io.Writer) int {
	cfg, help, cliErr := parseDaemonRunFlags("run", args, false)
	if cliErr != nil {
		writeCLIError(stderr, false, cliErr)
		return cliErr.ExitCode
	}
	if help {
		fmt.Fprint(stdout, runUsageText)
		return ExitOK
	}

	// Probe already-running daemon via OS-ACL IPC first.
	if client, health, ok := probeRunningDaemon(ctx, cfg.StateDir, cfg.IPCAddr); ok {
		defer client.Close()
		if cfg.OpenWebUI {
			if health.UIPort > 0 {
				if err := openRunningWebUI(ctx, cfg.StateDir, health.UIPort); err != nil {
					writeCLIError(stderr, false, classifyError(err))
					return classifyError(err).ExitCode
				}
				fmt.Fprintf(stdout, "Opened running OpenPrinterDriver Web UI (http://127.0.0.1:%d).\n", health.UIPort)
				return ExitOK
			}
			fmt.Fprintf(stdout, "OpenPrinterDriver daemon is already running (IPP :%d, IPC %s) with Web UI disabled.\n", health.IPPPort, client.Addr())
			fmt.Fprintln(stdout, "Tip: Run 'openprinterd' to open the Native Desktop UI, or stop the daemon and restart with '--web-ui --open-ui'.")
			return ExitOK
		}
		if cfg.Headless || isBackgroundServiceEnv() {
			fmt.Fprintf(stdout, "OpenPrinterDriver daemon is already running (IPP :%d, IPC %s).\n", health.IPPPort, client.Addr())
			return ExitOK
		}
		return launchNativeUIOnIPC(ctx, client, health, cfg, stderr)
	}

	// Start in-process daemon.
	d, err := StartDaemon(ctx, DaemonOptions{Config: cfg})
	if err != nil {
		ce := classifyError(err)
		writeCLIError(stderr, false, ce)
		return ce.ExitCode
	}
	defer func() {
		shutCtx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cancel()
		_ = d.Shutdown(shutCtx)
	}()

	printDaemonBanner(stdout, d, cfg)

	if cfg.OpenWebUI {
		if redeemURL, rerr := d.WebRedeemURL(); rerr == nil {
			if berr := osprint.OpenBrowser(redeemURL); berr != nil {
				fmt.Fprintf(stderr, "Note: could not launch browser automatically (%v).\nOpen manually: %s\n", berr, redeemURL)
			}
		}
	}

	// Headless / background service / opt-in Web UI server mode waits cleanly for SIGINT/SIGTERM.
	if cfg.Headless || isBackgroundServiceEnv() || ((cfg.EnableWebUI || cfg.OpenWebUI) && !cfg.ForceTUI) {
		<-ctx.Done()
		return ExitOK
	}

	return launchNativeUIInProcess(ctx, d, cfg, stderr)
}

// cmdService implements `openprinterd service` (Windows SCM headless Session 0 runner).
// F9 INVARIANT: Strictly headless — zero GUI, zero tray, zero browser calls!
func cmdService(ctx context.Context, args []string, stdout, stderr io.Writer) int {
	fs := flag.NewFlagSet("service", flag.ContinueOnError)
	fs.SetOutput(io.Discard)

	var (
		ippPort     int
		uiPort      int
		stateDir    string
		ipcAddr     string
		enableWebUI bool
		showHelp    bool
	)
	fs.IntVar(&ippPort, "ipp-port", DefaultIPPPort, "Loopback IPP Everywhere port")
	fs.IntVar(&uiPort, "ui-port", DefaultUIPort, "Opt-in Web UI port")
	fs.StringVar(&stateDir, "state-dir", "", "Private state directory")
	fs.StringVar(&ipcAddr, "ipc-addr", "", "Local OS-ACL IPC address")
	fs.BoolVar(&enableWebUI, "web-ui", false, "Enable opt-in loopback Web UI")
	fs.BoolVar(&showHelp, "help", false, "Show command usage")
	fs.BoolVar(&showHelp, "h", false, "Show command usage")

	if err := fs.Parse(args); err != nil {
		ce := newInvalidArgsError(err.Error(), "Run 'openprinterd service --help' for usage.")
		writeCLIError(stderr, false, ce)
		return ce.ExitCode
	}
	if showHelp {
		fmt.Fprintln(stdout, "Usage: openprinterd service [--ipp-port 16310] [--ui-port 16311] [--state-dir <dir>] [--web-ui]")
		fmt.Fprintln(stdout, "Runs OpenPrinterDriver strictly headless (Windows SCM Session 0 / background daemon; never launches GUI/tray).")
		return ExitOK
	}

	cfg := DefaultConfig()
	cfg.IPPPort = ippPort
	cfg.UIPort = uiPort
	cfg.StateDir = stateDir
	cfg.IPCAddr = ipcAddr
	cfg.EnableWebUI = enableWebUI
	cfg.OpenWebUI = false
	cfg.Headless = true

	norm, err := cfg.Normalize()
	if err != nil {
		ce := newInvalidArgsError(err.Error(), "Use valid TCP ports (1..65535).")
		writeCLIError(stderr, false, ce)
		return ce.ExitCode
	}

	runHeadless := func(runCtx context.Context) error {
		d, err := StartDaemon(runCtx, DaemonOptions{Config: norm})
		if err != nil {
			return err
		}
		<-runCtx.Done()
		shutCtx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cancel()
		return d.Shutdown(shutCtx)
	}

	if isSvc, err := osprint.IsWindowsService(); err == nil && isSvc {
		if err := osprint.RunService(runHeadless); err != nil {
			ce := classifyError(err)
			writeCLIError(stderr, false, ce)
			return ce.ExitCode
		}
		return ExitOK
	}

	// Non-SCM invocation (e.g. systemd / manual headless test): still 100% headless!
	if err := runHeadless(ctx); err != nil {
		ce := classifyError(err)
		writeCLIError(stderr, false, ce)
		return ce.ExitCode
	}
	return ExitOK
}

// cmdTray implements `openprinterd tray`: interactive Session 1 Native UI started
// minimized to tray, connecting over local OS-ACL IPC to a running Session 0 daemon
// (or starting a portable in-process daemon if none is running).
func cmdTray(ctx context.Context, args []string, stdout, stderr io.Writer) int {
	if isSvc, err := osprint.IsWindowsService(); err == nil && isSvc {
		ce := classifyError(osprint.ErrSession0TrayForbidden)
		writeCLIError(stderr, false, ce)
		return ce.ExitCode
	}
	cfg, help, cliErr := parseDaemonRunFlags("tray", args, true)
	if cliErr != nil {
		writeCLIError(stderr, false, cliErr)
		return cliErr.ExitCode
	}
	if help {
		fmt.Fprintln(stdout, "Usage: openprinterd tray [--tui] [--mock-printer] [--state-dir <dir>] [--ipc-addr <addr>]")
		fmt.Fprintln(stdout, "Launches the interactive Native UI minimized to the system tray, attaching to the running daemon over local IPC.")
		return ExitOK
	}
	cfg.StartMinimized = true
	return runInteractiveDesktop(ctx, cfg, stdout, stderr)
}

func runInteractiveDesktop(ctx context.Context, cfg Config, stdout, stderr io.Writer) int {
	// 1. Check if a healthy daemon is already running via OS-ACL IPC.
	if client, health, ok := probeRunningDaemon(ctx, cfg.StateDir, cfg.IPCAddr); ok {
		defer client.Close()
		if cfg.OpenWebUI && health.UIPort > 0 {
			_ = openRunningWebUI(ctx, cfg.StateDir, health.UIPort)
		}
		return launchNativeUIOnIPC(ctx, client, health, cfg, stderr)
	}

	// 2. No daemon running: start in-process daemon (Web UI strictly opt-in!).
	d, err := StartDaemon(ctx, DaemonOptions{Config: cfg})
	if err != nil {
		ce := classifyError(err)
		writeCLIError(stderr, false, ce)
		return ce.ExitCode
	}
	defer func() {
		shutCtx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cancel()
		_ = d.Shutdown(shutCtx)
	}()

	if cfg.OpenWebUI {
		if redeemURL, rerr := d.WebRedeemURL(); rerr == nil {
			if berr := osprint.OpenBrowser(redeemURL); berr != nil {
				fmt.Fprintf(stderr, "Note: could not launch browser automatically (%v).\nOpen manually: %s\n", berr, redeemURL)
			}
		}
	}

	return launchNativeUIInProcess(ctx, d, cfg, stderr)
}

func launchNativeUIOnIPC(ctx context.Context, client *ipc.Client, health webui.DaemonHealth, cfg Config, stderr io.Writer) int {
	ippPort := health.IPPPort
	if ippPort <= 0 {
		ippPort = cfg.IPPPort
	}
	app, err := nativeui.New(nativeui.Config{
		Backend:        client,
		DaemonAddr:     client.Addr(),
		IPPPort:        ippPort,
		StartMinimized: cfg.StartMinimized,
		AppVersion:     AppVersion,
		ForceTUI:       cfg.ForceTUI,
		DisableTray:    cfg.DisableTray,
	})
	if err != nil {
		ce := classifyError(err)
		writeCLIError(stderr, false, ce)
		return ce.ExitCode
	}
	if err := app.Run(ctx); err != nil && !errors.Is(err, context.Canceled) {
		ce := classifyError(err)
		writeCLIError(stderr, false, ce)
		return ce.ExitCode
	}
	return ExitOK
}

func launchNativeUIInProcess(ctx context.Context, d *Daemon, cfg Config, stderr io.Writer) int {
	app, err := nativeui.New(nativeui.Config{
		Backend:        d,
		Events:         d.Events(),
		DaemonAddr:     d.IPCAddr(),
		IPPPort:        d.IPPPort(),
		StartMinimized: cfg.StartMinimized,
		AppVersion:     AppVersion,
		ForceTUI:       cfg.ForceTUI,
		DisableTray:    cfg.DisableTray,
	})
	if err != nil {
		ce := classifyError(err)
		writeCLIError(stderr, false, ce)
		return ce.ExitCode
	}
	if err := app.Run(ctx); err != nil && !errors.Is(err, context.Canceled) {
		ce := classifyError(err)
		writeCLIError(stderr, false, ce)
		return ce.ExitCode
	}
	return ExitOK
}

// cmdInstall implements `openprinterd install [--dry-run] [--portable] [--json]`.
func cmdInstall(ctx context.Context, args []string, stdout, stderr io.Writer) int {
	fs := flag.NewFlagSet("install", flag.ContinueOnError)
	fs.SetOutput(io.Discard)

	var (
		dryRun   bool
		portable bool
		asJSON   bool
		ippPort  int
		uiPort   int
		stateDir string
		showHelp bool
	)
	fs.BoolVar(&dryRun, "dry-run", false, "Preview exact service and queue actions without modifying the OS")
	fs.BoolVar(&portable, "portable", false, "Zero-admin portable mode (no service install; launches Native UI directly)")
	fs.BoolVar(&asJSON, "json", false, "Output structured JSON")
	fs.IntVar(&ippPort, "ipp-port", DefaultIPPPort, "Loopback IPP Everywhere port")
	fs.IntVar(&uiPort, "ui-port", DefaultUIPort, "Opt-in Web UI port")
	fs.StringVar(&stateDir, "state-dir", "", "Private state directory")
	fs.BoolVar(&showHelp, "help", false, "Show command usage")
	fs.BoolVar(&showHelp, "h", false, "Show command usage")

	if err := fs.Parse(args); err != nil {
		ce := newInvalidArgsError(err.Error(), "Run 'openprinterd install --help' for usage.")
		writeCLIError(stderr, asJSON, ce)
		return ce.ExitCode
	}
	if showHelp {
		fmt.Fprintln(stdout, "Usage: openprinterd install [--dry-run] [--portable] [--ipp-port 16310] [--ui-port 16311] [--state-dir <dir>] [--json]")
		return ExitOK
	}
	if ippPort < 1 || ippPort > 65535 || uiPort < 1 || uiPort > 65535 {
		ce := newInvalidArgsError("port out of range (1..65535)", "Pass valid --ipp-port and --ui-port values.")
		writeCLIError(stderr, asJSON, ce)
		return ce.ExitCode
	}

	if portable {
		if dryRun {
			res := osprint.ActionResult{
				DryRun: true,
				Actions: []osprint.PlannedAction{{
					Description: "Launch OpenPrinterDriver in zero-admin portable Native UI mode (no OS service installed)",
					Command:     "openprinterd",
					Args:        []string{"ui", "--ipp-port", fmt.Sprintf("%d", ippPort)},
				}},
			}
			return writeActionResult(stdout, asJSON, "Portable Mode Plan", &res)
		}
		var uiArgs []string
		if stateDir != "" {
			uiArgs = append(uiArgs, "--state-dir", stateDir)
		}
		uiArgs = append(uiArgs, "--ipp-port", fmt.Sprintf("%d", ippPort))
		return cmdUI(ctx, uiArgs, stdout, stderr)
	}

	resolvedDir, err := ResolveStateDir(stateDir, !dryRun)
	if err != nil {
		ce := classifyError(err)
		writeCLIError(stderr, asJSON, ce)
		return ce.ExitCode
	}
	exePath, err := resolveBinaryPath()
	if err != nil {
		ce := classifyError(err)
		writeCLIError(stderr, asJSON, ce)
		return ce.ExitCode
	}

	svcMgr, err := osprint.NewServiceManager(osprint.Options{
		StateDir: resolvedDir,
		DryRun:   dryRun,
	})
	if err != nil {
		ce := classifyError(err)
		writeCLIError(stderr, asJSON, ce)
		return ce.ExitCode
	}

	combined := &osprint.ActionResult{DryRun: dryRun}
	svcRes, err := svcMgr.InstallService(ctx, osprint.ServiceConfig{
		BinaryPath: exePath,
		StateDir:   resolvedDir,
		IPPPort:    ippPort,
		UIPort:     uiPort,
	})
	if err != nil {
		ce := classifyError(err)
		writeCLIError(stderr, asJSON, ce)
		return ce.ExitCode
	}
	if svcRes != nil {
		combined.Actions = append(combined.Actions, svcRes.Actions...)
	}

	// Idempotently ensure owned OS queues for paired printers that already opted into a queue.
	store := identity.NewStore(filepath.Join(resolvedDir, PrintersFileName))
	if err := store.Load(); err == nil {
		paired := store.ListPaired()
		if len(paired) > 0 {
			qMgr, qErr := osprint.NewQueueManager(osprint.Options{
				StateDir: resolvedDir,
				DryRun:   dryRun,
			})
			if qErr == nil {
				for _, rec := range paired {
					if rec.OSQueueName == "" {
						continue
					}
					spec, sErr := buildOSQueueSpec(rec, rec.OSQueueName, ippPort)
					if sErr != nil {
						continue
					}
					qRes, iErr := qMgr.InstallQueue(ctx, spec)
					if iErr != nil {
						ce := classifyError(iErr)
						writeCLIError(stderr, asJSON, ce)
						return ce.ExitCode
					}
					if qRes != nil {
						combined.Actions = append(combined.Actions, qRes.Actions...)
					}
				}
			}
		}
	}

	return writeActionResult(stdout, asJSON, "Install", combined)
}

// cmdUninstall implements `openprinterd uninstall [--dry-run] [--json]`.
// F6 INVARIANT: Removes ONLY OpenPrinterDriver-owned queues and service.
func cmdUninstall(ctx context.Context, args []string, stdout, stderr io.Writer) int {
	fs := flag.NewFlagSet("uninstall", flag.ContinueOnError)
	fs.SetOutput(io.Discard)

	var (
		dryRun   bool
		asJSON   bool
		stateDir string
		showHelp bool
	)
	fs.BoolVar(&dryRun, "dry-run", false, "Preview exact teardown actions without modifying the OS")
	fs.BoolVar(&asJSON, "json", false, "Output structured JSON")
	fs.StringVar(&stateDir, "state-dir", "", "Private state directory")
	fs.BoolVar(&showHelp, "help", false, "Show command usage")
	fs.BoolVar(&showHelp, "h", false, "Show command usage")

	if err := fs.Parse(args); err != nil {
		ce := newInvalidArgsError(err.Error(), "Run 'openprinterd uninstall --help' for usage.")
		writeCLIError(stderr, asJSON, ce)
		return ce.ExitCode
	}
	if showHelp {
		fmt.Fprintln(stdout, "Usage: openprinterd uninstall [--dry-run] [--state-dir <dir>] [--json]")
		return ExitOK
	}

	resolvedDir, err := ResolveStateDir(stateDir, false)
	if err != nil {
		ce := classifyError(err)
		writeCLIError(stderr, asJSON, ce)
		return ce.ExitCode
	}

	qMgr, err := osprint.NewQueueManager(osprint.Options{
		StateDir: resolvedDir,
		DryRun:   dryRun,
	})
	if err != nil {
		ce := classifyError(err)
		writeCLIError(stderr, asJSON, ce)
		return ce.ExitCode
	}
	svcMgr, err := osprint.NewServiceManager(osprint.Options{
		StateDir: resolvedDir,
		DryRun:   dryRun,
	})
	if err != nil {
		ce := classifyError(err)
		writeCLIError(stderr, asJSON, ce)
		return ce.ExitCode
	}

	combined := &osprint.ActionResult{DryRun: dryRun}
	qRes, err := qMgr.UninstallAllOwned(ctx)
	if err != nil {
		ce := classifyError(err)
		writeCLIError(stderr, asJSON, ce)
		return ce.ExitCode
	}
	if qRes != nil {
		combined.Actions = append(combined.Actions, qRes.Actions...)
	}

	svcRes, err := svcMgr.UninstallService(ctx)
	if err != nil {
		ce := classifyError(err)
		writeCLIError(stderr, asJSON, ce)
		return ce.ExitCode
	}
	if svcRes != nil {
		combined.Actions = append(combined.Actions, svcRes.Actions...)
	}

	return writeActionResult(stdout, asJSON, "Uninstall", combined)
}

func probeRunningDaemon(ctx context.Context, stateDir, explicitIPC string) (*ipc.Client, webui.DaemonHealth, bool) {
	addr := strings.TrimSpace(explicitIPC)
	if addr == "" {
		var err error
		addr, err = ipc.DefaultAddr(stateDir)
		if err != nil {
			return nil, webui.DaemonHealth{}, false
		}
	}
	client, err := ipc.NewClient(addr)
	if err != nil {
		return nil, webui.DaemonHealth{}, false
	}
	pingCtx, cancel := context.WithTimeout(ctx, 500*time.Millisecond)
	defer cancel()
	health, err := client.Ping(pingCtx)
	if err != nil {
		_ = client.Close()
		return nil, webui.DaemonHealth{}, false
	}
	return client, health, true
}

func openRunningWebUI(ctx context.Context, stateDir string, uiPort int) error {
	tok, err := ReadAPIToken(stateDir)
	if err != nil {
		return fmt.Errorf("read local api.token for running Web UI: %w", err)
	}
	reqCtx, cancel := context.WithTimeout(ctx, 3*time.Second)
	defer cancel()

	endpoint := fmt.Sprintf("http://127.0.0.1:%d/api/auth/redeem-url", uiPort)
	req, err := http.NewRequestWithContext(reqCtx, http.MethodPost, endpoint, nil)
	if err != nil {
		return err
	}
	req.Header.Set("Authorization", "Bearer "+tok)

	client := &http.Client{Timeout: 3 * time.Second}
	resp, err := client.Do(req)
	if err != nil {
		return fmt.Errorf("request single-use Web UI link: %w", err)
	}
	defer resp.Body.Close()

	if resp.StatusCode != http.StatusOK {
		return fmt.Errorf("running Web UI rejected token (HTTP %d)", resp.StatusCode)
	}
	var payload struct {
		URL string `json:"url"`
	}
	if err := json.NewDecoder(io.LimitReader(resp.Body, 4096)).Decode(&payload); err != nil {
		return fmt.Errorf("decode redeem URL: %w", err)
	}
	return osprint.OpenBrowser(payload.URL)
}

func resolveBinaryPath() (string, error) {
	exe, err := os.Executable()
	if err != nil {
		return "", fmt.Errorf("resolve openprinterd executable path: %w", err)
	}
	if resolved, err := filepath.EvalSymlinks(exe); err == nil {
		exe = resolved
	}
	return filepath.Abs(exe)
}

func isBackgroundServiceEnv() bool {
	if runtime.GOOS == "linux" && strings.TrimSpace(os.Getenv("INVOCATION_ID")) != "" {
		return true
	}
	if runtime.GOOS == "darwin" {
		if strings.TrimSpace(os.Getenv("LAUNCH_JOB_LABEL")) != "" {
			return true
		}
		if xpc := strings.TrimSpace(os.Getenv("XPC_SERVICE_NAME")); xpc != "" && xpc != "0" && !strings.HasPrefix(xpc, "application.") {
			return true
		}
	}
	return false
}

func printDaemonBanner(w io.Writer, d *Daemon, cfg Config) {
	fmt.Fprintf(w, "OpenPrinterDriver %s started\n", AppVersion)
	fmt.Fprintf(w, "  IPP Loopback : http://127.0.0.1:%d/ipp/printers/<slug>\n", d.IPPPort())
	fmt.Fprintf(w, "  Local IPC    : %s\n", d.IPCAddr())
	if d.UIPort() > 0 {
		fmt.Fprintf(w, "  Web UI       : http://127.0.0.1:%d (opt-in)\n", d.UIPort())
	} else {
		fmt.Fprintln(w, "  Web UI       : disabled (pass --web-ui to enable)")
	}
	if mp := d.MockPrinter(); mp != nil {
		fmt.Fprintf(w, "  Mock Printer : %s (IPP :%d, IPPS :%d)\n", mp.Profile().MakeAndModel, mp.IPPPort(), mp.IPPSPort())
	}
}

func writeActionResult(w io.Writer, asJSON bool, title string, res *osprint.ActionResult) int {
	if res == nil {
		res = &osprint.ActionResult{}
	}
	if asJSON {
		writeJSONOut(w, res)
		return ExitOK
	}
	prefix := title
	if res.DryRun {
		prefix += " (dry-run — no OS changes made)"
	}
	fmt.Fprintln(w, prefix+":")
	if len(res.Actions) == 0 {
		fmt.Fprintln(w, "  (no actions required)")
		return ExitOK
	}
	for i, a := range res.Actions {
		fmt.Fprintf(w, "  %d. %s\n", i+1, a.Description)
		if a.FilePath != "" {
			fmt.Fprintf(w, "     File: %s\n", a.FilePath)
		}
	}
	return ExitOK
}

const uiUsageText = `Usage: openprinterd [ui] [flags]

Launches the Native Desktop UI directly (default behavior on zero arguments).
Automatically attaches to an already-running daemon over OS-ACL local IPC, or
starts an in-process daemon with the opt-in Web UI port (:16311) closed.

Flags:
  --tui              Launch built-in cross-platform Native Terminal UI
  --minimized        Start minimized to the system tray
  --mock-printer     Start in-process HP Smart Tank virtual printer (zero hardware)
  --web-ui           Enable opt-in loopback Web UI on 127.0.0.1:<ui-port>
  --open-ui          Enable opt-in Web UI and launch browser with 60s auth URL
  --ipp-port int     Loopback IPP Everywhere port (default 16310)
  --ui-port int      Opt-in Web UI port (default 16311)
  --state-dir path   Private state directory override
  --ipc-addr addr    Local IPC Named Pipe / Unix Socket address override
`

const runUsageText = `Usage: openprinterd run [flags]

Runs the OpenPrinterDriver daemon. If a daemon is already running on the local
IPC endpoint, seamlessly attaches Native UI or opens the running Web UI instead
of failing with address-already-in-use.

Flags:
  --headless         Run daemon-only until SIGINT/SIGTERM (no GUI)
  --mock-printer     Start in-process HP Smart Tank virtual printer (zero hardware)
  --web-ui           Enable opt-in loopback Web UI on 127.0.0.1:<ui-port>
  --open-ui          Enable opt-in Web UI and launch browser with 60s auth URL
  --tui              Use built-in cross-platform Native Terminal UI
  --minimized        Start Native UI minimized to the system tray
  --ipp-port int     Loopback IPP Everywhere port (default 16310)
  --ui-port int      Opt-in Web UI port (default 16311)
  --state-dir path   Private state directory override
  --ipc-addr addr    Local IPC Named Pipe / Unix Socket address override
`
