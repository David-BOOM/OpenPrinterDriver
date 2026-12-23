package main

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"net"
	"os"
	"path/filepath"
	"runtime"
	"slices"
	"strings"
	"text/tabwriter"
	"time"

	"github.com/David-BOOM/OpenPrinterDriver/internal/discovery"
	"github.com/David-BOOM/OpenPrinterDriver/internal/identity"
	"github.com/David-BOOM/OpenPrinterDriver/internal/ipp"
	"github.com/David-BOOM/OpenPrinterDriver/internal/osprint"
	"github.com/David-BOOM/OpenPrinterDriver/internal/raster"
	"github.com/David-BOOM/OpenPrinterDriver/internal/security"
	"github.com/David-BOOM/OpenPrinterDriver/internal/transport"
	"github.com/David-BOOM/OpenPrinterDriver/internal/webui"
)

// Deterministic CLI exit codes from docs/PLAN.md §2.3G.
const (
	ExitOK                = 0
	ExitRuntimeError      = 1
	ExitInvalidArgs       = 2
	ExitElevationRequired = 3
	ExitPrinterBlocked    = 4
	ExitCertMismatch      = 5
)

// CLIError pairs a deterministic exit code with a structured Problem+Cause+Fix detail.
type CLIError struct {
	ExitCode int
	Detail   webui.ErrorDetail
}

func (e *CLIError) Error() string {
	return fmt.Sprintf("%s: %s", e.Detail.Code, e.Detail.Message)
}

func newInvalidArgsError(cause, hint string) *CLIError {
	return &CLIError{
		ExitCode: ExitInvalidArgs,
		Detail: webui.ErrorDetail{
			Code:    "invalid_arguments",
			Message: "Invalid command arguments or flags.",
			Cause:   cause,
			Hint:    hint,
		},
	}
}

func classifyError(err error) *CLIError {
	if err == nil {
		return nil
	}
	var ce *CLIError
	if errors.As(err, &ce) {
		return ce
	}
	var pce *portConflictError
	if errors.As(err, &pce) {
		return &CLIError{
			ExitCode: ExitRuntimeError,
			Detail: webui.ErrorDetail{
				Code:    "port_in_use",
				Message: fmt.Sprintf("Port %d is already in use by another application.", pce.Port),
				Cause:   pce.Error(),
				Hint:    fmt.Sprintf("Close the conflicting application or choose another loopback port with '%s <port>'.", pce.Flag),
			},
		}
	}
	var apiErr *webui.APIError
	if errors.As(err, &apiErr) {
		code := ExitRuntimeError
		switch {
		case strings.Contains(apiErr.Detail.Code, "cert"), apiErr.HTTPStatus == 409 && strings.Contains(strings.ToLower(apiErr.Detail.Message), "certificate"):
			code = ExitCertMismatch
		case strings.Contains(apiErr.Detail.Code, "offline"), strings.Contains(apiErr.Detail.Code, "blocked"), strings.Contains(apiErr.Detail.Code, "proprietary"):
			code = ExitPrinterBlocked
		case strings.Contains(apiErr.Detail.Code, "elevation"), apiErr.HTTPStatus == 403 && strings.Contains(strings.ToLower(apiErr.Detail.Message), "admin"):
			code = ExitElevationRequired
		case apiErr.HTTPStatus == 400:
			code = ExitInvalidArgs
		}
		return &CLIError{ExitCode: code, Detail: apiErr.Detail}
	}

	switch {
	case errors.Is(err, osprint.ErrElevationRequired):
		hint := "Re-run with elevated privileges (or run 'openprinterd' for zero-admin portable mode)."
		switch runtime.GOOS {
		case "windows":
			hint = "Run PowerShell as Administrator and execute 'openprinterd install', OR run 'openprinterd' for zero-admin portable printing."
		case "linux":
			hint = "Run 'sudo openprinterd install' (or 'sudo usermod -aG lpadmin $USER'), OR run 'openprinterd' for zero-admin portable printing."
		case "darwin":
			hint = "Run with administrator privileges or add your user to '_lpadmin', OR run 'openprinterd' for zero-admin portable printing."
		}
		return &CLIError{
			ExitCode: ExitElevationRequired,
			Detail: webui.ErrorDetail{
				Code:    "elevation_required",
				Message: "Administrator or print-operator privileges are required for this OS operation.",
				Cause:   err.Error(),
				Hint:    hint,
			},
		}

	case errors.Is(err, security.ErrCertPinMismatch) || errors.Is(err, webui.ErrCertMismatch):
		return &CLIError{
			ExitCode: ExitCertMismatch,
			Detail: webui.ErrorDetail{
				Code:    "cert_pin_mismatch",
				Message: "IPPS TLS certificate fingerprint changed (hard-paused for security).",
				Cause:   err.Error(),
				Hint:    "Verify the printer's certificate on its front panel, then open 'openprinterd' and explicitly confirm Re-Trust & Resume.",
			},
		}

	case errors.Is(err, transport.ErrUnsupportedProprietaryPrinter):
		return &CLIError{
			ExitCode: ExitPrinterBlocked,
			Detail: webui.ErrorDetail{
				Code:    "unsupported_proprietary_printer",
				Message: "Printer uses a proprietary host-based protocol (GDI/CAPT/SPL) and is not supported.",
				Cause:   err.Error(),
				Hint:    "OpenPrinterDriver refuses to send raw bytes to proprietary GDI printers to prevent paper waste. Use a driverless IPP/AirPrint/Mopria or PCL printer.",
			},
		}

	case errors.Is(err, security.ErrBlockedAddr) || errors.Is(err, security.ErrBlockedPort) || errors.Is(err, security.ErrInvalidAddr):
		return &CLIError{
			ExitCode: ExitInvalidArgs,
			Detail: webui.ErrorDetail{
				Code:    "blocked_address",
				Message: "Target printer address or port is blocked by local-network SSRF policy.",
				Cause:   err.Error(),
				Hint:    "Use a private LAN printer IP (192.168.x.x / 10.x.x.x / 172.16.x.x) on a standard printing port (631, 443, 9100, 515).",
			},
		}

	case errors.Is(err, osprint.ErrSession0TrayForbidden):
		return &CLIError{
			ExitCode: ExitRuntimeError,
			Detail: webui.ErrorDetail{
				Code:    "session0_tray_forbidden",
				Message: "Interactive tray UI cannot run inside Windows Session 0 service.",
				Cause:   err.Error(),
				Hint:    "Run 'openprinterd service' for the headless Windows service, and 'openprinterd tray' inside an interactive desktop user session.",
			},
		}

	case errors.Is(err, osprint.ErrNotOwned):
		return &CLIError{
			ExitCode: ExitRuntimeError,
			Detail: webui.ErrorDetail{
				Code:    "queue_not_owned",
				Message: "Refused to modify an OS print queue not owned by OpenPrinterDriver.",
				Cause:   err.Error(),
				Hint:    "OpenPrinterDriver never alters pre-existing OS printers. Only queues tagged 'Managed by OpenPrinterDriver' can be removed.",
			},
		}

	case errors.Is(err, osprint.ErrCUPSUnavailable):
		return &CLIError{
			ExitCode: ExitRuntimeError,
			Detail: webui.ErrorDetail{
				Code:    "cups_unavailable",
				Message: "CUPS print service is not installed or not running.",
				Cause:   err.Error(),
				Hint:    "Start CUPS to manage OS queues, or use 'openprinterd print <slug> <file>' / 'openprinterd' for Direct Print without CUPS.",
			},
		}

	case errors.Is(err, webui.ErrNotFound):
		return &CLIError{
			ExitCode: ExitRuntimeError,
			Detail: webui.ErrorDetail{
				Code:    "not_found",
				Message: "Requested printer or print job was not found.",
				Cause:   err.Error(),
				Hint:    "Run 'openprinterd status' to list paired printer slugs and active jobs.",
			},
		}

	case errors.Is(err, webui.ErrBadRequest) || errors.Is(err, raster.ErrInvalidPageRange) || errors.Is(err, raster.ErrInvalidNUp):
		return &CLIError{
			ExitCode: ExitInvalidArgs,
			Detail: webui.ErrorDetail{
				Code:    "invalid_request",
				Message: "Request parameters are invalid.",
				Cause:   err.Error(),
				Hint:    "Check flag values and run with --help for valid options.",
			},
		}

	case isNetworkOrOfflineError(err):
		return &CLIError{
			ExitCode: ExitPrinterBlocked,
			Detail: webui.ErrorDetail{
				Code:    "printer_offline",
				Message: "Printer is offline, unreachable, or currently blocked.",
				Cause:   err.Error(),
				Hint:    "Check printer power and network connection, or run 'openprinterd status' to inspect live printer health.",
			},
		}

	default:
		return &CLIError{
			ExitCode: ExitRuntimeError,
			Detail: webui.ErrorDetail{
				Code:    "runtime_error",
				Message: "Operation failed.",
				Cause:   err.Error(),
				Hint:    "Run 'openprinterd diagnose' or 'openprinterd status' for more details.",
			},
		}
	}
}

func isNetworkOrOfflineError(err error) bool {
	if err == nil {
		return false
	}
	var netErr net.Error
	if errors.As(err, &netErr) {
		return true
	}
	msg := strings.ToLower(err.Error())
	return strings.Contains(msg, "connection refused") ||
		strings.Contains(msg, "no route to host") ||
		strings.Contains(msg, "network is unreachable") ||
		strings.Contains(msg, "printer is offline") ||
		strings.Contains(msg, "printer is blocked")
}

func writeCLIError(w io.Writer, asJSON bool, ce *CLIError) {
	if ce == nil {
		return
	}
	if asJSON {
		env := webui.ErrorEnvelope{Error: ce.Detail}
		enc := json.NewEncoder(w)
		enc.SetIndent("", "  ")
		_ = enc.Encode(env)
		return
	}
	fmt.Fprintf(w, "Error [%s]: %s\n", ce.Detail.Code, ce.Detail.Message)
	if ce.Detail.Cause != "" {
		fmt.Fprintf(w, "  Cause: %s\n", ce.Detail.Cause)
	}
	if ce.Detail.Hint != "" {
		fmt.Fprintf(w, "  Fix:   %s\n", ce.Detail.Hint)
	}
}

func writeJSONOut(w io.Writer, v any) {
	enc := json.NewEncoder(w)
	enc.SetIndent("", "  ")
	_ = enc.Encode(v)
}

// reorderFlags allows flags to appear either before or after positional arguments
// (e.g. `openprinterd print my-printer doc.png --color gray --json`).
func reorderFlags(args []string, valueFlags map[string]bool) []string {
	var flags, pos []string
	for i := 0; i < len(args); i++ {
		a := args[i]
		if a == "--" {
			pos = append(pos, args[i+1:]...)
			break
		}
		if strings.HasPrefix(a, "-") && len(a) > 1 {
			trimmed := strings.TrimLeft(a, "-")
			if strings.ContainsRune(trimmed, '=') {
				flags = append(flags, a)
				continue
			}
			flags = append(flags, a)
			if valueFlags[trimmed] && i+1 < len(args) {
				i++
				flags = append(flags, args[i])
			}
			continue
		}
		pos = append(pos, a)
	}
	return append(flags, pos...)
}

// --- Subcommand: discover ---

func cmdDiscover(ctx context.Context, args []string, stdout, stderr io.Writer) int {
	reordered := reorderFlags(args, map[string]bool{
		"timeout":   true,
		"state-dir": true,
		"ipc-addr":  true,
	})
	fs := flag.NewFlagSet("discover", flag.ContinueOnError)
	fs.SetOutput(io.Discard)

	var (
		asJSON   bool
		timeout  time.Duration
		subnet   bool
		stateDir string
		ipcAddr  string
		showHelp bool
	)
	fs.BoolVar(&asJSON, "json", false, "Output structured JSON")
	fs.DurationVar(&timeout, "timeout", 4*time.Second, "Discovery scan timeout")
	fs.BoolVar(&subnet, "subnet", false, "Include bounded /24 subnet fallback scan")
	fs.StringVar(&stateDir, "state-dir", "", "Private state directory")
	fs.StringVar(&ipcAddr, "ipc-addr", "", "Local OS-ACL IPC address")
	fs.BoolVar(&showHelp, "help", false, "Show command usage")
	fs.BoolVar(&showHelp, "h", false, "Show command usage")

	if err := fs.Parse(reordered); err != nil {
		ce := newInvalidArgsError(err.Error(), "Run 'openprinterd discover --help' for usage.")
		writeCLIError(stderr, asJSON, ce)
		return ce.ExitCode
	}
	if showHelp {
		fmt.Fprintln(stdout, "Usage: openprinterd discover [--timeout 4s] [--subnet] [--json]")
		return ExitOK
	}
	if timeout <= 0 || timeout > 60*time.Second {
		ce := newInvalidArgsError("timeout must be between 1ms and 60s", "Pass e.g. '--timeout 4s'.")
		writeCLIError(stderr, asJSON, ce)
		return ce.ExitCode
	}

	resolvedDir, err := ResolveStateDir(stateDir, false)
	if err != nil {
		ce := classifyError(err)
		writeCLIError(stderr, asJSON, ce)
		return ce.ExitCode
	}

	var res *webui.DiscoverResponse
	if !subnet {
		if client, _, ok := probeRunningDaemon(ctx, resolvedDir, ipcAddr); ok {
			defer client.Close()
			dCtx, cancel := context.WithTimeout(ctx, timeout+2*time.Second)
			r, derr := client.DiscoverPrinters(dCtx)
			cancel()
			if derr == nil {
				res = r
			}
		}
	}

	if res == nil {
		store := identity.NewStore(filepath.Join(resolvedDir, PrintersFileName))
		_ = store.Load()
		mgr := discovery.NewManager()
		opts := discovery.DefaultDiscoverOptions()
		opts.Timeout = timeout
		opts.EnableSubnetFallback = subnet
		obs, derr := mgr.Discover(ctx, opts)
		var warnings []string
		if derr != nil {
			warnings = append(warnings, derr.Error())
		}
		res = &webui.DiscoverResponse{
			Candidates: observationsToDiscovered(obs, store),
			Warnings:   warnings,
			ScannedAt:  time.Now().UTC(),
		}
	}

	if asJSON {
		writeJSONOut(stdout, res)
		return ExitOK
	}

	if len(res.Candidates) == 0 {
		fmt.Fprintln(stdout, "No printers discovered on the local network.")
		fmt.Fprintln(stdout, "Tip: Ensure your printer is powered on and on the same subnet, or run 'openprinterd --mock-printer' to test without hardware.")
		return ExitOK
	}

	tw := tabwriter.NewWriter(stdout, 0, 0, 2, ' ', 0)
	fmt.Fprintln(tw, "NAME\tTIER\tPROTOCOLS\tENDPOINT\tSTATUS")
	for _, c := range res.Candidates {
		epStr := "-"
		if len(c.Endpoints) > 0 {
			epStr = c.Endpoints[0].URI()
		}
		st := "Available"
		if c.AlreadyPaired {
			st = "Paired (" + c.PairedID + ")"
		} else if c.Tier == 5 {
			st = "Unsupported (GDI)"
		}
		fmt.Fprintf(tw, "%s\tTier %d\t%s\t%s\t%s\n",
			security.StripControlAndBidi(c.DisplayName, 40),
			c.Tier,
			strings.Join(c.Protocols, ","),
			epStr,
			st,
		)
	}
	_ = tw.Flush()
	for _, w := range res.Warnings {
		fmt.Fprintf(stdout, "Warning: %s\n", w)
	}
	return ExitOK
}

// --- Subcommand: status ---

type statusOutput struct {
	DaemonRunning bool                `json:"daemon_running"`
	IPCAddr       string              `json:"ipc_addr,omitempty"`
	Daemon        webui.DaemonHealth  `json:"daemon"`
	Printers      []webui.PrinterView `json:"printers"`
	Jobs          []webui.JobView     `json:"jobs"`
}

func cmdStatus(ctx context.Context, args []string, stdout, stderr io.Writer) int {
	reordered := reorderFlags(args, map[string]bool{
		"state-dir": true,
		"ipc-addr":  true,
	})
	fs := flag.NewFlagSet("status", flag.ContinueOnError)
	fs.SetOutput(io.Discard)

	var (
		asJSON   bool
		stateDir string
		ipcAddr  string
		showHelp bool
	)
	fs.BoolVar(&asJSON, "json", false, "Output structured JSON")
	fs.StringVar(&stateDir, "state-dir", "", "Private state directory")
	fs.StringVar(&ipcAddr, "ipc-addr", "", "Local OS-ACL IPC address")
	fs.BoolVar(&showHelp, "help", false, "Show command usage")
	fs.BoolVar(&showHelp, "h", false, "Show command usage")

	if err := fs.Parse(reordered); err != nil {
		ce := newInvalidArgsError(err.Error(), "Run 'openprinterd status --help' for usage.")
		writeCLIError(stderr, asJSON, ce)
		return ce.ExitCode
	}
	if showHelp {
		fmt.Fprintln(stdout, "Usage: openprinterd status [--json] [--state-dir <dir>] [--ipc-addr <addr>]")
		return ExitOK
	}

	resolvedDir, err := ResolveStateDir(stateDir, false)
	if err != nil {
		ce := classifyError(err)
		writeCLIError(stderr, asJSON, ce)
		return ce.ExitCode
	}

	out := statusOutput{
		Printers: []webui.PrinterView{},
		Jobs:     []webui.JobView{},
	}

	if client, health, ok := probeRunningDaemon(ctx, resolvedDir, ipcAddr); ok {
		defer client.Close()
		out.DaemonRunning = true
		out.IPCAddr = client.Addr()
		out.Daemon = health
		if ps, err := client.ListPrinters(ctx); err == nil && ps != nil {
			out.Printers = ps
		}
		if js, err := client.ListJobs(ctx); err == nil && js != nil {
			out.Jobs = js
		}
	} else {
		out.Daemon = webui.DaemonHealth{
			Status:    "stopped",
			Version:   AppVersion,
			CheckedAt: time.Now().UTC(),
		}
		store := identity.NewStore(filepath.Join(resolvedDir, PrintersFileName))
		if err := store.Load(); err == nil {
			for _, rec := range store.ListPaired() {
				eps := rec.RankedEndpoints()
				var activeEP *identity.Endpoint
				if len(eps) > 0 {
					ep := eps[0]
					activeEP = &ep
				}
				tier, label, _ := classifyPrinterTier(rec.Capabilities, eps)
				out.Printers = append(out.Printers, webui.PrinterView{
					ID:             rec.ID,
					DisplayName:    rec.DisplayName,
					Paired:         true,
					OSQueueName:    rec.OSQueueName,
					OSQueueActive:  rec.OSQueueName != "",
					Identity:       rec.Identity,
					ActiveEndpoint: activeEP,
					Endpoints:      eps,
					Capabilities:   rec.Capabilities,
					Quirks:         rec.Quirks,
					PinnedSPKI:     rec.PinnedSPKI,
					Tier:           tier,
					TierLabel:      label,
					Health: webui.HealthView{
						State:   webui.StateOffline,
						Summary: "Daemon stopped — start 'openprinterd' for live health",
					},
				})
			}
			out.Daemon.PairedCount = len(out.Printers)
		}
	}

	if asJSON {
		writeJSONOut(stdout, out)
		return ExitOK
	}

	if out.DaemonRunning {
		webState := "disabled"
		if out.Daemon.UIPort > 0 {
			webState = fmt.Sprintf("http://127.0.0.1:%d", out.Daemon.UIPort)
		}
		fmt.Fprintf(stdout, "Daemon: RUNNING (v%s) | IPP: 127.0.0.1:%d | Web UI: %s | IPC: %s\n",
			out.Daemon.Version, out.Daemon.IPPPort, webState, out.IPCAddr)
	} else {
		fmt.Fprintln(stdout, "Daemon: STOPPED (start with 'openprinterd' or 'openprinterd run --headless')")
	}

	if len(out.Printers) == 0 {
		fmt.Fprintln(stdout, "\nPaired Printers: (none)")
	} else {
		fmt.Fprintf(stdout, "\nPaired Printers (%d):\n", len(out.Printers))
		tw := tabwriter.NewWriter(stdout, 0, 0, 2, ' ', 0)
		fmt.Fprintln(tw, "SLUG\tNAME\tHEALTH\tENDPOINT\tOS QUEUE")
		for _, p := range out.Printers {
			ep := "-"
			if p.ActiveEndpoint != nil {
				ep = p.ActiveEndpoint.URI()
			}
			q := "-"
			if p.OSQueueName != "" {
				q = p.OSQueueName
			}
			fmt.Fprintf(tw, "%s\t%s\t%s\t%s\t%s\n", p.ID, p.DisplayName, strings.ToUpper(string(p.Health.State)), ep, q)
		}
		_ = tw.Flush()
	}

	activeJobs := 0
	for _, j := range out.Jobs {
		if j.State != "completed" && j.State != "canceled" && j.State != "failed" {
			activeJobs++
		}
	}
	fmt.Fprintf(stdout, "\nJobs: %d total (%d active)\n", len(out.Jobs), activeJobs)
	return ExitOK
}

// --- Subcommand: diagnose ---

func cmdDiagnose(ctx context.Context, args []string, stdout, stderr io.Writer) int {
	reordered := reorderFlags(args, map[string]bool{
		"bundle":    true,
		"state-dir": true,
		"ipc-addr":  true,
	})
	fs := flag.NewFlagSet("diagnose", flag.ContinueOnError)
	fs.SetOutput(io.Discard)

	var (
		asJSON     bool
		bundlePath string
		stateDir   string
		ipcAddr    string
		showHelp   bool
	)
	fs.BoolVar(&asJSON, "json", false, "Output structured JSON")
	fs.StringVar(&bundlePath, "bundle", "", "Export redacted diagnostic bundle JSON to file")
	fs.StringVar(&stateDir, "state-dir", "", "Private state directory")
	fs.StringVar(&ipcAddr, "ipc-addr", "", "Local OS-ACL IPC address")
	fs.BoolVar(&showHelp, "help", false, "Show command usage")
	fs.BoolVar(&showHelp, "h", false, "Show command usage")

	if err := fs.Parse(reordered); err != nil {
		ce := newInvalidArgsError(err.Error(), "Run 'openprinterd diagnose --help' for usage.")
		writeCLIError(stderr, asJSON, ce)
		return ce.ExitCode
	}
	if showHelp {
		fmt.Fprintln(stdout, "Usage: openprinterd diagnose [--json] [--bundle <path.json>]")
		return ExitOK
	}

	resolvedDir, err := ResolveStateDir(stateDir, false)
	if err != nil {
		ce := classifyError(err)
		writeCLIError(stderr, asJSON, ce)
		return ce.ExitCode
	}

	var (
		rep      *osprint.DiagnosticReport
		printers []webui.PrinterView
	)
	if client, _, ok := probeRunningDaemon(ctx, resolvedDir, ipcAddr); ok {
		defer client.Close()
		rep, err = client.DiagnoseOS(ctx)
		if err == nil {
			printers, _ = client.ListPrinters(ctx)
		}
	}
	if rep == nil {
		qMgr, qErr := osprint.NewQueueManager(osprint.Options{
			StateDir: resolvedDir,
			DryRun:   true,
		})
		if qErr != nil {
			ce := classifyError(qErr)
			writeCLIError(stderr, asJSON, ce)
			return ce.ExitCode
		}
		rep, err = qMgr.Diagnose(ctx)
		if err != nil {
			ce := classifyError(err)
			writeCLIError(stderr, asJSON, ce)
			return ce.ExitCode
		}
	}

	resp := webui.DiagnosticsResponse{
		Report:         rep,
		PairedPrinters: printers,
	}

	if strings.TrimSpace(bundlePath) != "" {
		cleanPath := filepath.Clean(bundlePath)
		data, mErr := json.MarshalIndent(map[string]any{
			"schema_version": 1,
			"app_version":    AppVersion,
			"generated_at":   time.Now().UTC(),
			"diagnostics":    resp,
		}, "", "  ")
		if mErr != nil {
			ce := classifyError(mErr)
			writeCLIError(stderr, asJSON, ce)
			return ce.ExitCode
		}
		data = append(data, '\n')
		if wErr := security.WritePrivateFileAtomic(cleanPath, data); wErr != nil {
			ce := classifyError(wErr)
			writeCLIError(stderr, asJSON, ce)
			return ce.ExitCode
		}
		if !asJSON {
			fmt.Fprintf(stdout, "Wrote redacted diagnostic bundle to %s\n", cleanPath)
		}
	}

	if asJSON {
		writeJSONOut(stdout, resp)
		return ExitOK
	}

	fmt.Fprintf(stdout, "OS Print Diagnostics (%s/%s | Admin: %v | CUPS: %v | RequireIPPS: %v | WPP: %v)\n",
		rep.Platform.OS, rep.Platform.Arch, rep.Platform.HasAdmin, rep.Platform.CUPSRunning, rep.Platform.RequireIPPS, rep.Platform.WPPActive)
	if len(rep.Queues) == 0 {
		fmt.Fprintln(stdout, "  No OS print queues detected.")
	} else {
		tw := tabwriter.NewWriter(stdout, 0, 0, 2, ' ', 0)
		fmt.Fprintln(tw, "QUEUE\tDRIVER\tPORT\tFLAGS\tRECOMMENDATION")
		for _, q := range rep.Queues {
			var flags []string
			if q.IsOwned {
				flags = append(flags, "OPD-OWNED")
			}
			if q.IsWSD {
				flags = append(flags, "BRITTLE-WSD")
			}
			flagStr := strings.Join(flags, ",")
			if flagStr == "" {
				flagStr = "existing"
			}
			fmt.Fprintf(tw, "%s\t%s\t%s\t%s\t%s\n", q.Name, q.Driver, q.Port, flagStr, q.Recommendation)
		}
		_ = tw.Flush()
	}
	for _, w := range rep.Warnings {
		fmt.Fprintf(stdout, "Warning: %s\n", w)
	}
	return ExitOK
}

// --- Subcommands: install-queue / uninstall-queue ---

func cmdInstallQueue(ctx context.Context, args []string, stdout, stderr io.Writer) int {
	reordered := reorderFlags(args, map[string]bool{
		"name":      true,
		"ipp-port":  true,
		"state-dir": true,
		"ipc-addr":  true,
	})
	fs := flag.NewFlagSet("install-queue", flag.ContinueOnError)
	fs.SetOutput(io.Discard)

	var (
		displayName string
		dryRun      bool
		asJSON      bool
		ippPort     int
		stateDir    string
		ipcAddr     string
		showHelp    bool
	)
	fs.StringVar(&displayName, "name", "", "Optional OS print queue display name")
	fs.BoolVar(&dryRun, "dry-run", false, "Preview queue installation without modifying the OS")
	fs.BoolVar(&asJSON, "json", false, "Output structured JSON")
	fs.IntVar(&ippPort, "ipp-port", DefaultIPPPort, "Loopback IPP Everywhere port")
	fs.StringVar(&stateDir, "state-dir", "", "Private state directory")
	fs.StringVar(&ipcAddr, "ipc-addr", "", "Local OS-ACL IPC address")
	fs.BoolVar(&showHelp, "help", false, "Show command usage")
	fs.BoolVar(&showHelp, "h", false, "Show command usage")

	if err := fs.Parse(reordered); err != nil {
		ce := newInvalidArgsError(err.Error(), "Usage: openprinterd install-queue <slug> [--name <display>] [--dry-run] [--json]")
		writeCLIError(stderr, asJSON, ce)
		return ce.ExitCode
	}
	if showHelp {
		fmt.Fprintln(stdout, "Usage: openprinterd install-queue <slug> [--name <display>] [--dry-run] [--json]")
		return ExitOK
	}
	if fs.NArg() != 1 {
		ce := newInvalidArgsError("missing required printer <slug>", "Usage: openprinterd install-queue <slug> [--name <display>] [--dry-run]")
		writeCLIError(stderr, asJSON, ce)
		return ce.ExitCode
	}
	slug := strings.TrimSpace(fs.Arg(0))
	if err := security.ValidatePrinterSlug(slug); err != nil {
		ce := newInvalidArgsError(err.Error(), "Run 'openprinterd status' to view valid printer slugs.")
		writeCLIError(stderr, asJSON, ce)
		return ce.ExitCode
	}
	if displayName != "" {
		if err := security.ValidateQueueName(displayName); err != nil {
			ce := newInvalidArgsError(err.Error(), "Use 1..64 ASCII letters, digits, spaces, dots, underscores, or hyphens.")
			writeCLIError(stderr, asJSON, ce)
			return ce.ExitCode
		}
	}

	resolvedDir, err := ResolveStateDir(stateDir, !dryRun)
	if err != nil {
		ce := classifyError(err)
		writeCLIError(stderr, asJSON, ce)
		return ce.ExitCode
	}

	if !dryRun {
		if client, _, ok := probeRunningDaemon(ctx, resolvedDir, ipcAddr); ok {
			defer client.Close()
			_, res, err := client.InstallOSQueue(ctx, slug, displayName)
			if err != nil {
				ce := classifyError(err)
				writeCLIError(stderr, asJSON, ce)
				return ce.ExitCode
			}
			return writeActionResult(stdout, asJSON, "Install OS Queue", res)
		}
	}

	store := identity.NewStore(filepath.Join(resolvedDir, PrintersFileName))
	if err := store.Load(); err != nil {
		ce := classifyError(err)
		writeCLIError(stderr, asJSON, ce)
		return ce.ExitCode
	}
	rec, ok := store.Get(slug)
	if !ok {
		if dryRun {
			rec = identity.PrinterRecord{ID: slug, DisplayName: slug}
		} else {
			ce := classifyError(webui.ErrNotFound)
			writeCLIError(stderr, asJSON, ce)
			return ce.ExitCode
		}
	}

	spec, err := buildOSQueueSpec(rec, displayName, ippPort)
	if err != nil {
		ce := newInvalidArgsError(err.Error(), "Check printer slug and --name.")
		writeCLIError(stderr, asJSON, ce)
		return ce.ExitCode
	}
	qMgr, err := osprint.NewQueueManager(osprint.Options{StateDir: resolvedDir, DryRun: dryRun})
	if err != nil {
		ce := classifyError(err)
		writeCLIError(stderr, asJSON, ce)
		return ce.ExitCode
	}
	res, err := qMgr.InstallQueue(ctx, spec)
	if err != nil {
		ce := classifyError(err)
		writeCLIError(stderr, asJSON, ce)
		return ce.ExitCode
	}
	if !dryRun && ok {
		rec.OSQueueName = spec.QueueName
		rec.UpdatedAt = time.Now().UTC()
		_ = store.Upsert(rec)
	}
	return writeActionResult(stdout, asJSON, "Install OS Queue", res)
}

func cmdUninstallQueue(ctx context.Context, args []string, stdout, stderr io.Writer) int {
	reordered := reorderFlags(args, map[string]bool{
		"state-dir": true,
		"ipc-addr":  true,
	})
	fs := flag.NewFlagSet("uninstall-queue", flag.ContinueOnError)
	fs.SetOutput(io.Discard)

	var (
		dryRun   bool
		asJSON   bool
		stateDir string
		ipcAddr  string
		showHelp bool
	)
	fs.BoolVar(&dryRun, "dry-run", false, "Preview queue removal without modifying the OS")
	fs.BoolVar(&asJSON, "json", false, "Output structured JSON")
	fs.StringVar(&stateDir, "state-dir", "", "Private state directory")
	fs.StringVar(&ipcAddr, "ipc-addr", "", "Local OS-ACL IPC address")
	fs.BoolVar(&showHelp, "help", false, "Show command usage")
	fs.BoolVar(&showHelp, "h", false, "Show command usage")

	if err := fs.Parse(reordered); err != nil {
		ce := newInvalidArgsError(err.Error(), "Usage: openprinterd uninstall-queue <slug> [--dry-run] [--json]")
		writeCLIError(stderr, asJSON, ce)
		return ce.ExitCode
	}
	if showHelp {
		fmt.Fprintln(stdout, "Usage: openprinterd uninstall-queue <slug> [--dry-run] [--json]")
		return ExitOK
	}
	if fs.NArg() != 1 {
		ce := newInvalidArgsError("missing required printer <slug>", "Usage: openprinterd uninstall-queue <slug> [--dry-run]")
		writeCLIError(stderr, asJSON, ce)
		return ce.ExitCode
	}
	slug := strings.TrimSpace(fs.Arg(0))
	if err := security.ValidatePrinterSlug(slug); err != nil {
		ce := newInvalidArgsError(err.Error(), "Run 'openprinterd status' to view valid printer slugs.")
		writeCLIError(stderr, asJSON, ce)
		return ce.ExitCode
	}

	resolvedDir, err := ResolveStateDir(stateDir, false)
	if err != nil {
		ce := classifyError(err)
		writeCLIError(stderr, asJSON, ce)
		return ce.ExitCode
	}

	if !dryRun {
		if client, _, ok := probeRunningDaemon(ctx, resolvedDir, ipcAddr); ok {
			defer client.Close()
			_, res, err := client.UninstallOSQueue(ctx, slug)
			if err != nil {
				ce := classifyError(err)
				writeCLIError(stderr, asJSON, ce)
				return ce.ExitCode
			}
			return writeActionResult(stdout, asJSON, "Uninstall OS Queue", res)
		}
	}

	qMgr, err := osprint.NewQueueManager(osprint.Options{StateDir: resolvedDir, DryRun: dryRun})
	if err != nil {
		ce := classifyError(err)
		writeCLIError(stderr, asJSON, ce)
		return ce.ExitCode
	}
	store := identity.NewStore(filepath.Join(resolvedDir, PrintersFileName))
	_ = store.Load()
	rec, hasRec := store.Get(slug)
	qName := rec.OSQueueName
	if qName == "" {
		if owned, err := qMgr.ListOwnedQueues(); err == nil {
			for _, oq := range owned {
				if oq.PrinterID == slug {
					qName = oq.QueueName
					break
				}
			}
		}
	}
	if qName == "" {
		ce := classifyError(fmt.Errorf("%w: no OpenPrinterDriver-owned OS queue found for %q", webui.ErrNotFound, slug))
		writeCLIError(stderr, asJSON, ce)
		return ce.ExitCode
	}

	res, err := qMgr.UninstallQueue(ctx, qName)
	if err != nil {
		ce := classifyError(err)
		writeCLIError(stderr, asJSON, ce)
		return ce.ExitCode
	}
	if !dryRun && hasRec {
		rec.OSQueueName = ""
		rec.UpdatedAt = time.Now().UTC()
		_ = store.Upsert(rec)
	}
	return writeActionResult(stdout, asJSON, "Uninstall OS Queue", res)
}

// --- Subcommand: test-page ---

func cmdTestPage(ctx context.Context, args []string, stdout, stderr io.Writer) int {
	reordered := reorderFlags(args, map[string]bool{
		"state-dir": true,
		"ipc-addr":  true,
	})
	fs := flag.NewFlagSet("test-page", flag.ContinueOnError)
	fs.SetOutput(io.Discard)

	var (
		asJSON   bool
		stateDir string
		ipcAddr  string
		showHelp bool
	)
	fs.BoolVar(&asJSON, "json", false, "Output structured JSON")
	fs.StringVar(&stateDir, "state-dir", "", "Private state directory")
	fs.StringVar(&ipcAddr, "ipc-addr", "", "Local OS-ACL IPC address")
	fs.BoolVar(&showHelp, "help", false, "Show command usage")
	fs.BoolVar(&showHelp, "h", false, "Show command usage")

	if err := fs.Parse(reordered); err != nil {
		ce := newInvalidArgsError(err.Error(), "Usage: openprinterd test-page <slug> [--json]")
		writeCLIError(stderr, asJSON, ce)
		return ce.ExitCode
	}
	if showHelp {
		fmt.Fprintln(stdout, "Usage: openprinterd test-page <slug> [--json]")
		return ExitOK
	}
	if fs.NArg() != 1 {
		ce := newInvalidArgsError("missing required printer <slug>", "Usage: openprinterd test-page <slug> [--json]")
		writeCLIError(stderr, asJSON, ce)
		return ce.ExitCode
	}
	slug := strings.TrimSpace(fs.Arg(0))
	if err := security.ValidatePrinterSlug(slug); err != nil {
		ce := newInvalidArgsError(err.Error(), "Run 'openprinterd status' to list paired printer slugs.")
		writeCLIError(stderr, asJSON, ce)
		return ce.ExitCode
	}

	resolvedDir, err := ResolveStateDir(stateDir, false)
	if err != nil {
		ce := classifyError(err)
		writeCLIError(stderr, asJSON, ce)
		return ce.ExitCode
	}

	// Prefer submitting through the running daemon over OS-ACL IPC.
	if client, _, ok := probeRunningDaemon(ctx, resolvedDir, ipcAddr); ok {
		defer client.Close()
		job, err := client.PrintTestPage(ctx, slug)
		if err != nil {
			ce := classifyError(err)
			writeCLIError(stderr, asJSON, ce)
			return ce.ExitCode
		}
		if asJSON {
			writeJSONOut(stdout, job)
		} else {
			fmt.Fprintf(stdout, "Submitted test page to %s (job %s, state: %s)\n", job.PrinterName, job.ID, job.State)
		}
		return ExitOK
	}

	// Direct one-shot fallback when daemon is stopped.
	store := identity.NewStore(filepath.Join(resolvedDir, PrintersFileName))
	if err := store.Load(); err != nil {
		ce := classifyError(err)
		writeCLIError(stderr, asJSON, ce)
		return ce.ExitCode
	}
	rec, ok := store.Get(slug)
	if !ok || !rec.Paired {
		ce := classifyError(webui.ErrNotFound)
		writeCLIError(stderr, asJSON, ce)
		return ce.ExitCode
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
	opts := raster.JobOptions{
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
	var pwgBuf bytes.Buffer
	if err := raster.EncodePWG(&pwgBuf, []raster.PageCanvas{page}, opts); err != nil {
		ce := classifyError(err)
		writeCLIError(stderr, asJSON, ce)
		return ce.ExitCode
	}

	res, err := sendDirectOneShot(ctx, rec, "OpenPrinterDriver Test Page", raster.FormatPWGRaster, opts, &pwgBuf)
	if err != nil {
		ce := classifyError(err)
		writeCLIError(stderr, asJSON, ce)
		return ce.ExitCode
	}

	jobView := webui.JobView{
		ID:           fmt.Sprintf("direct-%d", res.RemoteJobID),
		PrinterID:    rec.ID,
		PrinterName:  rec.DisplayName,
		DocumentName: "OpenPrinterDriver Test Page",
		State:        "completed",
		PagesTotal:   1,
		PagesDone:    1,
		ProgressPct:  100,
		CreatedAt:    time.Now().UTC(),
		UpdatedAt:    time.Now().UTC(),
	}
	if asJSON {
		writeJSONOut(stdout, jobView)
	} else {
		fmt.Fprintf(stdout, "Sent test page directly to %s (%d bytes via %s)\n", rec.DisplayName, res.BytesSent, res.Transport)
	}
	return ExitOK
}

// --- Subcommand: print ---

func cmdPrint(ctx context.Context, args []string, stdout, stderr io.Writer) int {
	reordered := reorderFlags(args, map[string]bool{
		"color":     true,
		"duplex":    true,
		"nup":       true,
		"pages":     true,
		"copies":    true,
		"media":     true,
		"quality":   true,
		"state-dir": true,
		"ipc-addr":  true,
	})
	fs := flag.NewFlagSet("print", flag.ContinueOnError)
	fs.SetOutput(io.Discard)

	var (
		colorStr   string
		duplexStr  string
		nup        int
		nupBorder  bool
		pages      string
		copies     int
		collate    bool
		media      string
		qualityStr string
		dryRun     bool
		asJSON     bool
		stateDir   string
		ipcAddr    string
		showHelp   bool
	)
	fs.StringVar(&colorStr, "color", "auto", "Color mode: auto|color|gray|bw-text|bw-photo|bw-bayer")
	fs.StringVar(&duplexStr, "duplex", "off", "Duplex mode: off|long|short|manual")
	fs.IntVar(&nup, "nup", 1, "Pages per sheet: 1|2|4|6|9|16")
	fs.BoolVar(&nupBorder, "nup-border", false, "Draw subtle cell borders on N-up sheets")
	fs.StringVar(&pages, "pages", "", "Page range selection (e.g. 1-3,5)")
	fs.IntVar(&copies, "copies", 1, "Number of copies (1..99)")
	fs.BoolVar(&collate, "collate", false, "Collate multi-copy output")
	fs.StringVar(&media, "media", "na_letter_8.5x11in", "Media size (Letter, A4, Legal, A5, 4x6, or PWG keyword)")
	fs.StringVar(&qualityStr, "quality", "normal", "Print quality: draft|normal|high")
	fs.BoolVar(&dryRun, "dry-run", false, "Validate options and print job plan without sending to printer")
	fs.BoolVar(&asJSON, "json", false, "Output structured JSON")
	fs.StringVar(&stateDir, "state-dir", "", "Private state directory")
	fs.StringVar(&ipcAddr, "ipc-addr", "", "Local OS-ACL IPC address")
	fs.BoolVar(&showHelp, "help", false, "Show command usage")
	fs.BoolVar(&showHelp, "h", false, "Show command usage")

	if err := fs.Parse(reordered); err != nil {
		ce := newInvalidArgsError(err.Error(), "Run 'openprinterd print --help' for usage.")
		writeCLIError(stderr, asJSON, ce)
		return ce.ExitCode
	}
	if showHelp {
		fmt.Fprintln(stdout, "Usage: openprinterd print <slug> <file> [--color auto|color|gray|bw-text|bw-photo|bw-bayer] [--duplex off|long|short|manual] [--nup 1|2|4|6|9|16] [--nup-border] [--pages 1-3] [--copies 1] [--collate] [--media na_letter_8.5x11in] [--quality draft|normal|high] [--dry-run] [--json]")
		return ExitOK
	}
	if fs.NArg() != 2 {
		ce := newInvalidArgsError("expected <slug> and <file> arguments", "Usage: openprinterd print <slug> <file> [flags]")
		writeCLIError(stderr, asJSON, ce)
		return ce.ExitCode
	}

	slug := strings.TrimSpace(fs.Arg(0))
	filePath := strings.TrimSpace(fs.Arg(1))
	if err := security.ValidatePrinterSlug(slug); err != nil {
		ce := newInvalidArgsError(err.Error(), "Run 'openprinterd status' to list paired printer slugs.")
		writeCLIError(stderr, asJSON, ce)
		return ce.ExitCode
	}

	colorMode, ditherMode, err := parseCLIColor(colorStr)
	if err != nil {
		ce := newInvalidArgsError(err.Error(), "Allowed --color values: auto, color, gray, bw-text, bw-photo, bw-bayer.")
		writeCLIError(stderr, asJSON, ce)
		return ce.ExitCode
	}
	duplexMode, err := parseCLIDuplex(duplexStr)
	if err != nil {
		ce := newInvalidArgsError(err.Error(), "Allowed --duplex values: off, long, short, manual.")
		writeCLIError(stderr, asJSON, ce)
		return ce.ExitCode
	}
	switch nup {
	case 1, 2, 4, 6, 9, 16:
	default:
		ce := newInvalidArgsError(fmt.Sprintf("unsupported --nup %d", nup), "Allowed --nup values: 1, 2, 4, 6, 9, 16.")
		writeCLIError(stderr, asJSON, ce)
		return ce.ExitCode
	}
	if copies < 1 || copies > 99 {
		ce := newInvalidArgsError(fmt.Sprintf("invalid --copies %d", copies), "Copies must be between 1 and 99.")
		writeCLIError(stderr, asJSON, ce)
		return ce.ExitCode
	}
	quality, err := parseCLIQuality(qualityStr)
	if err != nil {
		ce := newInvalidArgsError(err.Error(), "Allowed --quality values: draft, normal, high.")
		writeCLIError(stderr, asJSON, ce)
		return ce.ExitCode
	}
	if strings.TrimSpace(pages) != "" {
		if _, err := raster.ParsePageRanges(pages, raster.MaxPagesPerJob); err != nil {
			ce := newInvalidArgsError(err.Error(), "Use valid 1-based page ranges such as '1-3,5'.")
			writeCLIError(stderr, asJSON, ce)
			return ce.ExitCode
		}
	}

	info, err := os.Stat(filePath)
	if err != nil {
		ce := classifyError(err)
		writeCLIError(stderr, asJSON, ce)
		return ce.ExitCode
	}
	if info.IsDir() {
		ce := newInvalidArgsError("file path points to a directory", "Pass a printable file (PNG, JPEG, PWG Raster, URF, PDF, or plain text).")
		writeCLIError(stderr, asJSON, ce)
		return ce.ExitCode
	}
	if info.Size() > webui.MaxUploadBytes {
		ce := &CLIError{
			ExitCode: ExitInvalidArgs,
			Detail: webui.ErrorDetail{
				Code:    "file_too_large",
				Message: "Input file exceeds the 256 MiB safety cap.",
				Cause:   fmt.Sprintf("%s is %d bytes (max %d).", filepath.Base(filePath), info.Size(), webui.MaxUploadBytes),
				Hint:    "Split the document into smaller files or select page ranges.",
			},
		}
		writeCLIError(stderr, asJSON, ce)
		return ce.ExitCode
	}

	spec := raster.LookupMedia(media)
	printOpts := webui.PrintOptions{
		ColorMode:   colorMode,
		DitherMode:  ditherMode,
		Duplex:      duplexMode,
		NUp:         nup,
		NUpBorder:   nupBorder,
		NUpOrder:    raster.OrderLRTD,
		ScaleMode:   raster.ScaleFit,
		Orientation: raster.OrientationAuto,
		PageRanges:  strings.TrimSpace(pages),
		Copies:      copies,
		Collate:     collate,
		Media:       spec.PWGName,
		Quality:     quality,
	}
	req := webui.SubmitPrintRequest{
		PrinterID:    slug,
		DocumentName: filepath.Base(filePath),
		ContentType:  raster.DetectFormat(filePath, nil),
		Size:         info.Size(),
		Options:      printOpts,
	}

	if dryRun {
		plan := map[string]any{
			"dry_run": true,
			"request": req,
		}
		if asJSON {
			writeJSONOut(stdout, plan)
		} else {
			fmt.Fprintf(stdout, "Dry-run print plan:\n  Printer : %s\n  File    : %s (%d bytes)\n  Color   : %s (%s)\n  Duplex  : %s\n  N-Up    : %d (border=%v)\n  Copies  : %d (collate=%v)\n  Media   : %s\n  Quality : %s\n",
				slug, req.DocumentName, req.Size, printOpts.ColorMode, printOpts.DitherMode,
				printOpts.Duplex, printOpts.NUp, printOpts.NUpBorder, printOpts.Copies, printOpts.Collate, printOpts.Media, qualityStr)
		}
		return ExitOK
	}

	f, err := os.Open(filePath)
	if err != nil {
		ce := classifyError(err)
		writeCLIError(stderr, asJSON, ce)
		return ce.ExitCode
	}
	defer f.Close()

	resolvedDir, err := ResolveStateDir(stateDir, false)
	if err != nil {
		ce := classifyError(err)
		writeCLIError(stderr, asJSON, ce)
		return ce.ExitCode
	}

	// Prefer submitting to the running daemon over OS-ACL IPC.
	if client, _, ok := probeRunningDaemon(ctx, resolvedDir, ipcAddr); ok {
		defer client.Close()
		job, err := client.SubmitPrintJob(ctx, req, f)
		if err != nil {
			ce := classifyError(err)
			writeCLIError(stderr, asJSON, ce)
			return ce.ExitCode
		}
		if asJSON {
			writeJSONOut(stdout, job)
		} else {
			fmt.Fprintf(stdout, "Submitted %q to %s (job %s, state: %s)\n", job.DocumentName, job.PrinterName, job.ID, job.State)
		}
		return ExitOK
	}

	// Direct one-shot fallback when daemon is stopped.
	store := identity.NewStore(filepath.Join(resolvedDir, PrintersFileName))
	if err := store.Load(); err != nil {
		ce := classifyError(err)
		writeCLIError(stderr, asJSON, ce)
		return ce.ExitCode
	}
	rec, ok := store.Get(slug)
	if !ok || !rec.Paired {
		ce := classifyError(webui.ErrNotFound)
		writeCLIError(stderr, asJSON, ce)
		return ce.ExitCode
	}

	res, err := sendDirectOneShot(ctx, rec, req.DocumentName, req.ContentType, printOpts.ToRasterJobOptions(), f)
	if err != nil {
		ce := classifyError(err)
		writeCLIError(stderr, asJSON, ce)
		return ce.ExitCode
	}

	jobView := webui.JobView{
		ID:           fmt.Sprintf("direct-%d", res.RemoteJobID),
		PrinterID:    rec.ID,
		PrinterName:  rec.DisplayName,
		DocumentName: req.DocumentName,
		State:        "completed",
		ColorMode:    string(printOpts.ColorMode),
		Duplex:       string(printOpts.Duplex),
		NUp:          printOpts.NUp,
		Copies:       printOpts.Copies,
		Media:        printOpts.Media,
		ProgressPct:  100,
		CreatedAt:    time.Now().UTC(),
		UpdatedAt:    time.Now().UTC(),
	}
	if asJSON {
		writeJSONOut(stdout, jobView)
	} else {
		fmt.Fprintf(stdout, "Printed %q directly to %s (%d bytes via %s)\n", req.DocumentName, rec.DisplayName, res.BytesSent, res.Transport)
	}
	return ExitOK
}

// --- Subcommand: version ---

func cmdVersion(args []string, stdout, stderr io.Writer) int {
	fs := flag.NewFlagSet("version", flag.ContinueOnError)
	fs.SetOutput(io.Discard)

	var asJSON bool
	fs.BoolVar(&asJSON, "json", false, "Output structured JSON")
	if err := fs.Parse(args); err != nil {
		ce := newInvalidArgsError(err.Error(), "Usage: openprinterd version [--json]")
		writeCLIError(stderr, asJSON, ce)
		return ce.ExitCode
	}

	info := map[string]string{
		"version":    AppVersion,
		"go_version": runtime.Version(),
		"os":         runtime.GOOS,
		"arch":       runtime.GOARCH,
		"license":    "Apache-2.0",
	}
	if asJSON {
		writeJSONOut(stdout, info)
		return ExitOK
	}
	fmt.Fprintf(stdout, "openprinterd %s (%s, %s/%s)\nLicense: Apache-2.0\n",
		info["version"], info["go_version"], info["os"], info["arch"])
	return ExitOK
}

// --- Print parsing & one-shot fallback helpers ---

func parseCLIColor(raw string) (raster.ColorMode, raster.DitherMode, error) {
	switch strings.ToLower(strings.TrimSpace(raw)) {
	case "", "auto":
		return raster.ColorModeAuto, raster.DitherFloydSteinberg, nil
	case "color", "rgb":
		return raster.ColorModeColor, raster.DitherFloydSteinberg, nil
	case "gray", "grey", "grayscale", "monochrome", "mono":
		return raster.ColorModeGrayscale, raster.DitherFloydSteinberg, nil
	case "bw-text", "text", "threshold":
		return raster.ColorModeBiLevel, raster.DitherThreshold, nil
	case "bw-photo", "photo", "floyd-steinberg", "bw":
		return raster.ColorModeBiLevel, raster.DitherFloydSteinberg, nil
	case "bw-bayer", "bayer", "ordered":
		return raster.ColorModeBiLevel, raster.DitherOrderedBayer, nil
	default:
		return "", "", fmt.Errorf("unknown --color value %q", raw)
	}
}

func parseCLIDuplex(raw string) (raster.DuplexMode, error) {
	switch strings.ToLower(strings.TrimSpace(raw)) {
	case "", "off", "none", "one-sided", "simplex":
		return raster.DuplexSimplex, nil
	case "long", "long-edge", "two-sided-long-edge":
		return raster.DuplexLongEdge, nil
	case "short", "short-edge", "two-sided-short-edge":
		return raster.DuplexShortEdge, nil
	case "manual", "manual-long", "manual-long-edge":
		return raster.DuplexManualLongEdge, nil
	case "manual-short", "manual-short-edge":
		return raster.DuplexManualShortEdge, nil
	default:
		return "", fmt.Errorf("unknown --duplex value %q", raw)
	}
}

func parseCLIQuality(raw string) (int, error) {
	switch strings.ToLower(strings.TrimSpace(raw)) {
	case "draft", "3":
		return 3, nil
	case "", "normal", "4":
		return 4, nil
	case "high", "best", "5":
		return 5, nil
	default:
		return 0, fmt.Errorf("unknown --quality value %q", raw)
	}
}

func sendDirectOneShot(
	ctx context.Context,
	rec identity.PrinterRecord,
	docName string,
	inputFormat string,
	opts raster.JobOptions,
	body io.Reader,
) (*transport.SendResult, error) {
	eps := rec.RankedEndpoints()
	if strings.TrimSpace(rec.PinnedSPKI) != "" {
		var ippsOnly []identity.Endpoint
		for _, ep := range eps {
			if ep.Transport == identity.TransportIPPS {
				ippsOnly = append(ippsOnly, ep)
			}
		}
		if len(ippsOnly) == 0 {
			return nil, fmt.Errorf("printer %q has a pinned TLS certificate but no IPPS endpoint (refusing plaintext downgrade)", rec.ID)
		}
		eps = ippsOnly
	}
	if len(eps) == 0 {
		return nil, fmt.Errorf("printer %q has no configured network endpoints", rec.ID)
	}

	targetFormat, passthrough, err := transport.NegotiateFormat(rec.Capabilities, rec.Quirks, inputFormat)
	if err != nil {
		return nil, err
	}

	ippClient := ipp.NewClient(ipp.ClientOptions{})
	sender := transport.NewSender(ippClient, false)

	var (
		sendBody      io.Reader
		contentLength int64 = -1
		downstreamNUp       = 1
		downstreamCp        = 1
		ippColor            = "auto"
		ippSides            = "one-sided"
	)

	if passthrough {
		data, err := io.ReadAll(io.LimitReader(body, webui.MaxUploadBytes+1))
		if err != nil {
			return nil, err
		}
		if int64(len(data)) > webui.MaxUploadBytes {
			return nil, fmt.Errorf("document exceeds %d bytes", webui.MaxUploadBytes)
		}
		sendBody = bytes.NewReader(data)
		contentLength = int64(len(data))
		if opts.Copies > 1 {
			downstreamCp = opts.Copies
		}
	} else {
		opts.OutputFormat = targetFormat
		opts.SupportsBlack1 = slices.Contains(rec.Capabilities.PWGRasterSpaces, "black_1")
		opts.HardwareDuplex = rec.Capabilities.NativeDuplex
		opts.HardwareCopiesMax = rec.Capabilities.MaxCopies
		if rec.Quirks.SheetBackOverride != "" {
			opts.SheetBack = raster.ParseSheetBack(rec.Quirks.SheetBackOverride)
		} else {
			opts.SheetBack = raster.ParseSheetBack(rec.Capabilities.SheetBack)
		}
		if opts.TargetDPI <= 0 {
			opts.TargetDPI = 300
		}

		var outBuf bytes.Buffer
		procRes, err := raster.Process(ctx, body, inputFormat, opts, &outBuf)
		if err != nil {
			return nil, err
		}
		sendBody = bytes.NewReader(outBuf.Bytes())
		contentLength = int64(outBuf.Len())
		downstreamNUp = procRes.DownstreamNUp
		downstreamCp = procRes.DownstreamCopies
		ippColor = procRes.DownstreamColorMode
		ippSides = procRes.DownstreamSides
	}

	return sender.Send(ctx, transport.SendRequest{
		Printer:        rec,
		Endpoint:       eps[0],
		DocumentFormat: targetFormat,
		Body:           sendBody,
		ContentLength:  contentLength,
		Job: ipp.JobRequest{
			JobName:        docName,
			DocumentFormat: targetFormat,
			ColorMode:      ippColor,
			Sides:          ippSides,
			Copies:         downstreamCp,
			NumberUp:       downstreamNUp,
			Media:          opts.MediaName,
			PrintQuality:   opts.Quality,
		},
	})
}
