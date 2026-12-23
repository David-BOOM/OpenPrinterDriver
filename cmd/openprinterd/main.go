package main

import (
	"context"
	"fmt"
	"io"
	"os"
	"os/signal"
	"slices"
	"strings"
	"syscall"
)

func main() {
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()
	os.Exit(runCLI(ctx, os.Args[1:], os.Stdout, os.Stderr))
}

// runCLI dispatches all OpenPrinterDriver commands and returns a deterministic
// exit code (0 ok, 1 runtime, 2 invalid args, 3 elevation, 4 blocked/offline, 5 TOFU mismatch).
func runCLI(ctx context.Context, args []string, stdout, stderr io.Writer) int {
	if len(args) == 0 {
		// Default zero-args behavior: launch Native Desktop UI directly (double-click friendly!).
		return cmdUI(ctx, nil, stdout, stderr)
	}

	first := strings.TrimSpace(args[0])
	switch first {
	case "-h", "--help", "help":
		fmt.Fprint(stdout, rootUsageText)
		return ExitOK
	case "-v", "--version", "version":
		return cmdVersion(args[1:], stdout, stderr)
	case "ui":
		return cmdUI(ctx, args[1:], stdout, stderr)
	case "run":
		return cmdRun(ctx, args[1:], stdout, stderr)
	case "service":
		return cmdService(ctx, args[1:], stdout, stderr)
	case "tray":
		return cmdTray(ctx, args[1:], stdout, stderr)
	case "install":
		return cmdInstall(ctx, args[1:], stdout, stderr)
	case "uninstall":
		return cmdUninstall(ctx, args[1:], stdout, stderr)
	case "discover":
		return cmdDiscover(ctx, args[1:], stdout, stderr)
	case "status":
		return cmdStatus(ctx, args[1:], stdout, stderr)
	case "diagnose":
		return cmdDiagnose(ctx, args[1:], stdout, stderr)
	case "install-queue":
		return cmdInstallQueue(ctx, args[1:], stdout, stderr)
	case "uninstall-queue":
		return cmdUninstallQueue(ctx, args[1:], stdout, stderr)
	case "test-page":
		return cmdTestPage(ctx, args[1:], stdout, stderr)
	case "print":
		return cmdPrint(ctx, args[1:], stdout, stderr)
	default:
		if strings.HasPrefix(first, "-") {
			// Leading flags like `openprinterd --mock-printer` or `openprinterd --tui` launch Native UI directly.
			return cmdUI(ctx, args, stdout, stderr)
		}
		ce := newInvalidArgsError(
			fmt.Sprintf("unknown command %q", first),
			"Run 'openprinterd --help' to list all available commands.",
		)
		writeCLIError(stderr, slicesContainsJSONFlag(args), ce)
		return ce.ExitCode
	}
}

func slicesContainsJSONFlag(args []string) bool {
	return slices.ContainsFunc(args, func(a string) bool {
		return a == "--json" || a == "-json" || a == "--json=true"
	})
}

const rootUsageText = `OpenPrinterDriver — Driverless, Self-Healing Local Print Daemon & Native UI

Usage:
  openprinterd [flags]              Launch Native Desktop UI directly (default)
  openprinterd <command> [flags]    Run a specific daemon or CLI command

Desktop & Daemon Commands:
  ui                Launch Native Desktop UI (attaches to running daemon over IPC or starts one)
  run               Run daemon (--headless, --mock-printer, --web-ui, --open-ui, --tui)
  service           Run strictly headless background service (Windows SCM Session 0)
  tray              Launch interactive Session 1 Native UI minimized to system tray
  install           Install background service and sync owned OS queues (--dry-run, --portable)
  uninstall         Remove ONLY OpenPrinterDriver-owned queues and service (--dry-run)

Printer & Print Commands:
  discover          Discover LAN printers via mDNS, WS-Discovery, and optional /24 scan
  status            Show daemon status, paired printers, truthful 6-state health, and jobs
  diagnose          Read-only OS print queue & WSD/CUPS diagnostics (--bundle <file.json>)
  install-queue     Install a non-destructive OS print queue for a paired printer <slug>
  uninstall-queue   Remove an OpenPrinterDriver-owned OS print queue for <slug>
  test-page         Print a built-in diagnostic calibration test page to <slug>
  print             Direct-print a file to <slug> (--color, --duplex, --nup, --pages, --copies)
  version           Show version, Go toolchain, platform, and Apache-2.0 license

Exit Codes:
  0  Success
  1  Runtime / I/O error
  2  Invalid arguments or flags
  3  Elevated privileges required
  4  Printer offline, blocked, or proprietary GDI
  5  IPPS TLS certificate fingerprint mismatch (hard-paused)
`
