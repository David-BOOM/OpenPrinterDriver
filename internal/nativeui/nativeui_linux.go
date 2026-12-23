//go:build linux

package nativeui

import (
	"context"
	"fmt"
	"html"
	"os"
	"os/exec"
	"strings"

	"github.com/David-BOOM/OpenPrinterDriver/internal/security"
	"golang.org/x/sys/unix"
)

type linuxDialogTool struct {
	kind string // "zenity" | "kdialog"
	path string
}

// runPlatform detects an active Linux desktop session (DISPLAY / WAYLAND_DISPLAY)
// and provides argv-only native desktop dialog integration (zenity/kdialog, zero
// shell interpolation) alongside the seamless built-in Native Terminal UI.
func (a *App) runPlatform(ctx context.Context) error {
	hasDesktop := strings.TrimSpace(os.Getenv("DISPLAY")) != "" ||
		strings.TrimSpace(os.Getenv("WAYLAND_DISPLAY")) != ""

	var tool *linuxDialogTool
	if hasDesktop {
		tool = detectLinuxDialogTool()
	}

	// If launched from a desktop launcher without an attached TTY and a native
	// dialog tool is available, run the native desktop dialog menu directly.
	if hasDesktop && tool != nil && !isLinuxTTY(os.Stdin) {
		return runLinuxDesktopDialogs(ctx, a.ctrl, *tool)
	}

	// Interactive terminal / SSH / fallback: full-featured pure-Go TUI with
	// optional native desktop file picker when running inside a desktop session.
	var picker FilePickerFunc
	if tool != nil {
		t := *tool
		picker = func(pctx context.Context) (string, error) {
			return pickLinuxFile(pctx, t)
		}
	}
	return RunTUIWithIO(ctx, a.ctrl, os.Stdin, os.Stdout, picker)
}

func detectLinuxDialogTool() *linuxDialogTool {
	if p, err := exec.LookPath("zenity"); err == nil {
		return &linuxDialogTool{kind: "zenity", path: p}
	}
	if p, err := exec.LookPath("kdialog"); err == nil {
		return &linuxDialogTool{kind: "kdialog", path: p}
	}
	return nil
}

func isLinuxTTY(f *os.File) bool {
	if f == nil {
		return false
	}
	_, err := unix.IoctlGetTermios(int(f.Fd()), unix.TCGETS)
	return err == nil
}

// pickLinuxFile invokes zenity or kdialog strictly via argv (zero shell).
func pickLinuxFile(ctx context.Context, tool linuxDialogTool) (string, error) {
	var cmd *exec.Cmd
	switch tool.kind {
	case "zenity":
		cmd = exec.CommandContext(ctx, tool.path,
			"--file-selection",
			"--title=Select Document to Print",
			"--file-filter=Printable Files | *.png *.jpg *.jpeg *.pwg *.urf *.txt *.pdf",
			"--file-filter=All Files | *",
		)
	case "kdialog":
		home, _ := os.UserHomeDir()
		if home == "" {
			home = "/"
		}
		cmd = exec.CommandContext(ctx, tool.path,
			"--getopenfilename",
			home,
			"*.png *.jpg *.jpeg *.pwg *.urf *.txt *.pdf|Printable Files",
		)
	default:
		return "", fmt.Errorf("nativeui: unsupported dialog tool %q", tool.kind)
	}
	out, err := cmd.Output()
	if err != nil {
		return "", err
	}
	return strings.TrimSpace(string(out)), nil
}

func linuxShowInfo(ctx context.Context, tool linuxDialogTool, title, body string) {
	title = security.StripControlAndBidi(title, 96)
	switch tool.kind {
	case "zenity":
		_ = exec.CommandContext(ctx, tool.path, "--info", "--title", title, "--text", body, "--no-markup").Run()
	case "kdialog":
		_ = exec.CommandContext(ctx, tool.path, "--title", title, "--msgbox", html.EscapeString(body)).Run()
	}
}

func linuxConfirm(ctx context.Context, tool linuxDialogTool, title, body string) bool {
	title = security.StripControlAndBidi(title, 96)
	var cmd *exec.Cmd
	switch tool.kind {
	case "zenity":
		cmd = exec.CommandContext(ctx, tool.path, "--question", "--title", title, "--text", body, "--no-markup")
	case "kdialog":
		cmd = exec.CommandContext(ctx, tool.path, "--title", title, "--warningyesno", html.EscapeString(body))
	default:
		return false
	}
	return cmd.Run() == nil
}

func linuxMenuChoice(ctx context.Context, tool linuxDialogTool, title, prompt string, items [][2]string) (string, bool) {
	var args []string
	switch tool.kind {
	case "zenity":
		args = []string{"--list", "--title", title, "--text", prompt, "--column", "ID", "--column", "Action", "--hide-column=1", "--width=540", "--height=360"}
		for _, it := range items {
			args = append(args, it[0], it[1])
		}
	case "kdialog":
		args = []string{"--title", title, "--menu", prompt}
		for _, it := range items {
			args = append(args, it[0], it[1])
		}
	default:
		return "", false
	}
	out, err := exec.CommandContext(ctx, tool.path, args...).Output()
	if err != nil {
		return "", false
	}
	choice := strings.TrimSpace(string(out))
	return choice, choice != ""
}

func runLinuxDesktopDialogs(ctx context.Context, ctrl *Controller, tool linuxDialogTool) error {
	for ctx.Err() == nil {
		_ = ctrl.RefreshAll(ctx)
		snap := ctrl.Snapshot()
		summary := fmt.Sprintf("OpenPrinterDriver %s — %d printer(s), %d active job(s), IPP :%d",
			snap.AppVersion, len(snap.Printers), snap.Health.ActiveJobs, snap.IPPPort)

		choice, ok := linuxMenuChoice(ctx, tool, "OpenPrinterDriver", summary, [][2]string{
			{"printers", "View Printers & Ink Levels"},
			{"discover", "Discover & Pair LAN Printer"},
			{"print", "Direct Print a File..."},
			{"test", "Print Test Page"},
			{"jobs", "View Jobs / Manual Duplex Pass 2"},
			{"diag", "OS Print Queue Diagnostics (Read-Only)"},
			{"quit", "Quit OpenPrinterDriver"},
		})
		if !ok || choice == "quit" {
			return nil
		}

		switch choice {
		case "printers":
			var b strings.Builder
			if len(snap.Printers) == 0 {
				b.WriteString("No printers paired yet.")
			}
			for _, p := range snap.Printers {
				fmt.Fprintf(&b, "• %s [%s]\n  %s | Supplies: %s\n",
					p.DisplayName, FormatPrinterState(p.Health.State),
					FormatPrinterAddress(p), FormatSuppliesSummary(p.Health.Supplies))
			}
			linuxShowInfo(ctx, tool, "Paired Printers", b.String())

		case "discover":
			res, err := ctrl.DiscoverPrinters(ctx)
			if err != nil {
				linuxShowInfo(ctx, tool, "Discovery Error", err.Error())
				continue
			}
			if len(res.Candidates) == 0 {
				linuxShowInfo(ctx, tool, "Discovery", "No printers discovered on LAN.")
				continue
			}
			cand := res.Candidates[0]
			msg := fmt.Sprintf("Pair %s (%s)?\nSPKI: %s\n%s",
				cand.DisplayName, cand.TierLabel, cand.SPKIFingerprint, cand.TierWarning)
			if linuxConfirm(ctx, tool, "Pair Printer", msg) {
				if p, err := ctrl.PairCandidate(ctx, cand, false); err != nil {
					linuxShowInfo(ctx, tool, "Pair Failed", err.Error())
				} else {
					linuxShowInfo(ctx, tool, "Printer Paired", fmt.Sprintf("Paired %s.", p.DisplayName))
				}
			}

		case "print":
			if len(snap.Printers) == 0 {
				linuxShowInfo(ctx, tool, "Direct Print", "Pair a printer first.")
				continue
			}
			fp, err := pickLinuxFile(ctx, tool)
			if err != nil || fp == "" {
				continue
			}
			j, err := ctrl.SubmitDirectPrintFile(ctx, snap.Printers[0].ID, fp, DefaultPrintOptions())
			if err != nil {
				linuxShowInfo(ctx, tool, "Direct Print Failed", err.Error())
				continue
			}
			linuxShowInfo(ctx, tool, "Direct Print Queued", fmt.Sprintf("Queued job %s on %s.", j.ID, snap.Printers[0].DisplayName))

		case "test":
			if len(snap.Printers) == 0 {
				linuxShowInfo(ctx, tool, "Test Page", "Pair a printer first.")
				continue
			}
			j, err := ctrl.PrintTestPage(ctx, snap.Printers[0].ID)
			if err != nil {
				linuxShowInfo(ctx, tool, "Test Page Failed", err.Error())
			} else {
				linuxShowInfo(ctx, tool, "Test Page Queued", fmt.Sprintf("Queued test page %s.", j.ID))
			}

		case "jobs":
			if len(snap.Jobs) == 0 {
				linuxShowInfo(ctx, tool, "Print Jobs", "No active or recent jobs.")
				continue
			}
			for _, j := range snap.Jobs {
				if j.ManualDuplex != nil && j.ManualDuplex.WaitingForPass2 {
					title, body := ManualDuplexPrompt(j)
					if linuxConfirm(ctx, tool, title, body+"\n\nContinue Pass 2 now?") {
						_, _ = ctrl.ResumeManualDuplex(ctx, j.ID)
					}
				}
			}

		case "diag":
			rep, err := ctrl.RefreshDiagnostics(ctx)
			if err != nil {
				linuxShowInfo(ctx, tool, "Diagnostics Error", err.Error())
				continue
			}
			var b strings.Builder
			fmt.Fprintf(&b, "Platform: %s/%s (CUPS running: %v)\n\n", rep.Platform.OS, rep.Platform.Arch, rep.Platform.CUPSRunning)
			for _, q := range rep.Queues {
				fmt.Fprintf(&b, "• %s (%s) — %s %s\n", q.Name, q.Port, q.Status, q.Recommendation)
			}
			linuxShowInfo(ctx, tool, "OS Print Diagnostics", b.String())
		}
	}
	return nil
}
