package nativeui

import (
	"bufio"
	"context"
	"fmt"
	"io"
	"os"
	"strconv"
	"strings"

	"github.com/David-BOOM/OpenPrinterDriver/internal/raster"
	"github.com/David-BOOM/OpenPrinterDriver/internal/security"
	"github.com/David-BOOM/OpenPrinterDriver/internal/webui"
)

// RunTUI runs the pure-Go cross-platform interactive Native Terminal UI using
// standard stdin/stdout. Used as the native headless/SSH fallback on macOS and
// Linux, and available everywhere via --tui.
func RunTUI(ctx context.Context, ctrl *Controller) error {
	return RunTUIWithIO(ctx, ctrl, os.Stdin, os.Stdout, nil)
}

// FilePickerFunc optionally invokes a native OS file picker dialog (e.g.,
// zenity/kdialog on Linux desktop sessions) when the user asks to browse.
type FilePickerFunc func(ctx context.Context) (string, error)

// RunTUIWithIO runs the interactive Native Terminal UI against explicit
// io.Reader/io.Writer streams for deterministic testing and automation.
func RunTUIWithIO(ctx context.Context, ctrl *Controller, in io.Reader, out io.Writer, pickFile FilePickerFunc) error {
	if ctrl == nil {
		return fmt.Errorf("nativeui: controller is required")
	}
	if in == nil {
		in = os.Stdin
	}
	if out == nil {
		out = os.Stdout
	}

	_ = ctrl.RefreshAll(ctx)

	lines := make(chan string, 1)
	eof := make(chan struct{})
	go func() {
		defer close(eof)
		sc := bufio.NewScanner(in)
		sc.Buffer(make([]byte, 4096), 64*1024)
		for sc.Scan() {
			select {
			case lines <- sc.Text():
			case <-ctx.Done():
				return
			}
		}
	}()

	readLine := func(prompt string) (string, bool) {
		fmt.Fprint(out, prompt)
		select {
		case <-ctx.Done():
			return "", false
		case line, ok := <-lines:
			if !ok {
				return "", false
			}
			return strings.TrimSpace(line), true
		case <-eof:
			return "", false
		}
	}

	printHeader := func() {
		snap := ctrl.Snapshot()
		fmt.Fprintf(out, "\n============================================================\n")
		fmt.Fprintf(out, " OpenPrinterDriver %s — Native UI (IPP :%d | %s)\n",
			snap.AppVersion, snap.IPPPort, safeStatus(snap.Health.Status))
		if snap.DaemonAddr != "" {
			fmt.Fprintf(out, " Local IPC: %s\n", snap.DaemonAddr)
		}
		fmt.Fprintf(out, "============================================================\n")
		if len(snap.Printers) == 0 {
			fmt.Fprintln(out, " Printers: (none paired yet — press [2] to Discover/Add)")
		} else {
			fmt.Fprintf(out, " Paired Printers (%d):\n", len(snap.Printers))
			for i, p := range snap.Printers {
				qBadge := "No OS Queue"
				if p.OSQueueActive {
					qBadge = "OS Queue: " + security.StripControlAndBidi(p.OSQueueName, 36)
				}
				fmt.Fprintf(out, "  %d. %s [%s]\n     Addr: %s | Supplies: %s | %s\n",
					i+1,
					security.StripControlAndBidi(p.DisplayName, 48),
					FormatPrinterState(p.Health.State),
					FormatPrinterAddress(p),
					FormatSuppliesSummary(p.Health.Supplies),
					qBadge)
				if heal := FormatAutoHealNotice(p); heal != "" {
					fmt.Fprintf(out, "     * %s\n", heal)
				}
				if p.Health.State == webui.StateCertMismatchPaused || p.PendingSPKI != "" {
					fmt.Fprintf(out, "     ! SECURITY PAUSE: Certificate changed — use [6] to review & re-trust\n")
				}
			}
		}
		if len(snap.Jobs) > 0 {
			fmt.Fprintf(out, " Recent Jobs (%d):\n", len(snap.Jobs))
			limit := minInt(len(snap.Jobs), 5)
			for i := 0; i < limit; i++ {
				j := snap.Jobs[i]
				fmt.Fprintf(out, "  - [%s] %s on %s (%s %d%%)\n",
					j.ID,
					security.StripControlAndBidi(j.DocumentName, 36),
					security.StripControlAndBidi(j.PrinterName, 28),
					j.State,
					j.ProgressPct)
				if j.ManualDuplex != nil && j.ManualDuplex.WaitingForPass2 {
					fmt.Fprintf(out, "    * PASS 1 DONE — open [4] Jobs to flip paper & Continue Pass 2!\n")
				}
			}
		}
		if snap.LastError != "" {
			fmt.Fprintf(out, " Last Notice: %s\n", security.StripControlAndBidi(snap.LastError, 180))
		}
		fmt.Fprintln(out, "------------------------------------------------------------")
		fmt.Fprintln(out, " [1] Refresh   [2] Add/Discover Printer   [3] Direct Print")
		fmt.Fprintln(out, " [4] Jobs      [5] OS Diagnostics         [6] Manage Printer (Test/Queue/Quirks/Cert/Unpair)")
		fmt.Fprintln(out, " [q] Quit")
	}

	for {
		printHeader()
		cmd, ok := readLine("Select action> ")
		if !ok {
			return nil
		}
		switch strings.ToLower(cmd) {
		case "1", "r", "refresh":
			if err := ctrl.RefreshAll(ctx); err != nil {
				fmt.Fprintf(out, "Refresh error: %v\n", err)
			}
		case "2", "add", "discover":
			tuiAddPrinterFlow(ctx, ctrl, out, readLine)
		case "3", "print":
			tuiDirectPrintFlow(ctx, ctrl, out, readLine, pickFile)
		case "4", "jobs":
			tuiJobsFlow(ctx, ctrl, out, readLine)
		case "5", "diag", "diagnostics":
			tuiDiagnosticsFlow(ctx, ctrl, out, readLine)
		case "6", "manage":
			tuiManagePrinterFlow(ctx, ctrl, out, readLine)
		case "q", "quit", "exit":
			fmt.Fprintln(out, "Closing OpenPrinterDriver Native UI.")
			return nil
		case "":
			continue
		default:
			fmt.Fprintf(out, "Unknown option %q.\n", cmd)
		}
	}
}

func safeStatus(s string) string {
	if s == "" {
		return "ready"
	}
	return s
}

func tuiAddPrinterFlow(ctx context.Context, ctrl *Controller, out io.Writer, readLine func(string) (string, bool)) {
	fmt.Fprintln(out, "\n--- Add Printer (Explicit Pair Only — Zero Auto-Add) ---")
	fmt.Fprintln(out, " [d] Discover LAN Printers   [m] Probe Manual IP/Port   [b] Back")
	sub, ok := readLine("Add> ")
	if !ok || strings.EqualFold(sub, "b") || sub == "" {
		return
	}
	switch strings.ToLower(sub) {
	case "d":
		fmt.Fprintln(out, "Scanning LAN for printers...")
		res, err := ctrl.DiscoverPrinters(ctx)
		if err != nil {
			fmt.Fprintf(out, "Discovery error: %v\n", err)
			return
		}
		for _, w := range res.Warnings {
			fmt.Fprintf(out, "Notice: %s\n", security.StripControlAndBidi(w, 160))
		}
		if len(res.Candidates) == 0 {
			fmt.Fprintln(out, "No printers found via broadcast/mDNS. Try [m] Manual IP probe.")
			return
		}
		for i, c := range res.Candidates {
			addr := "(no address)"
			if len(c.Endpoints) > 0 {
				addr = c.Endpoints[0].URI()
			}
			fmt.Fprintf(out, "  %d. %s | %s | %s\n", i+1, security.StripControlAndBidi(c.DisplayName, 48), c.TierLabel, addr)
			if c.SPKIFingerprint != "" {
				fmt.Fprintf(out, "     SPKI: %s\n", c.SPKIFingerprint)
			}
			if c.TierWarning != "" {
				fmt.Fprintf(out, "     WARNING: %s\n", security.StripControlAndBidi(c.TierWarning, 180))
			}
		}
		sel, ok := readLine("Enter number to pair (or blank to cancel)> ")
		if !ok || sel == "" {
			return
		}
		idx, err := strconv.Atoi(sel)
		if err != nil || idx < 1 || idx > len(res.Candidates) {
			fmt.Fprintln(out, "Invalid selection.")
			return
		}
		qAns, _ := readLine("Also create side-by-side OS print queue? [y/N]> ")
		p, err := ctrl.PairCandidate(ctx, res.Candidates[idx-1], strings.EqualFold(qAns, "y"))
		if err != nil {
			fmt.Fprintf(out, "Pair failed: %v\n", err)
			return
		}
		fmt.Fprintf(out, "Paired printer %q (ID: %s).\n", p.DisplayName, p.ID)

	case "m":
		host, ok := readLine("Printer LAN IP (e.g. 192.168.1.50)> ")
		if !ok || host == "" {
			return
		}
		portStr, ok := readLine("Port [631]> ")
		if !ok {
			return
		}
		var port uint16
		if portStr != "" {
			if p, err := strconv.Atoi(portStr); err == nil && p > 0 && p <= 65535 {
				port = uint16(p)
			}
		}
		cand, err := ctrl.ProbePrinter(ctx, host, port, "")
		if err != nil {
			fmt.Fprintf(out, "Probe failed: %v\n", err)
			return
		}
		fmt.Fprintf(out, "Found: %s (%s)\n", cand.DisplayName, cand.TierLabel)
		if cand.SPKIFingerprint != "" {
			fmt.Fprintf(out, "SPKI Fingerprint: %s\n", cand.SPKIFingerprint)
		}
		if cand.TierWarning != "" {
			fmt.Fprintf(out, "WARNING: %s\n", cand.TierWarning)
		}
		ans, ok := readLine("Pair this printer? [y/N]> ")
		if !ok || !strings.EqualFold(ans, "y") {
			return
		}
		p, err := ctrl.PairCandidate(ctx, *cand, false)
		if err != nil {
			fmt.Fprintf(out, "Pair failed: %v\n", err)
			return
		}
		fmt.Fprintf(out, "Paired %q.\n", p.DisplayName)
	}
}

func tuiDirectPrintFlow(ctx context.Context, ctrl *Controller, out io.Writer, readLine func(string) (string, bool), pickFile FilePickerFunc) {
	snap := ctrl.Snapshot()
	if len(snap.Printers) == 0 {
		fmt.Fprintln(out, "No paired printers available. Add a printer first.")
		return
	}
	fmt.Fprintln(out, "\n--- Direct Print ---")
	for i, p := range snap.Printers {
		fmt.Fprintf(out, "  %d. %s (%s)\n", i+1, p.DisplayName, FormatPrinterState(p.Health.State))
	}
	pSel, ok := readLine("Select printer [1]> ")
	if !ok {
		return
	}
	pIdx := 1
	if pSel != "" {
		v, err := strconv.Atoi(pSel)
		if err != nil || v < 1 || v > len(snap.Printers) {
			fmt.Fprintln(out, "Invalid printer selection.")
			return
		}
		pIdx = v
	}
	target := snap.Printers[pIdx-1]

	prompt := "File path (PNG/JPEG/PWG/TXT/PDF)"
	if pickFile != nil {
		prompt += " or 'browse'"
	}
	prompt += "> "
	filePath, ok := readLine(prompt)
	if !ok || filePath == "" {
		return
	}
	if strings.EqualFold(filePath, "browse") && pickFile != nil {
		picked, err := pickFile(ctx)
		if err != nil || strings.TrimSpace(picked) == "" {
			fmt.Fprintf(out, "File picker canceled: %v\n", err)
			return
		}
		filePath = picked
		fmt.Fprintf(out, "Selected: %s\n", filePath)
	}

	opts := DefaultPrintOptions()
	if cStr, ok := readLine("Color [1=Color, 2=Grayscale, 3=B&W Text(Threshold), 4=B&W Photo(Floyd-Steinberg), 5=B&W Bayer] (default 1)> "); ok {
		switch cStr {
		case "2":
			opts.ColorMode = raster.ColorModeGrayscale
		case "3":
			opts.ColorMode = raster.ColorModeBiLevel
			opts.DitherMode = raster.DitherThreshold
		case "4":
			opts.ColorMode = raster.ColorModeBiLevel
			opts.DitherMode = raster.DitherFloydSteinberg
		case "5":
			opts.ColorMode = raster.ColorModeBiLevel
			opts.DitherMode = raster.DitherOrderedBayer
		}
	}
	if dStr, ok := readLine("Duplex [1=One-sided, 2=Long-edge, 3=Short-edge, 4=Manual Long, 5=Manual Short] (default 1)> "); ok {
		switch dStr {
		case "2":
			opts.Duplex = raster.DuplexLongEdge
		case "3":
			opts.Duplex = raster.DuplexShortEdge
		case "4":
			opts.Duplex = raster.DuplexManualLongEdge
		case "5":
			opts.Duplex = raster.DuplexManualShortEdge
		}
	}
	if nStr, ok := readLine("Pages per sheet (N-up: 1,2,4,6,9,16) [1]> "); ok && nStr != "" {
		if n, err := strconv.Atoi(nStr); err == nil {
			opts.NUp = n
		}
	}
	if opts.NUp > 1 {
		if bStr, ok := readLine("Draw N-up cell borders? [y/N]> "); ok && strings.EqualFold(bStr, "y") {
			opts.NUpBorder = true
		}
	}
	if mStr, ok := readLine("Paper [Letter/A4/Legal/A5/4x6] (default Letter)> "); ok && mStr != "" {
		opts.Media = mStr
	}
	if rStr, ok := readLine("Page ranges (e.g. 1-3,5 or blank for all)> "); ok {
		opts.PageRanges = rStr
	}
	if cpStr, ok := readLine("Copies [1]> "); ok && cpStr != "" {
		if cp, err := strconv.Atoi(cpStr); err == nil && cp > 0 {
			opts.Copies = cp
		}
	}

	job, err := ctrl.SubmitDirectPrintFile(ctx, target.ID, filePath, opts)
	if err != nil {
		fmt.Fprintf(out, "Print submission failed: %v\n", err)
		return
	}
	fmt.Fprintf(out, "Submitted job %s to %s (state: %s).\n", job.ID, target.DisplayName, job.State)
}

func tuiJobsFlow(ctx context.Context, ctrl *Controller, out io.Writer, readLine func(string) (string, bool)) {
	_ = ctrl.RefreshAll(ctx)
	snap := ctrl.Snapshot()
	fmt.Fprintln(out, "\n--- Print Jobs ---")
	if len(snap.Jobs) == 0 {
		fmt.Fprintln(out, "No active or recent jobs.")
		return
	}
	for i, j := range snap.Jobs {
		fmt.Fprintf(out, "  %d. [%s] %s on %s | %s (%d%%) %s\n",
			i+1, j.ID, j.DocumentName, j.PrinterName, j.State, j.ProgressPct, j.StateMessage)
	}
	sel, ok := readLine("Select job number (or blank to return)> ")
	if !ok || sel == "" {
		return
	}
	idx, err := strconv.Atoi(sel)
	if err != nil || idx < 1 || idx > len(snap.Jobs) {
		fmt.Fprintln(out, "Invalid selection.")
		return
	}
	job := snap.Jobs[idx-1]
	fmt.Fprintln(out, " [c] Cancel   [r] Retry   [d] Continue Manual Duplex Pass 2   [t] Re-Trust Cert   [f] Confirm Uncertain Retry")
	act, ok := readLine("Job action> ")
	if !ok {
		return
	}
	switch strings.ToLower(act) {
	case "c":
		if _, err := ctrl.CancelJob(ctx, job.ID); err != nil {
			fmt.Fprintf(out, "Cancel failed: %v\n", err)
		} else {
			fmt.Fprintf(out, "Canceled job %s.\n", job.ID)
		}
	case "r":
		if _, err := ctrl.RetryJob(ctx, job.ID); err != nil {
			fmt.Fprintf(out, "Retry failed: %v\n", err)
		} else {
			fmt.Fprintf(out, "Retrying job %s.\n", job.ID)
		}
	case "d":
		title, body := ManualDuplexPrompt(job)
		fmt.Fprintf(out, "\n=== %s ===\n%s\n", title, body)
		ans, ok := readLine("Paper reloaded — continue Pass 2 now? [y/N]> ")
		if ok && strings.EqualFold(ans, "y") {
			if _, err := ctrl.ResumeManualDuplex(ctx, job.ID); err != nil {
				fmt.Fprintf(out, "Resume Pass 2 failed: %v\n", err)
			} else {
				fmt.Fprintf(out, "Resumed Manual Duplex Pass 2 for %s.\n", job.ID)
			}
		}
	case "t":
		var oldSPKI, newSPKI, host string
		if job.CertMismatch != nil {
			oldSPKI, newSPKI, host = job.CertMismatch.OldSPKI, job.CertMismatch.NewSPKI, job.CertMismatch.Host
		}
		title, body := CertMismatchPrompt(job.PrinterName, oldSPKI, newSPKI, host)
		fmt.Fprintf(out, "\n=== %s ===\n%s\n", title, body)
		ans, ok := readLine("Type RETRUST to confirm new certificate> ")
		if ok && strings.EqualFold(ans, "RETRUST") {
			if _, err := ctrl.RetrustPrinter(ctx, job.PrinterID, webui.RetrustRequest{
				ExpectedOldSPKI: oldSPKI,
				NewSPKI:         newSPKI,
				Confirm:         true,
			}); err != nil {
				fmt.Fprintf(out, "Re-trust failed: %v\n", err)
			} else {
				fmt.Fprintln(out, "Certificate re-trusted and printing resumed.")
			}
		}
	case "f":
		if _, err := ctrl.ConfirmRetryJob(ctx, job.ID); err != nil {
			fmt.Fprintf(out, "Confirm retry failed: %v\n", err)
		} else {
			fmt.Fprintf(out, "Confirmed retry for %s.\n", job.ID)
		}
	}
}

func tuiDiagnosticsFlow(ctx context.Context, ctrl *Controller, out io.Writer, readLine func(string) (string, bool)) {
	rep, err := ctrl.RefreshDiagnostics(ctx)
	if err != nil {
		fmt.Fprintf(out, "Diagnostics error: %v\n", err)
		return
	}
	fmt.Fprintf(out, "\n--- OS Print Queue Diagnostics (Read-Only | %s/%s) ---\n", rep.Platform.OS, rep.Platform.Arch)
	for _, w := range rep.Warnings {
		fmt.Fprintf(out, " Warning: %s\n", security.StripControlAndBidi(w, 180))
	}
	if len(rep.Queues) == 0 {
		fmt.Fprintln(out, " No OS print queues detected.")
	}
	for _, q := range rep.Queues {
		flag := ""
		if q.IsWSD {
			flag = " [BRITTLE WSD]"
		} else if q.IsOwned {
			flag = " [OpenPrinterDriver]"
		}
		fmt.Fprintf(out, " - %s%s | Port: %s | Driver: %s | Status: %s\n", q.Name, flag, q.Port, q.Driver, q.Status)
		if q.Recommendation != "" {
			fmt.Fprintf(out, "   Recommendation: %s\n", q.Recommendation)
		}
	}
	snap := ctrl.Snapshot()
	if len(snap.Printers) > 0 {
		ans, ok := readLine("Create safe side-by-side OPD queue for a paired printer? [y/N]> ")
		if ok && strings.EqualFold(ans, "y") {
			for i, p := range snap.Printers {
				fmt.Fprintf(out, "  %d. %s\n", i+1, p.DisplayName)
			}
			sel, ok := readLine("Select printer number> ")
			if ok {
				if idx, err := strconv.Atoi(sel); err == nil && idx >= 1 && idx <= len(snap.Printers) {
					if _, _, err := ctrl.InstallOSQueue(ctx, snap.Printers[idx-1].ID, ""); err != nil {
						fmt.Fprintf(out, "Install queue failed: %v\n", err)
					} else {
						fmt.Fprintf(out, "Created side-by-side OS queue for %s.\n", snap.Printers[idx-1].DisplayName)
					}
				}
			}
		}
	}
}

func tuiManagePrinterFlow(ctx context.Context, ctrl *Controller, out io.Writer, readLine func(string) (string, bool)) {
	snap := ctrl.Snapshot()
	if len(snap.Printers) == 0 {
		fmt.Fprintln(out, "No paired printers.")
		return
	}
	for i, p := range snap.Printers {
		fmt.Fprintf(out, "  %d. %s (%s)\n", i+1, p.DisplayName, FormatPrinterState(p.Health.State))
	}
	sel, ok := readLine("Select printer number> ")
	if !ok || sel == "" {
		return
	}
	idx, err := strconv.Atoi(sel)
	if err != nil || idx < 1 || idx > len(snap.Printers) {
		fmt.Fprintln(out, "Invalid selection.")
		return
	}
	p := snap.Printers[idx-1]
	fmt.Fprintf(out, "\nManage %q:\n", p.DisplayName)
	fmt.Fprintln(out, " [t] Print Test Page   [i] Install OS Queue   [x] Remove OS Queue")
	fmt.Fprintln(out, " [k] Edit Quirks       [c] Re-Trust Cert      [u] Unpair Printer")
	act, ok := readLine("Action> ")
	if !ok {
		return
	}
	switch strings.ToLower(act) {
	case "t":
		j, err := ctrl.PrintTestPage(ctx, p.ID)
		if err != nil {
			fmt.Fprintf(out, "Test page failed: %v\n", err)
		} else {
			fmt.Fprintf(out, "Queued test page job %s.\n", j.ID)
		}
	case "i":
		if _, _, err := ctrl.InstallOSQueue(ctx, p.ID, ""); err != nil {
			fmt.Fprintf(out, "Install OS queue failed: %v\n", err)
		} else {
			fmt.Fprintln(out, "OS print queue installed.")
		}
	case "x":
		if _, _, err := ctrl.UninstallOSQueue(ctx, p.ID); err != nil {
			fmt.Fprintf(out, "Uninstall OS queue failed: %v\n", err)
		} else {
			fmt.Fprintln(out, "OS print queue removed.")
		}
	case "k":
		fmt.Fprintf(out, "Current quirks: Disable100Continue=%v BufferedLen=%v ConnClose=%v SheetBack=%q Preferred=%q\n",
			p.Quirks.DisableExpect100Continue, p.Quirks.ForceBufferedContentLength, p.Quirks.ForceConnectionClose,
			p.Quirks.SheetBackOverride, p.Quirks.PreferredFormat)
		a1, _ := readLine("Disable Expect: 100-continue (HP fix)? [y/n/keep]> ")
		a2, _ := readLine("Force buffered Content-Length? [y/n/keep]> ")
		a3, _ := readLine("Force Connection: close? [y/n/keep]> ")
		sb, _ := readLine("Sheet-back override (normal/flipped/rotated/manual-tumble/blank=keep)> ")
		pf, _ := readLine("Preferred PDL (image/pwg-raster|image/urf|application/PCLm|blank=keep)> ")
		var req webui.UpdateQuirksRequest
		req.DisableExpect100Continue = parseTriBool(a1)
		req.ForceBufferedContentLength = parseTriBool(a2)
		req.ForceConnectionClose = parseTriBool(a3)
		if sb != "" {
			req.SheetBackOverride = &sb
		}
		if pf != "" {
			req.PreferredFormat = &pf
		}
		if _, err := ctrl.UpdateQuirks(ctx, p.ID, req); err != nil {
			fmt.Fprintf(out, "Update quirks failed: %v\n", err)
		} else {
			fmt.Fprintln(out, "Quirks saved.")
		}
	case "c":
		oldSPKI := p.PinnedSPKI
		newSPKI := p.PendingSPKI
		if newSPKI == "" {
			newSPKI = p.Health.NewSPKI
		}
		title, body := CertMismatchPrompt(p.DisplayName, oldSPKI, newSPKI, FormatPrinterAddress(p))
		fmt.Fprintf(out, "\n=== %s ===\n%s\n", title, body)
		ans, ok := readLine("Type RETRUST to confirm> ")
		if ok && strings.EqualFold(ans, "RETRUST") {
			if _, err := ctrl.RetrustPrinter(ctx, p.ID, webui.RetrustRequest{
				ExpectedOldSPKI: oldSPKI,
				NewSPKI:         newSPKI,
				Confirm:         true,
			}); err != nil {
				fmt.Fprintf(out, "Re-trust failed: %v\n", err)
			} else {
				fmt.Fprintln(out, "Re-trusted certificate.")
			}
		}
	case "u":
		ans, ok := readLine("Confirm unpair? [y/N]> ")
		if ok && strings.EqualFold(ans, "y") {
			if err := ctrl.UnpairPrinter(ctx, p.ID); err != nil {
				fmt.Fprintf(out, "Unpair failed: %v\n", err)
			} else {
				fmt.Fprintln(out, "Printer unpaired.")
			}
		}
	}
}

func parseTriBool(s string) *bool {
	switch strings.ToLower(strings.TrimSpace(s)) {
	case "y", "yes", "true", "1":
		v := true
		return &v
	case "n", "no", "false", "0":
		v := false
		return &v
	default:
		return nil
	}
}
