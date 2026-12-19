//go:build darwin

package nativeui

import (
	"bufio"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"strings"
	"time"

	"github.com/David-BOOM/OpenPrinterDriver/internal/webui"
)

// runPlatform launches the native macOS Cocoa/AppKit desktop UI via built-in
// /usr/bin/osascript -l JavaScript (JXA ObjC.import('Cocoa')) with a 100%
// static script passed on stdin and strict JSON IPC over inherited pipe FDs.
// Falls back automatically to the built-in pure-Go Native TUI when no Aqua
// WindowServer session is active (e.g. SSH or headless CI).
func (a *App) runPlatform(ctx context.Context) error {
	if !hasDarwinGUISession(ctx) {
		return RunTUI(ctx, a.ctrl)
	}
	err := runDarwinCocoaUI(ctx, a.ctrl)
	if err != nil && !errors.Is(err, context.Canceled) {
		// Graceful fallback to native interactive TUI if Cocoa launch fails.
		return RunTUI(ctx, a.ctrl)
	}
	return err
}

func hasDarwinGUISession(ctx context.Context) bool {
	if os.Getenv("SSH_CONNECTION") != "" || os.Getenv("SSH_TTY") != "" {
		return false
	}
	if _, err := os.Stat("/usr/bin/osascript"); err != nil {
		return false
	}
	checkCtx, cancel := context.WithTimeout(ctx, 2*time.Second)
	defer cancel()
	out, err := exec.CommandContext(checkCtx, "/bin/launchctl", "managername").Output()
	if err != nil {
		return false
	}
	return strings.TrimSpace(string(out)) == "Aqua"
}

type darwinUIRequest struct {
	Action        string                    `json:"action"`
	PrinterID     string                    `json:"printer_id,omitempty"`
	JobID         string                    `json:"job_id,omitempty"`
	Host          string                    `json:"host,omitempty"`
	Port          uint16                    `json:"port,omitempty"`
	Transport     string                    `json:"transport,omitempty"`
	Candidate     *webui.DiscoveredPrinter  `json:"candidate,omitempty"`
	CreateOSQueue bool                      `json:"create_os_queue,omitempty"`
	FilePath      string                    `json:"file_path,omitempty"`
	Options       webui.PrintOptions        `json:"options,omitempty"`
	Quirks        webui.UpdateQuirksRequest `json:"quirks,omitempty"`
	Retrust       webui.RetrustRequest      `json:"retrust,omitempty"`
}

type darwinUIResponse struct {
	OK           bool      `json:"ok"`
	Message      string    `json:"message,omitempty"`
	Error        string    `json:"error,omitempty"`
	PromptTitle  string    `json:"prompt_title,omitempty"`
	PromptBody   string    `json:"prompt_body,omitempty"`
	Snapshot     Snapshot  `json:"snapshot"`
	Candidates   []webui.DiscoveredPrinter `json:"candidates,omitempty"`
}

func runDarwinCocoaUI(ctx context.Context, ctrl *Controller) error {
	_ = ctrl.RefreshAll(ctx)

	// Private inherited pipes: FD 3 = Go -> JXA JSON responses, FD 4 = JXA -> Go JSON actions.
	jxaInR, goToJXAW, err := os.Pipe()
	if err != nil {
		return err
	}
	defer jxaInR.Close()
	defer goToJXAW.Close()

	goFromJXAR, jxaOutW, err := os.Pipe()
	if err != nil {
		return err
	}
	defer goFromJXAR.Close()
	defer jxaOutW.Close()

	cmd := exec.CommandContext(ctx, "/usr/bin/osascript", "-l", "JavaScript", "-")
	// 100% static compile-time JXA script passed via stdin — ZERO string interpolation!
	cmd.Stdin = strings.NewReader(darwinCocoaJXAScript)
	cmd.ExtraFiles = []*os.File{jxaInR, jxaOutW}
	cmd.Env = append(os.Environ(), "OPD_JXA_BRIDGE=1")

	if err := cmd.Start(); err != nil {
		return fmt.Errorf("nativeui: start osascript Cocoa UI: %w", err)
	}
	// Close child ends in parent so EOF propagates cleanly on exit.
	_ = jxaInR.Close()
	_ = jxaOutW.Close()

	enc := json.NewEncoder(goToJXAW)
	sendResp := func(r darwinUIResponse) error {
		return enc.Encode(r)
	}

	// Send initial snapshot immediately.
	if err := sendResp(darwinUIResponse{OK: true, Snapshot: ctrl.Snapshot()}); err != nil {
		_ = cmd.Process.Kill()
		_ = cmd.Wait()
		return err
	}

	// Process JSON action requests from the Cocoa UI until it quits or ctx cancels.
	sc := bufio.NewScanner(goFromJXAR)
	sc.Buffer(make([]byte, 4096), 1<<20)
	for sc.Scan() {
		if ctx.Err() != nil {
			break
		}
		var req darwinUIRequest
		if err := json.Unmarshal(sc.Bytes(), &req); err != nil {
			_ = sendResp(darwinUIResponse{OK: false, Error: "invalid action payload", Snapshot: ctrl.Snapshot()})
			continue
		}
		if req.Action == "quit" {
			break
		}
		resp := handleDarwinAction(ctx, ctrl, req)
		if err := sendResp(resp); err != nil {
			break
		}
	}

	_ = goToJXAW.Close()
	_ = goFromJXAR.Close()
	waitErr := cmd.Wait()
	if ctx.Err() != nil {
		return nil
	}
	return waitErr
}

func handleDarwinAction(ctx context.Context, ctrl *Controller, req darwinUIRequest) darwinUIResponse {
	resp := darwinUIResponse{OK: true}
	switch req.Action {
	case "refresh":
		if err := ctrl.RefreshAll(ctx); err != nil {
			resp.OK, resp.Error = false, err.Error()
		}
	case "discover":
		res, err := ctrl.DiscoverPrinters(ctx)
		if err != nil {
			resp.OK, resp.Error = false, err.Error()
		} else if res != nil {
			resp.Candidates = res.Candidates
			resp.Message = fmt.Sprintf("Found %d printer candidate(s).", len(res.Candidates))
		}
	case "probe":
		cand, err := ctrl.ProbePrinter(ctx, req.Host, req.Port, req.Transport)
		if err != nil {
			resp.OK, resp.Error = false, err.Error()
		} else if cand != nil {
			resp.Candidates = []webui.DiscoveredPrinter{*cand}
			resp.Message = fmt.Sprintf("Probed %s (%s).", cand.DisplayName, cand.TierLabel)
		}
	case "pair":
		if req.Candidate == nil {
			resp.OK, resp.Error = false, "candidate is required"
		} else if p, err := ctrl.PairCandidate(ctx, *req.Candidate, req.CreateOSQueue); err != nil {
			resp.OK, resp.Error = false, err.Error()
		} else {
			resp.Message = fmt.Sprintf("Paired %s.", p.DisplayName)
		}
	case "unpair":
		if err := ctrl.UnpairPrinter(ctx, req.PrinterID); err != nil {
			resp.OK, resp.Error = false, err.Error()
		} else {
			resp.Message = "Unpaired printer."
		}
	case "test_page":
		if j, err := ctrl.PrintTestPage(ctx, req.PrinterID); err != nil {
			resp.OK, resp.Error = false, err.Error()
		} else {
			resp.Message = fmt.Sprintf("Queued test page job %s.", j.ID)
		}
	case "direct_print":
		if j, err := ctrl.SubmitDirectPrintFile(ctx, req.PrinterID, req.FilePath, req.Options); err != nil {
			resp.OK, resp.Error = false, err.Error()
		} else {
			resp.Message = fmt.Sprintf("Submitted job %s (%s).", j.ID, j.State)
			if j.ManualDuplex != nil && j.ManualDuplex.WaitingForPass2 {
				resp.PromptTitle, resp.PromptBody = ManualDuplexPrompt(*j)
			}
		}
	case "cancel_job":
		if _, err := ctrl.CancelJob(ctx, req.JobID); err != nil {
			resp.OK, resp.Error = false, err.Error()
		} else {
			resp.Message = "Canceled job."
		}
	case "retry_job":
		if _, err := ctrl.RetryJob(ctx, req.JobID); err != nil {
			resp.OK, resp.Error = false, err.Error()
		} else {
			resp.Message = "Retrying job."
		}
	case "resume_duplex":
		if _, err := ctrl.ResumeManualDuplex(ctx, req.JobID); err != nil {
			resp.OK, resp.Error = false, err.Error()
		} else {
			resp.Message = "Resumed Manual Duplex Pass 2."
		}
	case "confirm_retry":
		if _, err := ctrl.ConfirmRetryJob(ctx, req.JobID); err != nil {
			resp.OK, resp.Error = false, err.Error()
		} else {
			resp.Message = "Confirmed job retry."
		}
	case "retrust":
		if _, err := ctrl.RetrustPrinter(ctx, req.PrinterID, req.Retrust); err != nil {
			resp.OK, resp.Error = false, err.Error()
		} else {
			resp.Message = "Certificate SPKI re-trusted."
		}
	case "install_queue":
		if _, _, err := ctrl.InstallOSQueue(ctx, req.PrinterID, ""); err != nil {
			resp.OK, resp.Error = false, err.Error()
		} else {
			resp.Message = "Installed safe side-by-side macOS CUPS queue."
		}
	case "uninstall_queue":
		if _, _, err := ctrl.UninstallOSQueue(ctx, req.PrinterID); err != nil {
			resp.OK, resp.Error = false, err.Error()
		} else {
			resp.Message = "Removed OpenPrinterDriver macOS CUPS queue."
		}
	case "save_quirks":
		if _, err := ctrl.UpdateQuirks(ctx, req.PrinterID, req.Quirks); err != nil {
			resp.OK, resp.Error = false, err.Error()
		} else {
			resp.Message = "Saved firmware quirks."
		}
	case "diagnose":
		if _, err := ctrl.RefreshDiagnostics(ctx); err != nil {
			resp.OK, resp.Error = false, err.Error()
		} else {
			resp.Message = "OS print diagnostics updated."
		}
	default:
		resp.OK, resp.Error = false, "unknown action"
	}
	resp.Snapshot = ctrl.Snapshot()
	return resp
}

// 100% static compile-time JXA Cocoa/AppKit script — ZERO string interpolation!
// Communicates strictly via newline-delimited JSON on inherited FDs 3 (in) and 4 (out).
const darwinCocoaJXAScript = `
ObjC.import('Cocoa');
ObjC.import('Foundation');

(function () {
  var inFH = $.NSFileHandle.alloc.initWithFileDescriptor(3);
  var outFH = $.NSFileHandle.alloc.initWithFileDescriptor(4);
  var readBuf = "";

  function readJSONLine() {
    while (true) {
      var idx = readBuf.indexOf("\n");
      if (idx >= 0) {
        var line = readBuf.slice(0, idx);
        readBuf = readBuf.slice(idx + 1);
        if (line.length > 0) return JSON.parse(line);
      }
      var chunk = inFH.availableData;
      if (!chunk || chunk.length === 0) return null;
      var s = $.NSString.alloc.initWithDataEncoding(chunk, $.NSUTF8StringEncoding);
      readBuf += ObjC.unwrap(s);
    }
  }

  function rpc(payload) {
    var raw = JSON.stringify(payload) + "\n";
    var ns = $.NSString.stringWithString(raw).dataUsingEncoding($.NSUTF8StringEncoding);
    outFH.writeData(ns);
    if (payload.action === "quit") return null;
    return readJSONLine();
  }

  function alertInfo(title, body) {
    var a = $.NSAlert.alloc.init;
    a.messageText = title || "OpenPrinterDriver";
    a.informativeText = body || "";
    a.addButtonWithTitle("OK");
    a.runModal;
  }

  function alertConfirm(title, body, okBtn) {
    var a = $.NSAlert.alloc.init;
    a.messageText = title || "Confirm";
    a.informativeText = body || "";
    a.alertStyle = $.NSAlertStyleWarning;
    a.addButtonWithTitle(okBtn || "Confirm");
    a.addButtonWithTitle("Cancel");
    return a.runModal === $.NSAlertFirstButtonReturn;
  }

  var state = readJSONLine();
  if (!state) return;

  var app = $.NSApplication.sharedApplication;
  app.setActivationPolicy($.NSApplicationActivationPolicyRegular);

  var win = $.NSWindow.alloc.initWithContentRectStyleMaskBackingDefer(
    $.NSMakeRect(120, 120, 860, 560),
    $.NSWindowStyleMaskTitled | $.NSWindowStyleMaskClosable | $.NSWindowStyleMaskMiniaturizable | $.NSWindowStyleMaskResizable,
    $.NSBackingStoreBuffered,
    false
  );
  win.title = "OpenPrinterDriver — Native macOS Print Manager";

  var tabView = $.NSTabView.alloc.initWithFrame($.NSMakeRect(14, 52, 832, 492));
  tabView.autoresizingMask = $.NSViewWidthSizable | $.NSViewHeightSizable;

  function makeTextTab(label) {
    var item = $.NSTabViewItem.alloc.initWithIdentifier(label);
    item.label = label;
    var scroll = $.NSScrollView.alloc.initWithFrame($.NSMakeRect(8, 8, 804, 444));
    scroll.hasVerticalScroller = true;
    scroll.autoresizingMask = $.NSViewWidthSizable | $.NSViewHeightSizable;
    var tv = $.NSTextView.alloc.initWithFrame($.NSMakeRect(0, 0, 804, 444));
    tv.editable = false;
    tv.font = $.NSFont.monospacedSystemFontOfSizeWeight(12, $.NSFontWeightRegular);
    scroll.documentView = tv;
    item.view = scroll;
    tabView.addTabViewItem(item);
    return tv;
  }

  var tvPrinters = makeTextTab("Printers");
  var tvJobs = makeTextTab("Jobs");
  var tvDiag = makeTextTab("OS Diagnostics");

  function renderSnapshot(resp) {
    if (!resp || !resp.snapshot) return;
    state = resp;
    var snap = resp.snapshot;
    var pLines = ["OpenPrinterDriver " + (snap.AppVersion || "") + " (IPP :" + (snap.IPPPort || 16310) + ")", ""];
    var printers = snap.Printers || [];
    if (printers.length === 0) {
      pLines.push("No paired printers yet. Click 'Discover / Add' below.");
    } else {
      printers.forEach(function (p, i) {
        pLines.push((i + 1) + ". " + p.display_name + "  [" + (p.health ? p.health.state : "unknown") + "]");
        if (p.os_queue_active) pLines.push("   OS Queue: " + p.os_queue_name);
        if (p.health && p.health.ip_auto_healed) pLines.push("   Auto-healed IP -> " + (p.health.current_host || ""));
      });
    }
    tvPrinters.string = pLines.join("\n");

    var jLines = [];
    var jobs = snap.Jobs || [];
    if (jobs.length === 0) {
      jLines.push("No active or recent print jobs.");
    } else {
      jobs.forEach(function (j, i) {
        jLines.push((i + 1) + ". [" + j.id + "] " + j.document_name + " on " + j.printer_name + " — " + j.state + " (" + j.progress_pct + "%)");
        if (j.manual_duplex && j.manual_duplex.waiting_for_pass2) {
          jLines.push("   * PASS 1 DONE — Click 'Continue Duplex Pass 2' below.");
        }
      });
    }
    tvJobs.string = jLines.join("\n");

    var dLines = [];
    if (snap.Diagnostics && snap.Diagnostics.queues) {
      snap.Diagnostics.queues.forEach(function (q) {
        dLines.push("- " + q.name + " | Port: " + q.port + " | Status: " + q.status + (q.recommendation ? " | " + q.recommendation : ""));
      });
    } else {
      dLines.push("Click 'Diagnostics' to run a read-only macOS CUPS queue inspection.");
    }
    tvDiag.string = dLines.join("\n");
  }

  ObjC.registerSubclass({
    name: 'OPDActionTarget',
    superclass: 'NSObject',
    methods: {
      'onRefresh:': { types: ['void', ['id']], implementation: function () { renderSnapshot(rpc({ action: "refresh" })); } },
      'onDiscover:': { types: ['void', ['id']], implementation: function () {
        var res = rpc({ action: "discover" });
        renderSnapshot(res);
        var cands = (res && res.candidates) ? res.candidates : [];
        if (cands.length === 0) { alertInfo("Discovery", "No LAN printers discovered."); return; }
        var c = cands[0];
        var body = "Candidate: " + c.display_name + " (" + c.tier_label + ")" + (c.spki_fingerprint ? "\nSPKI: " + c.spki_fingerprint : "") + (c.tier_warning ? "\nWARNING: " + c.tier_warning : "");
        if (alertConfirm("Pair Discovered Printer?", body, "Pair Printer")) {
          var pr = rpc({ action: "pair", candidate: c, create_os_queue: false });
          renderSnapshot(pr);
          if (pr && !pr.ok) alertInfo("Pair Failed", pr.error);
        }
      } },
      'onDirectPrint:': { types: ['void', ['id']], implementation: function () {
        var printers = (state.snapshot && state.snapshot.Printers) ? state.snapshot.Printers : [];
        if (printers.length === 0) { alertInfo("Direct Print", "Pair a printer first."); return; }
        var panel = $.NSOpenPanel.openPanel;
        panel.canChooseFiles = true;
        panel.canChooseDirectories = false;
        panel.allowsMultipleSelection = false;
        if (panel.runModal === $.NSModalResponseOK) {
          var path = ObjC.unwrap(panel.URL.path);
          var r = rpc({ action: "direct_print", printer_id: printers[0].id, file_path: path, options: { color_mode: "color", dither_mode: "floyd-steinberg", duplex: "one-sided", nup: 1, media: "Letter", copies: 1, quality: 4 } });
          renderSnapshot(r);
          if (r && r.prompt_title) alertInfo(r.prompt_title, r.prompt_body);
          else if (r && !r.ok) alertInfo("Direct Print Failed", r.error);
          else if (r && r.message) alertInfo("Direct Print", r.message);
        }
      } },
      'onTestPage:': { types: ['void', ['id']], implementation: function () {
        var printers = (state.snapshot && state.snapshot.Printers) ? state.snapshot.Printers : [];
        if (printers.length === 0) { alertInfo("Test Page", "Pair a printer first."); return; }
        var r = rpc({ action: "test_page", printer_id: printers[0].id });
        renderSnapshot(r);
        alertInfo("Test Page", r && r.ok ? r.message : (r ? r.error : "Failed"));
      } },
      'onDiagnose:': { types: ['void', ['id']], implementation: function () {
        renderSnapshot(rpc({ action: "diagnose" }));
        tabView.selectTabViewItemAtIndex(2);
      } },
      'onResumeDuplex:': { types: ['void', ['id']], implementation: function () {
        var jobs = (state.snapshot && state.snapshot.Jobs) ? state.snapshot.Jobs : [];
        var waiting = null;
        for (var i = 0; i < jobs.length; i++) {
          if (jobs[i].manual_duplex && jobs[i].manual_duplex.waiting_for_pass2) { waiting = jobs[i]; break; }
        }
        if (!waiting) { alertInfo("Manual Duplex", "No job is currently waiting for Manual Duplex Pass 2."); return; }
        var edge = waiting.manual_duplex.flip_edge === "short" ? "TOP-TO-BOTTOM (short edge)" : "LEFT-TO-RIGHT (long edge)";
        var msg = "Flip the printed stack " + edge + (waiting.manual_duplex.odd_page_count ? " and remove the last odd sheet before reloading." : " and reload into the input tray.");
        if (alertConfirm("Continue Manual Duplex Pass 2?", msg, "Continue Pass 2")) {
          var r = rpc({ action: "resume_duplex", job_id: waiting.id });
          renderSnapshot(r);
          alertInfo("Manual Duplex", r && r.ok ? r.message : (r ? r.error : "Failed"));
        }
      } },
      'onQuit:': { types: ['void', ['id']], implementation: function () {
        rpc({ action: "quit" });
        app.terminate(null);
      } }
    }
  });

  var target = $.OPDActionTarget.alloc.init;
  function addBtn(title, x, w, sel) {
    var b = $.NSButton.alloc.initWithFrame($.NSMakeRect(x, 12, w, 30));
    b.title = title;
    b.bezelStyle = $.NSBezelStyleRounded;
    b.target = target;
    b.action = sel;
    win.contentView.addSubview(b);
  }

  win.contentView.addSubview(tabView);
  addBtn("Refresh", 14, 84, "onRefresh:");
  addBtn("Discover / Add", 104, 124, "onDiscover:");
  addBtn("Direct Print...", 234, 118, "onDirectPrint:");
  addBtn("Test Page", 358, 92, "onTestPage:");
  addBtn("Duplex Pass 2", 456, 120, "onResumeDuplex:");
  addBtn("Diagnostics", 582, 104, "onDiagnose:");
  addBtn("Quit", 756, 90, "onQuit:");

  renderSnapshot(state);
  win.center;
  win.makeKeyAndOrderFront(null);
  app.activateIgnoringOtherApps(true);
  app.run;
})();
`
