package osprint

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
	"time"

	"github.com/David-BOOM/OpenPrinterDriver/internal/security"
)

func TestCommandInjectionRegressionSuite(t *testing.T) {
	malicious := []string{
		"$(calc)",
		"`id`",
		`"; Remove-Printer *`,
		"--delete-all",
		"-v evil",
		`..\foo`,
		"foo/../bar",
		"foo\r\nbar",
		"foo\x00bar",
		"foo; Remove-Printer -Name *",
		"foo | calc",
		"foo & calc",
		"foo > C:\\evil",
		"foo'bar",
		`foo"bar`,
	}

	stateDir := filepath.Join(t.TempDir(), "state")
	qm, err := NewQueueManager(Options{StateDir: stateDir, DryRun: true})
	if err != nil {
		t.Fatalf("NewQueueManager: %v", err)
	}

	for _, bad := range malicious {
		// QueueName injection rejected before any exec boundary.
		spec := QueueSpec{
			PrinterID:   "hp-smart-tank-580",
			QueueName:   bad,
			DisplayName: "HP Smart Tank 580",
			IPPURL:      "http://127.0.0.1:16310/ipp/printers/hp-smart-tank-580",
		}
		if _, err := qm.InstallQueue(context.Background(), spec); !errors.Is(err, ErrInvalidSpec) {
			t.Errorf("InstallQueue(QueueName=%q) = %v, want ErrInvalidSpec", bad, err)
		}
		if _, err := BuildWindowsInstallEnv(spec); !errors.Is(err, ErrInvalidSpec) {
			t.Errorf("BuildWindowsInstallEnv(QueueName=%q) = %v, want ErrInvalidSpec", bad, err)
		}
		if _, err := BuildCUPSInstallArgs(spec); !errors.Is(err, ErrInvalidSpec) {
			t.Errorf("BuildCUPSInstallArgs(QueueName=%q) = %v, want ErrInvalidSpec", bad, err)
		}
		if _, err := qm.UninstallQueue(context.Background(), bad); !errors.Is(err, ErrInvalidSpec) {
			t.Errorf("UninstallQueue(%q) = %v, want ErrInvalidSpec", bad, err)
		}

		// PrinterID / slug injection rejected.
		badSlugSpec := QueueSpec{
			PrinterID:   bad,
			QueueName:   "opd-hp-580",
			DisplayName: "HP Smart Tank 580",
			IPPURL:      "http://127.0.0.1:16310/ipp/printers/hp-580",
		}
		if _, err := BuildWindowsInstallEnv(badSlugSpec); !errors.Is(err, ErrInvalidSpec) {
			t.Errorf("BuildWindowsInstallEnv(PrinterID=%q) = %v, want ErrInvalidSpec", bad, err)
		}
		if _, err := BuildCUPSInstallArgs(badSlugSpec); !errors.Is(err, ErrInvalidSpec) {
			t.Errorf("BuildCUPSInstallArgs(PrinterID=%q) = %v, want ErrInvalidSpec", bad, err)
		}

		// DisplayName injection rejected.
		badDispSpec := QueueSpec{
			PrinterID:   "hp-580",
			QueueName:   "opd-hp-580",
			DisplayName: bad,
			IPPURL:      "http://127.0.0.1:16310/ipp/printers/hp-580",
		}
		if _, err := BuildWindowsInstallEnv(badDispSpec); !errors.Is(err, ErrInvalidSpec) {
			t.Errorf("BuildWindowsInstallEnv(DisplayName=%q) = %v, want ErrInvalidSpec", bad, err)
		}
		if _, err := BuildCUPSInstallArgs(badDispSpec); !errors.Is(err, ErrInvalidSpec) {
			t.Errorf("BuildCUPSInstallArgs(DisplayName=%q) = %v, want ErrInvalidSpec", bad, err)
		}
	}
}

func TestLoopbackURLValidators(t *testing.T) {
	goodIPP := []string{
		"http://127.0.0.1:16310/ipp/printers/hp-smart-tank-580",
		"https://127.0.0.1:16312/ipp/printers/brother_hl-2350",
	}
	for _, u := range goodIPP {
		if err := ValidateLoopbackIPPURL(u); err != nil {
			t.Errorf("ValidateLoopbackIPPURL(%q) = %v, want nil", u, err)
		}
	}

	badIPP := []string{
		"",
		"http://localhost:16310/ipp/printers/hp-580",
		"http://192.168.1.50:631/ipp/printers/hp-580",
		"http://169.254.169.254:80/ipp/printers/hp-580",
		"http://[::1]:16310/ipp/printers/hp-580",
		"ipp://127.0.0.1:16310/ipp/printers/hp-580",
		"file:///etc/passwd",
		"http://127.0.0.1/ipp/printers/hp-580",
		"http://127.0.0.1:16310/ipp/printers/hp-580?evil=1",
		"http://127.0.0.1:16310/ipp/printers/../admin",
		"http://user@127.0.0.1:16310/ipp/printers/hp-580",
		"http://127.0.0.1:16310/other/hp-580",
		"http://127.0.0.1:16310/ipp/printers/$(calc)",
	}
	for _, u := range badIPP {
		if err := ValidateLoopbackIPPURL(u); !errors.Is(err, ErrInvalidLoopbackURL) {
			t.Errorf("ValidateLoopbackIPPURL(%q) = %v, want ErrInvalidLoopbackURL", u, err)
		}
	}

	goodBrowser := []string{
		"http://127.0.0.1:16311/",
		"http://127.0.0.1:16311/auth/redeem?code=0123456789abcdef0123456789abcdef",
	}
	for _, u := range goodBrowser {
		if err := ValidateLoopbackBrowserURL(u); err != nil {
			t.Errorf("ValidateLoopbackBrowserURL(%q) = %v, want nil", u, err)
		}
	}

	badBrowser := []string{
		"",
		"https://127.0.0.1:16311/",
		"http://evil.com/",
		"http://localhost:16311/",
		"file:///C:/Windows/System32/calc.exe",
		"javascript:alert(1)",
		"http://127.0.0.1:16311/$(calc)",
		"http://127.0.0.1:16311/?a=1&calc",
		"http://127.0.0.1:16311/\r\ncalc",
	}
	for _, u := range badBrowser {
		if err := ValidateLoopbackBrowserURL(u); !errors.Is(err, ErrInvalidLoopbackURL) {
			t.Errorf("ValidateLoopbackBrowserURL(%q) = %v, want ErrInvalidLoopbackURL", u, err)
		}
		if err := OpenBrowser(u); !errors.Is(err, ErrInvalidLoopbackURL) {
			t.Errorf("OpenBrowser(%q) = %v, want ErrInvalidLoopbackURL", u, err)
		}
	}
}

func TestOwnershipManifestF6Guard(t *testing.T) {
	stateDir := filepath.Join(t.TempDir(), "state")
	m := NewManifest(stateDir)
	if err := m.Load(); err != nil {
		t.Fatalf("Load empty: %v", err)
	}

	// Record one OpenPrinterDriver-owned queue.
	rec := OwnedQueueRecord{
		PrinterID:   "hp-smart-tank-660",
		QueueName:   "OpenPrinterDriver HP 660",
		DisplayName: "OpenPrinterDriver HP 660",
		IPPURL:      "http://127.0.0.1:16310/ipp/printers/hp-smart-tank-660",
		Comment:     OwnershipComment("hp-smart-tank-660"),
		OS:          runtime.GOOS,
	}
	if err := m.RecordQueue(rec); err != nil {
		t.Fatalf("RecordQueue: %v", err)
	}

	// Reload from disk and verify schema_version=1 persistence.
	m2 := NewManifest(stateDir)
	if err := m2.Load(); err != nil {
		t.Fatalf("Reload manifest: %v", err)
	}
	if !m2.IsOwnedQueue(rec.QueueName) {
		t.Fatalf("owned queue missing after reload")
	}

	// F6 Invariant: refusing to uninstall a pre-existing user printer NOT in owned_queues.json!
	qm, err := NewQueueManager(Options{StateDir: stateDir, DryRun: true})
	if err != nil {
		t.Fatalf("NewQueueManager: %v", err)
	}

	preExisting := []string{
		"HP000000 (HP Smart Tank 660-670 series)",
		"Microsoft Print to PDF",
		"HP Smart Tank 660",
	}
	for _, q := range preExisting {
		_, err := qm.UninstallQueue(context.Background(), q)
		if err == nil {
			t.Fatalf("UninstallQueue(%q) succeeded for unowned printer!", q)
		}
		// Note: names with parentheses fail ValidateQueueName (ErrInvalidSpec), valid unowned names fail ErrNotOwned.
		if !errors.Is(err, ErrNotOwned) && !errors.Is(err, ErrInvalidSpec) {
			t.Errorf("UninstallQueue(%q) got unexpected error %v", q, err)
		}
	}

	// Specifically verify valid-syntax unowned name triggers ErrNotOwned!
	if _, err := qm.UninstallQueue(context.Background(), "HP Smart Tank 660"); !errors.Is(err, ErrNotOwned) {
		t.Errorf("valid unowned queue got %v, want ErrNotOwned", err)
	}

	// DryRun uninstall of the OWNED queue succeeds and plans exact non-destructive removal.
	if runtime.GOOS == "windows" {
		res, err := qm.UninstallQueue(context.Background(), rec.QueueName)
		if err != nil {
			t.Fatalf("DryRun UninstallQueue(owned): %v", err)
		}
		if !res.DryRun || len(res.Actions) != 1 {
			t.Fatalf("unexpected DryRun uninstall result: %+v", res)
		}
		if res.Actions[0].Env["OPD_QUEUE_NAME"] != rec.QueueName || res.Actions[0].Env["OPD_TAG_PREFIX"] != OwnershipTagPrefix {
			t.Errorf("unexpected env map: %+v", res.Actions[0].Env)
		}
	}

	// Corrupt manifest detection (written with private ACL so Load parses schema).
	corruptDir := filepath.Join(t.TempDir(), "corrupt")
	if err := security.EnsurePrivateDir(corruptDir); err != nil {
		t.Fatal(err)
	}
	if err := security.WritePrivateFileAtomic(filepath.Join(corruptDir, ManifestFileName), []byte(`{"schema_version":99}`)); err != nil {
		t.Fatal(err)
	}
	if err := NewManifest(corruptDir).Load(); !errors.Is(err, ErrCorruptManifest) {
		t.Errorf("wrong schema_version got %v, want ErrCorruptManifest", err)
	}

	// Unprotected manifest permissions must be rejected by OpenPrivateFile (DiD #1/#2).
	insecureDir := filepath.Join(t.TempDir(), "insecure")
	if err := os.MkdirAll(insecureDir, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(insecureDir, ManifestFileName), []byte(`{"schema_version":1,"queues":[]}`), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := NewManifest(insecureDir).Load(); !errors.Is(err, security.ErrInsecurePermissions) {
		t.Errorf("unprotected manifest got %v, want ErrInsecurePermissions", err)
	}
}

func TestDryRunAndCrossPlatformGenerators(t *testing.T) {
	// 1. Windows env binding (zero PowerShell interpolation).
	winSpec := QueueSpec{
		PrinterID:   "hp-580",
		QueueName:   "HP Smart Tank 580 OPD",
		DisplayName: "HP Smart Tank 580 OPD",
		IPPURL:      "http://127.0.0.1:16310/ipp/printers/hp-580",
	}
	winEnv, err := BuildWindowsInstallEnv(winSpec)
	if err != nil {
		t.Fatalf("BuildWindowsInstallEnv: %v", err)
	}
	if winEnv["OPD_QUEUE_NAME"] != winSpec.QueueName ||
		winEnv["OPD_IPP_URL"] != winSpec.IPPURL ||
		winEnv["OPD_COMMENT"] != "Managed by OpenPrinterDriver (hp-580)" {
		t.Errorf("unexpected Windows env map: %+v", winEnv)
	}

	// 2. CUPS discrete argv array (macOS/Linux).
	cupsSpec := QueueSpec{
		PrinterID:   "hp-580",
		QueueName:   "opd-hp-580",
		DisplayName: "HP Smart Tank 580",
		IPPURL:      "http://127.0.0.1:16310/ipp/printers/hp-580",
	}
	cupsArgs, err := BuildCUPSInstallArgs(cupsSpec)
	if err != nil {
		t.Fatalf("BuildCUPSInstallArgs: %v", err)
	}
	wantArgs := []string{
		"-p", "opd-hp-580",
		"-E",
		"-v", "http://127.0.0.1:16310/ipp/printers/hp-580",
		"-m", "everywhere",
		"-D", "HP Smart Tank 580",
		"-L", "Managed by OpenPrinterDriver (hp-580)",
	}
	if strings.Join(cupsArgs, "\x00") != strings.Join(wantArgs, "\x00") {
		t.Errorf("BuildCUPSInstallArgs = %#v, want %#v", cupsArgs, wantArgs)
	}
	// Non-opd CUPS queue ID MUST be rejected.
	badCUPS := cupsSpec
	badCUPS.QueueName = "existing-user-printer"
	if _, err := BuildCUPSInstallArgs(badCUPS); !errors.Is(err, ErrInvalidSpec) {
		t.Errorf("non-opd CUPS queue got %v, want ErrInvalidSpec", err)
	}

	// 3. macOS LaunchAgent plist generation.
	plist, err := RenderLaunchAgentPlist(ServiceConfig{
		BinaryPath: "/usr/local/bin/openprinterd",
		StateDir:   "/Users/alice/Library/Application Support/OpenPrinterDriver",
		IPPPort:    16310,
		UIPort:     16311,
	})
	if err != nil {
		t.Fatalf("RenderLaunchAgentPlist: %v", err)
	}
	for _, want := range []string{
		DarwinLaunchAgentLabel,
		"<string>/usr/local/bin/openprinterd</string>",
		"<string>run</string>",
		"<key>KeepAlive</key>",
		"<key>RunAtLoad</key>",
		"<true/>",
	} {
		if !strings.Contains(plist, want) {
			t.Errorf("LaunchAgent plist missing %q:\n%s", want, plist)
		}
	}

	// 4. Linux systemd --user unit generation.
	unit, err := RenderSystemdUserUnit(ServiceConfig{
		BinaryPath: "/usr/local/bin/openprinterd",
		StateDir:   "/home/alice/.local/state/openprinterd",
		IPPPort:    16310,
		UIPort:     16311,
	})
	if err != nil {
		t.Fatalf("RenderSystemdUserUnit: %v", err)
	}
	for _, want := range []string{
		"ExecStart=/usr/local/bin/openprinterd run --ipp-port 16310 --ui-port 16311 --state-dir /home/alice/.local/state/openprinterd",
		"Restart=on-failure",
		"NoNewPrivileges=true",
		"WantedBy=default.target",
	} {
		if !strings.Contains(unit, want) {
			t.Errorf("systemd unit missing %q:\n%s", want, unit)
		}
	}

	// Newline/shell injection in BinaryPath MUST fail before unit generation.
	if _, err := RenderSystemdUserUnit(ServiceConfig{BinaryPath: "/bin/opd\nExecStartPost=/bin/evil"}); !errors.Is(err, ErrInvalidSpec) {
		t.Errorf("newline injection in BinaryPath got %v, want ErrInvalidSpec", err)
	}

	// 5. DryRun QueueManager & ServiceManager never mutate OS state.
	stateDir := filepath.Join(t.TempDir(), "dryrun")
	qm, err := NewQueueManager(Options{StateDir: stateDir, DryRun: true})
	if err != nil {
		t.Fatalf("NewQueueManager: %v", err)
	}
	spec := winSpec
	if runtime.GOOS != "windows" {
		spec = cupsSpec
	}
	res, err := qm.InstallQueue(context.Background(), spec)
	if err != nil {
		t.Fatalf("DryRun InstallQueue: %v", err)
	}
	if !res.DryRun || len(res.Actions) == 0 {
		t.Fatalf("expected DryRun action plan, got %+v", res)
	}
	// Verify DryRun did NOT persist queue into manifest.
	owned, err := qm.ListOwnedQueues()
	if err != nil || len(owned) != 0 {
		t.Fatalf("DryRun unexpectedly mutated owned manifest: %+v, err=%v", owned, err)
	}

	sm, err := NewServiceManager(Options{StateDir: stateDir, DryRun: true})
	if err != nil {
		t.Fatalf("NewServiceManager: %v", err)
	}
	binPath := filepath.Join(stateDir, "openprinterd.exe")
	sRes, err := sm.InstallService(context.Background(), ServiceConfig{BinaryPath: binPath, StateDir: stateDir})
	if err != nil {
		t.Fatalf("DryRun InstallService: %v", err)
	}
	if !sRes.DryRun || len(sRes.Actions) == 0 {
		t.Fatalf("expected DryRun service actions, got %+v", sRes)
	}
}

func TestDiagnosticParsers(t *testing.T) {
	owned := map[string]OwnedQueueRecord{
		"OPD HP 660": {QueueName: "OPD HP 660", PrinterID: "hp-660"},
	}

	// Windows JSON array with WSD queue + OPD-owned queue.
	winJSON := `[
		{"Name":"HP000000 (HP Smart Tank 660-670 series)","DriverName":"HP Smart Tank 660-670 series PCL-3","PortName":"WSD-12345678-abcd","PortDesc":"WSD Port","Comment":"","PrinterStatus":"Normal"},
		{"Name":"OPD HP 660","DriverName":"Microsoft IPP Class Driver","PortName":"http://127.0.0.1:16310/ipp/printers/hp-660","PortDesc":"IPP","Comment":"Managed by OpenPrinterDriver (hp-660)","PrinterStatus":"Normal"}
	]`
	winQueues, err := ParseWindowsPrintersJSON([]byte(winJSON), owned)
	if err != nil {
		t.Fatalf("ParseWindowsPrintersJSON: %v", err)
	}
	if len(winQueues) != 2 {
		t.Fatalf("got %d queues, want 2", len(winQueues))
	}
	if !winQueues[0].IsWSD || winQueues[0].IsOwned {
		t.Errorf("queue 0 WSD/owned mismatch: %+v", winQueues[0])
	}
	if winQueues[1].IsWSD || !winQueues[1].IsOwned {
		t.Errorf("queue 1 WSD/owned mismatch: %+v", winQueues[1])
	}

	// PowerShell single-object JSON quirk handled cleanly.
	singleJSON := `{"Name":"Solo Printer","DriverName":"Generic","PortName":"WSD-9999","PortDesc":"WSD","Comment":"","PrinterStatus":"Offline"}`
	solo, err := ParseWindowsPrintersJSON([]byte(singleJSON), nil)
	if err != nil || len(solo) != 1 || !solo[0].IsWSD {
		t.Errorf("single-object JSON parse failed: %+v, err=%v", solo, err)
	}

	// CUPS lpstat parser.
	vOut := "device for opd-hp-580: http://127.0.0.1:16310/ipp/printers/hp-580\ndevice for office-raw: socket://192.168.1.44:9100\n"
	pOut := "printer opd-hp-580 is idle. enabled since Tue\nprinter office-raw disabled since Mon -\n"
	cupsQueues := ParseLPStatOutput(vOut, pOut, map[string]OwnedQueueRecord{"opd-hp-580": {QueueName: "opd-hp-580"}})
	if len(cupsQueues) != 2 {
		t.Fatalf("ParseLPStatOutput got %d queues, want 2", len(cupsQueues))
	}
	if !cupsQueues[0].IsOwned || cupsQueues[1].IsOwned {
		t.Errorf("CUPS ownership detection wrong: %+v", cupsQueues)
	}
	if !strings.Contains(cupsQueues[1].Recommendation, "DHCP") {
		t.Errorf("expected DHCP recommendation for static socket:// queue: %+v", cupsQueues[1])
	}
}

func TestReadOnlyDiagnoseSmoke(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
	defer cancel()

	qm, err := NewQueueManager(Options{StateDir: filepath.Join(t.TempDir(), "diag"), DryRun: true})
	if err != nil {
		t.Fatalf("NewQueueManager: %v", err)
	}
	report, err := qm.Diagnose(ctx)
	if err != nil {
		t.Fatalf("Diagnose: %v", err)
	}
	if report.Platform.OS != runtime.GOOS || report.Platform.Arch != runtime.GOARCH {
		t.Errorf("unexpected platform info: %+v", report.Platform)
	}
	if report.CheckedAt.IsZero() {
		t.Errorf("CheckedAt was zero")
	}
}
