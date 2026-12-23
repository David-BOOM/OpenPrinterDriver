//go:build windows

package osprint

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strconv"
	"strings"
	"time"
	"unsafe"

	"golang.org/x/sys/windows"
	"golang.org/x/sys/windows/registry"
	"golang.org/x/sys/windows/svc"
	"golang.org/x/sys/windows/svc/mgr"

	"github.com/David-BOOM/OpenPrinterDriver/internal/security"
)

// Compile-time constant PowerShell scripts (ZERO string interpolation!).
// All dynamic queue values are passed exclusively via child process env vars
// (OPD_QUEUE_NAME, OPD_IPP_URL, OPD_COMMENT, OPD_TAG_PREFIX).
const (
	psInstallQueueScript = `$ErrorActionPreference = 'Stop'
$name = $env:OPD_QUEUE_NAME
$url  = $env:OPD_IPP_URL
$cmt  = $env:OPD_COMMENT
if ([string]::IsNullOrWhiteSpace($name) -or [string]::IsNullOrWhiteSpace($url)) { throw 'Missing required OPD environment variables.' }
$existing = Get-Printer -Name $name -ErrorAction SilentlyContinue
if ($null -ne $existing) {
  if ($null -ne $existing.Comment -and $existing.Comment.StartsWith('Managed by OpenPrinterDriver')) {
    Set-Printer -Name $name -Comment $cmt
    exit 0
  }
  throw 'Refusing to overwrite pre-existing non-OPD printer queue.'
}
Add-Printer -IppURL $url -Name $name
Set-Printer -Name $name -Comment $cmt`

	psUninstallQueueScript = `$ErrorActionPreference = 'Stop'
$name = $env:OPD_QUEUE_NAME
$tag  = $env:OPD_TAG_PREFIX
if ([string]::IsNullOrWhiteSpace($name) -or [string]::IsNullOrWhiteSpace($tag)) { throw 'Missing required OPD environment variables.' }
$p = Get-Printer -Name $name -ErrorAction SilentlyContinue
if ($null -eq $p) { exit 0 }
if ($null -eq $p.Comment -or -not $p.Comment.StartsWith($tag)) {
  throw 'Refusing to remove printer without OpenPrinterDriver ownership tag.'
}
Remove-Printer -Name $name`

	psDiagnosePrintersScript = `$ErrorActionPreference = 'SilentlyContinue'
$ports = @{}
Get-PrinterPort | ForEach-Object { $ports[$_.Name] = [string]$_.Description }
$items = @(Get-Printer | ForEach-Object {
  [PSCustomObject]@{
    Name          = [string]$_.Name
    DriverName    = [string]$_.DriverName
    PortName      = [string]$_.PortName
    PortDesc      = [string]$ports[$_.PortName]
    Comment       = [string]$_.Comment
    PrinterStatus = [string]$_.PrinterStatus
  }
})
ConvertTo-Json -InputObject $items -Depth 3 -Compress`
)

var (
	modShell32       = windows.NewLazySystemDLL("shell32.dll")
	procShellExecute = modShell32.NewProc("ShellExecuteW")
)

type windowsQueueManager struct {
	opts     Options
	manifest *Manifest
}

func newPlatformQueueManager(opts Options, m *Manifest) QueueManager {
	return &windowsQueueManager{opts: opts, manifest: m}
}

func (w *windowsQueueManager) PlatformInfo(_ context.Context) PlatformInfo {
	requireIPPS, wppActive := readWindowsPrintPolicies()
	return PlatformInfo{
		OS:          runtime.GOOS,
		Arch:        runtime.GOARCH,
		RequireIPPS: requireIPPS,
		WPPActive:   wppActive,
		CUPSRunning: false,
		HasAdmin:    isWindowsElevated(),
	}
}

func (w *windowsQueueManager) InstallQueue(ctx context.Context, spec QueueSpec) (*ActionResult, error) {
	envMap, err := BuildWindowsInstallEnv(spec)
	if err != nil {
		return nil, err
	}

	action := PlannedAction{
		Description: fmt.Sprintf("Install Windows IPP queue %q -> %s (Microsoft IPP Class Driver)", spec.QueueName, spec.IPPURL),
		Command:     "powershell.exe",
		Args:        []string{"-NoProfile", "-NonInteractive", "-Command", psInstallQueueScript},
		Env:         envMap,
	}
	if w.opts.DryRun {
		return &ActionResult{DryRun: true, Actions: []PlannedAction{action}}, nil
	}
	if !isWindowsElevated() {
		return nil, fmt.Errorf("%w: installing Windows print queue %q requires Administrator privileges (or use 'openprinterd run --open-ui' for zero-admin portable printing)", ErrElevationRequired, spec.QueueName)
	}

	if _, err := runStaticPowerShell(ctx, psInstallQueueScript, envMap); err != nil {
		return nil, fmt.Errorf("osprint: install Windows queue %q: %w", spec.QueueName, err)
	}

	display := spec.DisplayName
	if display == "" {
		display = spec.QueueName
	}
	rec := OwnedQueueRecord{
		PrinterID:   spec.PrinterID,
		QueueName:   spec.QueueName,
		DisplayName: display,
		IPPURL:      spec.IPPURL,
		Comment:     OwnershipComment(spec.PrinterID),
		OS:          runtime.GOOS,
		CreatedAt:   time.Now().UTC(),
	}
	if err := w.manifest.RecordQueue(rec); err != nil {
		return nil, err
	}
	return &ActionResult{DryRun: false, Actions: []PlannedAction{action}}, nil
}

func (w *windowsQueueManager) UninstallQueue(ctx context.Context, queueName string) (*ActionResult, error) {
	envMap, err := BuildWindowsUninstallEnv(queueName)
	if err != nil {
		return nil, err
	}
	// F6 Invariant Gate 1: Queue MUST exist in our ownership manifest.
	if !w.manifest.IsOwnedQueue(queueName) {
		return nil, fmt.Errorf("%w: %q is not tracked in %s", ErrNotOwned, queueName, ManifestFileName)
	}

	action := PlannedAction{
		Description: fmt.Sprintf("Remove OpenPrinterDriver-owned Windows queue %q (verified comment tag)", queueName),
		Command:     "powershell.exe",
		Args:        []string{"-NoProfile", "-NonInteractive", "-Command", psUninstallQueueScript},
		Env:         envMap,
	}
	if w.opts.DryRun {
		return &ActionResult{DryRun: true, Actions: []PlannedAction{action}}, nil
	}
	if !isWindowsElevated() {
		return nil, fmt.Errorf("%w: removing Windows print queue %q requires Administrator privileges", ErrElevationRequired, queueName)
	}

	// F6 Invariant Gate 2: Static PowerShell script also checks Comment.StartsWith("Managed by OpenPrinterDriver").
	if _, err := runStaticPowerShell(ctx, psUninstallQueueScript, envMap); err != nil {
		if strings.Contains(err.Error(), "without OpenPrinterDriver ownership tag") {
			return nil, fmt.Errorf("%w: %v", ErrNotOwned, err)
		}
		return nil, fmt.Errorf("osprint: uninstall Windows queue %q: %w", queueName, err)
	}
	if err := w.manifest.RemoveQueue(queueName); err != nil {
		return nil, err
	}
	return &ActionResult{DryRun: false, Actions: []PlannedAction{action}}, nil
}

func (w *windowsQueueManager) UninstallAllOwned(ctx context.Context) (*ActionResult, error) {
	queues := w.manifest.ListQueues()
	combined := &ActionResult{DryRun: w.opts.DryRun}
	for _, q := range queues {
		res, err := w.UninstallQueue(ctx, q.QueueName)
		if err != nil {
			return combined, err
		}
		combined.Actions = append(combined.Actions, res.Actions...)
	}
	return combined, nil
}

func (w *windowsQueueManager) ListOwnedQueues() ([]OwnedQueueRecord, error) {
	return w.manifest.ListQueues(), nil
}

func (w *windowsQueueManager) Diagnose(ctx context.Context) (*DiagnosticReport, error) {
	info := w.PlatformInfo(ctx)
	report := &DiagnosticReport{
		Platform:  info,
		CheckedAt: time.Now().UTC(),
	}
	if info.RequireIPPS {
		report.Warnings = append(report.Warnings, "Windows policy RequireIpps=1 is enabled; loopback IPP queues must use HTTPS on 127.0.0.1:16312.")
	}
	if info.WPPActive {
		report.Warnings = append(report.Warnings, "Windows Protected Print Mode (WPP) is active; OpenPrinterDriver remains compatible via inbox Microsoft IPP Class Driver.")
	}

	out, err := runStaticPowerShell(ctx, psDiagnosePrintersScript, nil)
	if err != nil {
		report.Warnings = append(report.Warnings, fmt.Sprintf("Read-only Get-Printer query failed: %v", err))
		return report, nil
	}
	queues, err := ParseWindowsPrintersJSON(out, w.manifest.OwnedMap())
	if err != nil {
		report.Warnings = append(report.Warnings, fmt.Sprintf("Could not parse Get-Printer JSON: %v", err))
		return report, nil
	}
	report.Queues = queues
	return report, nil
}

func windowsPowerShellPath() string {
	root := strings.TrimSpace(os.Getenv("SystemRoot"))
	if root == "" {
		root = `C:\Windows`
	}
	return filepath.Join(root, "System32", "WindowsPowerShell", "v1.0", "powershell.exe")
}

func runStaticPowerShell(ctx context.Context, staticScript string, extraEnv map[string]string) ([]byte, error) {
	cmd := exec.CommandContext(ctx, windowsPowerShellPath(), "-NoProfile", "-NonInteractive", "-Command", staticScript)
	if len(extraEnv) > 0 {
		env := append([]string(nil), os.Environ()...)
		for k, v := range extraEnv {
			env = append(env, k+"="+v)
		}
		cmd.Env = env
	}
	var stdout, stderr bytes.Buffer
	cmd.Stdout = &stdout
	cmd.Stderr = &stderr
	if err := cmd.Run(); err != nil {
		msg := security.StripControlAndBidi(strings.TrimSpace(stderr.String()), 512)
		if msg == "" {
			msg = err.Error()
		}
		return stdout.Bytes(), errors.New(msg)
	}
	return stdout.Bytes(), nil
}

func readWindowsPrintPolicies() (requireIPPS, wppActive bool) {
	if k, err := registry.OpenKey(registry.LOCAL_MACHINE, `SOFTWARE\Policies\Microsoft\Windows NT\Printers\IPP`, registry.QUERY_VALUE); err == nil {
		if v, _, err := k.GetIntegerValue("RequireIpps"); err == nil && v != 0 {
			requireIPPS = true
		}
		_ = k.Close()
	}
	if k, err := registry.OpenKey(registry.LOCAL_MACHINE, `SOFTWARE\Policies\Microsoft\Windows NT\Printers`, registry.QUERY_VALUE); err == nil {
		if v, _, err := k.GetIntegerValue("WindowsProtectedPrintGroupPolicyState"); err == nil && v != 0 {
			wppActive = true
		}
		_ = k.Close()
	}
	if !wppActive {
		if k, err := registry.OpenKey(registry.LOCAL_MACHINE, `SOFTWARE\Microsoft\Windows NT\CurrentVersion\Print\Printers`, registry.QUERY_VALUE); err == nil {
			if v, _, err := k.GetIntegerValue("WindowsProtectedPrintMode"); err == nil && v != 0 {
				wppActive = true
			}
			_ = k.Close()
		}
	}
	return requireIPPS, wppActive
}

func isWindowsElevated() bool {
	return windows.GetCurrentProcessToken().IsElevated()
}

// --- Windows Session 0 Service & Session 1 Tray Separation (F9 Invariant) ---

type windowsServiceManager struct {
	opts     Options
	manifest *Manifest
}

func newPlatformServiceManager(opts Options, m *Manifest) ServiceManager {
	return &windowsServiceManager{opts: opts, manifest: m}
}

func (s *windowsServiceManager) InstallService(_ context.Context, cfg ServiceConfig) (*ActionResult, error) {
	if err := ValidateServiceConfig(cfg); err != nil {
		return nil, err
	}
	ippPort, uiPort := cfg.normalizedPorts()
	svcArgs := []string{
		"service",
		"--ipp-port", strconv.Itoa(ippPort),
		"--ui-port", strconv.Itoa(uiPort),
	}
	if cfg.StateDir != "" {
		svcArgs = append(svcArgs, "--state-dir", cfg.StateDir)
	}

	action := PlannedAction{
		Description: fmt.Sprintf("Register headless Session 0 Windows Service %q under NT AUTHORITY\\LocalService (SERVICE_SID_TYPE_UNRESTRICTED)", WindowsServiceName),
		Command:     cfg.BinaryPath,
		Args:        svcArgs,
	}
	if s.opts.DryRun {
		return &ActionResult{DryRun: true, Actions: []PlannedAction{action}}, nil
	}
	if !isWindowsElevated() {
		return nil, fmt.Errorf("%w: installing Windows Service %q requires Administrator privileges (or run 'openprinterd run --open-ui' for zero-admin mode)", ErrElevationRequired, WindowsServiceName)
	}

	m, err := mgr.Connect()
	if err != nil {
		return nil, fmt.Errorf("osprint: connect Windows SCM: %w", err)
	}
	defer m.Disconnect()

	svcCfg := mgr.Config{
		ServiceType:      windows.SERVICE_WIN32_OWN_PROCESS,
		StartType:        mgr.StartAutomatic,
		ErrorControl:     mgr.ErrorNormal,
		DisplayName:      "OpenPrinterDriver Print Service",
		Description:      "Resilient local IPP Everywhere driverless print daemon (Session 0 LocalService).",
		ServiceStartName: `NT AUTHORITY\LocalService`,
		SidType:          windows.SERVICE_SID_TYPE_UNRESTRICTED,
		Dependencies:     []string{"Spooler"},
	}

	existing, err := m.OpenService(WindowsServiceName)
	if err == nil {
		// Idempotent upgrade: update config and ensure running.
		if err := existing.UpdateConfig(svcCfg); err != nil {
			_ = existing.Close()
			return nil, fmt.Errorf("osprint: update Windows service config: %w", err)
		}
		_ = existing.Start()
		_ = existing.Close()
	} else {
		created, err := m.CreateService(WindowsServiceName, cfg.BinaryPath, svcCfg, svcArgs...)
		if err != nil {
			return nil, fmt.Errorf("osprint: create Windows service: %w", err)
		}
		_ = created.Start()
		_ = created.Close()
	}

	if err := s.manifest.SetService(&OwnedServiceRecord{
		Installed:  true,
		Kind:       "windows-service",
		Name:       WindowsServiceName,
		BinaryPath: cfg.BinaryPath,
		UpdatedAt:  time.Now().UTC(),
	}); err != nil {
		return nil, err
	}
	return &ActionResult{DryRun: false, Actions: []PlannedAction{action}}, nil
}

func (s *windowsServiceManager) UninstallService(_ context.Context) (*ActionResult, error) {
	action := PlannedAction{
		Description: fmt.Sprintf("Stop and remove Windows Service %q", WindowsServiceName),
		Command:     "SCM.DeleteService",
		Args:        []string{WindowsServiceName},
	}
	if s.opts.DryRun {
		return &ActionResult{DryRun: true, Actions: []PlannedAction{action}}, nil
	}
	if !isWindowsElevated() {
		return nil, fmt.Errorf("%w: uninstalling Windows Service %q requires Administrator privileges", ErrElevationRequired, WindowsServiceName)
	}

	m, err := mgr.Connect()
	if err != nil {
		return nil, fmt.Errorf("osprint: connect Windows SCM: %w", err)
	}
	defer m.Disconnect()

	service, err := m.OpenService(WindowsServiceName)
	if err == nil {
		_, _ = service.Control(svc.Stop)
		deadline := time.Now().Add(5 * time.Second)
		for time.Now().Before(deadline) {
			st, err := service.Query()
			if err != nil || st.State == svc.Stopped {
				break
			}
			time.Sleep(150 * time.Millisecond)
		}
		delErr := service.Delete()
		_ = service.Close()
		if delErr != nil {
			return nil, fmt.Errorf("osprint: delete Windows service: %w", delErr)
		}
	}
	if err := s.manifest.SetService(nil); err != nil {
		return nil, err
	}
	return &ActionResult{DryRun: false, Actions: []PlannedAction{action}}, nil
}

func (s *windowsServiceManager) ServiceStatus(_ context.Context) (installed bool, running bool, err error) {
	hSCM, err := windows.OpenSCManager(nil, nil, windows.SC_MANAGER_CONNECT)
	if err != nil {
		return false, false, nil
	}
	defer windows.CloseServiceHandle(hSCM)

	name16, err := windows.UTF16PtrFromString(WindowsServiceName)
	if err != nil {
		return false, false, err
	}
	hSvc, err := windows.OpenService(hSCM, name16, windows.SERVICE_QUERY_STATUS)
	if err != nil {
		if errors.Is(err, windows.ERROR_SERVICE_DOES_NOT_EXIST) {
			return false, false, nil
		}
		return false, false, nil
	}
	defer windows.CloseServiceHandle(hSvc)

	var st windows.SERVICE_STATUS
	if err := windows.QueryServiceStatus(hSvc, &st); err != nil {
		return true, false, err
	}
	return true, st.CurrentState == windows.SERVICE_RUNNING, nil
}

type scmHandler struct {
	runFunc func(ctx context.Context) error
}

func (h *scmHandler) Execute(_ []string, r <-chan svc.ChangeRequest, changes chan<- svc.Status) (bool, uint32) {
	const accepted = svc.AcceptStop | svc.AcceptShutdown
	changes <- svc.Status{State: svc.StartPending}

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	errCh := make(chan error, 1)
	go func() {
		errCh <- h.runFunc(ctx)
	}()

	changes <- svc.Status{State: svc.Running, Accepts: accepted}
	for {
		select {
		case err := <-errCh:
			changes <- svc.Status{State: svc.StopPending}
			if err != nil && !errors.Is(err, context.Canceled) {
				return false, 1
			}
			return false, 0
		case req := <-r:
			switch req.Cmd {
			case svc.Interrogate:
				changes <- req.CurrentStatus
			case svc.Stop, svc.Shutdown:
				changes <- svc.Status{State: svc.StopPending}
				cancel()
				select {
				case <-errCh:
				case <-time.After(10 * time.Second):
				}
				return false, 0
			}
		}
	}
}

// IsWindowsService reports whether the current process is running under Windows SCM (Session 0).
func IsWindowsService() (bool, error) {
	return svc.IsWindowsService()
}

// RunService executes runFunc under the Windows Service Control Manager (headless Session 0).
// ZERO GUI or tray APIs are invoked here (F9 invariant).
func RunService(runFunc func(ctx context.Context) error) error {
	if runFunc == nil {
		return fmt.Errorf("%w: runFunc is required", ErrInvalidSpec)
	}
	return svc.Run(WindowsServiceName, &scmHandler{runFunc: runFunc})
}

// RunTray runs the Session 1 interactive tray launcher talking only over the loopback UI URL.
// It explicitly refuses to execute inside Windows Session 0 (F9 invariant) and gracefully
// falls back to opening the local Web UI when headless or tray initialization is unavailable.
func RunTray(ctx context.Context, uiURL string) error {
	if isSvc, err := svc.IsWindowsService(); err == nil && isSvc {
		return ErrSession0TrayForbidden
	}
	if err := ValidateLoopbackBrowserURL(uiURL); err != nil {
		return err
	}
	if err := OpenBrowser(uiURL); err != nil {
		return fmt.Errorf("osprint: tray open UI: %w", err)
	}
	<-ctx.Done()
	return nil
}

func openBrowserPlatform(rawURL string) error {
	verb, err := windows.UTF16PtrFromString("open")
	if err != nil {
		return err
	}
	target, err := windows.UTF16PtrFromString(rawURL)
	if err != nil {
		return err
	}
	// ShellExecuteW with verb "open" invokes the default browser directly without cmd.exe.
	const swShowNormal = 1
	ret, _, callErr := procShellExecute.Call(
		0,
		uintptr(unsafe.Pointer(verb)),
		uintptr(unsafe.Pointer(target)),
		0,
		0,
		swShowNormal,
	)
	if ret <= 32 {
		if callErr != nil && !errors.Is(callErr, windows.ERROR_SUCCESS) {
			return fmt.Errorf("osprint: ShellExecuteW failed: %w", callErr)
		}
		return fmt.Errorf("osprint: ShellExecuteW returned error code %d", ret)
	}
	return nil
}
