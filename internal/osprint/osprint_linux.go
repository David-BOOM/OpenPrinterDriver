//go:build linux

package osprint

import (
	"bytes"
	"context"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"time"

	"github.com/David-BOOM/OpenPrinterDriver/internal/security"
)

type linuxQueueManager struct {
	opts     Options
	manifest *Manifest
}

func newPlatformQueueManager(opts Options, m *Manifest) QueueManager {
	return &linuxQueueManager{opts: opts, manifest: m}
}

func (l *linuxQueueManager) PlatformInfo(ctx context.Context) PlatformInfo {
	cupsRunning := false
	if out, err := exec.CommandContext(ctx, "lpstat", "-r").CombinedOutput(); err == nil {
		cupsRunning = strings.Contains(strings.ToLower(string(out)), "scheduler is running")
	}
	return PlatformInfo{
		OS:          runtime.GOOS,
		Arch:        runtime.GOARCH,
		RequireIPPS: false,
		WPPActive:   false,
		CUPSRunning: cupsRunning,
		HasAdmin:    os.Geteuid() == 0,
	}
}

func (l *linuxQueueManager) InstallQueue(ctx context.Context, spec QueueSpec) (*ActionResult, error) {
	args, err := BuildCUPSInstallArgs(spec)
	if err != nil {
		return nil, err
	}
	action := PlannedAction{
		Description: fmt.Sprintf("Install Linux CUPS IPP Everywhere queue %q -> %s", spec.QueueName, spec.IPPURL),
		Command:     "lpadmin",
		Args:        args,
	}
	if l.opts.DryRun {
		return &ActionResult{DryRun: true, Actions: []PlannedAction{action}}, nil
	}
	if _, err := exec.LookPath("lpadmin"); err != nil {
		return nil, fmt.Errorf("%w: lpadmin not found (Direct Print via Web UI/CLI works without CUPS)", ErrCUPSUnavailable)
	}
	if out, err := exec.CommandContext(ctx, "lpadmin", args...).CombinedOutput(); err != nil {
		return nil, classifyLinuxCUPSError(err, out)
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
	if err := l.manifest.RecordQueue(rec); err != nil {
		return nil, err
	}
	return &ActionResult{DryRun: false, Actions: []PlannedAction{action}}, nil
}

func (l *linuxQueueManager) UninstallQueue(ctx context.Context, queueName string) (*ActionResult, error) {
	args, err := BuildCUPSUninstallArgs(queueName)
	if err != nil {
		return nil, err
	}
	// F6 Invariant Gate 1: Must exist in owned_queues.json.
	if !l.manifest.IsOwnedQueue(queueName) {
		return nil, fmt.Errorf("%w: %q is not tracked in %s", ErrNotOwned, queueName, ManifestFileName)
	}
	action := PlannedAction{
		Description: fmt.Sprintf("Remove OpenPrinterDriver-owned Linux CUPS queue %q", queueName),
		Command:     "lpadmin",
		Args:        args,
	}
	if l.opts.DryRun {
		return &ActionResult{DryRun: true, Actions: []PlannedAction{action}}, nil
	}

	// F6 Invariant Gate 2: If queue exists in CUPS, verify its location tag carries OwnershipTagPrefix.
	if out, err := exec.CommandContext(ctx, "lpstat", "-l", "-p", queueName).CombinedOutput(); err == nil {
		if !strings.Contains(string(out), OwnershipTagPrefix) {
			return nil, fmt.Errorf("%w: CUPS queue %q is missing %q location tag", ErrNotOwned, queueName, OwnershipTagPrefix)
		}
	}

	if out, err := exec.CommandContext(ctx, "lpadmin", args...).CombinedOutput(); err != nil {
		if !strings.Contains(strings.ToLower(string(out)), "does not exist") {
			return nil, classifyLinuxCUPSError(err, out)
		}
	}
	if err := l.manifest.RemoveQueue(queueName); err != nil {
		return nil, err
	}
	return &ActionResult{DryRun: false, Actions: []PlannedAction{action}}, nil
}

func (l *linuxQueueManager) UninstallAllOwned(ctx context.Context) (*ActionResult, error) {
	queues := l.manifest.ListQueues()
	combined := &ActionResult{DryRun: l.opts.DryRun}
	for _, q := range queues {
		res, err := l.UninstallQueue(ctx, q.QueueName)
		if err != nil {
			return combined, err
		}
		combined.Actions = append(combined.Actions, res.Actions...)
	}
	return combined, nil
}

func (l *linuxQueueManager) ListOwnedQueues() ([]OwnedQueueRecord, error) {
	return l.manifest.ListQueues(), nil
}

func (l *linuxQueueManager) Diagnose(ctx context.Context) (*DiagnosticReport, error) {
	info := l.PlatformInfo(ctx)
	report := &DiagnosticReport{
		Platform:  info,
		CheckedAt: time.Now().UTC(),
	}
	if !info.CUPSRunning {
		report.Warnings = append(report.Warnings, "CUPS unavailable - Direct Print still works; start cupsd to add a native OS queue.")
		return report, nil
	}
	vOut, _ := exec.CommandContext(ctx, "lpstat", "-v").Output()
	pOut, _ := exec.CommandContext(ctx, "lpstat", "-p").Output()
	report.Queues = ParseLPStatOutput(string(vOut), string(pOut), l.manifest.OwnedMap())
	return report, nil
}

// --- Linux systemd --user ServiceManager (Zero Root Required) ---

type linuxServiceManager struct {
	opts     Options
	manifest *Manifest
}

func newPlatformServiceManager(opts Options, m *Manifest) ServiceManager {
	return &linuxServiceManager{opts: opts, manifest: m}
}

func systemdUnitPath() (string, error) {
	cfgDir, err := os.UserConfigDir()
	if err != nil {
		home, herr := os.UserHomeDir()
		if herr != nil {
			return "", herr
		}
		cfgDir = filepath.Join(home, ".config")
	}
	return filepath.Join(cfgDir, "systemd", "user", LinuxSystemdUnitName), nil
}

func (s *linuxServiceManager) InstallService(ctx context.Context, cfg ServiceConfig) (*ActionResult, error) {
	unit, err := RenderSystemdUserUnit(cfg)
	if err != nil {
		return nil, err
	}
	unitPath, err := systemdUnitPath()
	if err != nil {
		return nil, err
	}
	actions := []PlannedAction{
		{
			Description: "Write systemd --user service unit (zero root required)",
			FilePath:    unitPath,
			FileContent: unit,
		},
		{
			Description: "Reload systemd user daemon",
			Command:     "systemctl",
			Args:        []string{"--user", "daemon-reload"},
		},
		{
			Description: "Enable and start openprinterd.service",
			Command:     "systemctl",
			Args:        []string{"--user", "enable", "--now", LinuxSystemdUnitName},
		},
	}
	if s.opts.DryRun {
		return &ActionResult{DryRun: true, Actions: actions}, nil
	}

	if err := os.MkdirAll(filepath.Dir(unitPath), 0o700); err != nil {
		return nil, fmt.Errorf("osprint: mkdir systemd user dir: %w", err)
	}
	if err := writeUnitFileAtomic(unitPath, []byte(unit)); err != nil {
		return nil, fmt.Errorf("osprint: write systemd unit: %w", err)
	}

	if _, err := exec.LookPath("systemctl"); err != nil {
		return nil, fmt.Errorf("%w: systemctl not found (run 'openprinterd run --open-ui' instead)", ErrSystemdUnavailable)
	}
	if out, err := exec.CommandContext(ctx, "systemctl", "--user", "daemon-reload").CombinedOutput(); err != nil {
		return nil, fmt.Errorf("%w: %s", ErrSystemdUnavailable, security.StripControlAndBidi(string(out), 256))
	}
	if out, err := exec.CommandContext(ctx, "systemctl", "--user", "enable", "--now", LinuxSystemdUnitName).CombinedOutput(); err != nil {
		return nil, fmt.Errorf("%w: %s", ErrSystemdUnavailable, security.StripControlAndBidi(string(out), 256))
	}

	if err := s.manifest.SetService(&OwnedServiceRecord{
		Installed:  true,
		Kind:       "systemd-user",
		Name:       LinuxSystemdUnitName,
		BinaryPath: cfg.BinaryPath,
		UnitPath:   unitPath,
		UpdatedAt:  time.Now().UTC(),
	}); err != nil {
		return nil, err
	}
	return &ActionResult{DryRun: false, Actions: actions}, nil
}

func (s *linuxServiceManager) UninstallService(ctx context.Context) (*ActionResult, error) {
	unitPath, err := systemdUnitPath()
	if err != nil {
		return nil, err
	}
	actions := []PlannedAction{
		{
			Description: "Disable and stop openprinterd.service",
			Command:     "systemctl",
			Args:        []string{"--user", "disable", "--now", LinuxSystemdUnitName},
		},
		{
			Description: "Remove openprinterd.service unit file",
			FilePath:    unitPath,
		},
		{
			Description: "Reload systemd user daemon",
			Command:     "systemctl",
			Args:        []string{"--user", "daemon-reload"},
		},
	}
	if s.opts.DryRun {
		return &ActionResult{DryRun: true, Actions: actions}, nil
	}
	if _, err := exec.LookPath("systemctl"); err == nil {
		_ = exec.CommandContext(ctx, "systemctl", "--user", "disable", "--now", LinuxSystemdUnitName).Run()
	}
	_ = os.Remove(unitPath)
	if _, err := exec.LookPath("systemctl"); err == nil {
		_ = exec.CommandContext(ctx, "systemctl", "--user", "daemon-reload").Run()
	}
	if err := s.manifest.SetService(nil); err != nil {
		return nil, err
	}
	return &ActionResult{DryRun: false, Actions: actions}, nil
}

func (s *linuxServiceManager) ServiceStatus(ctx context.Context) (installed bool, running bool, err error) {
	unitPath, err := systemdUnitPath()
	if err != nil {
		return false, false, err
	}
	if _, statErr := os.Stat(unitPath); statErr == nil {
		installed = true
	}
	if _, err := exec.LookPath("systemctl"); err == nil {
		out, err := exec.CommandContext(ctx, "systemctl", "--user", "is-active", LinuxSystemdUnitName).Output()
		if err == nil && strings.TrimSpace(string(out)) == "active" {
			running = true
		}
	}
	return installed, running, nil
}

// IsWindowsService always returns false on Linux.
func IsWindowsService() (bool, error) { return false, nil }

// RunService is Windows-only; Linux systemd units invoke `openprinterd run` directly.
func RunService(_ func(ctx context.Context) error) error { return ErrUnsupportedPlatform }

// RunTray opens the local Web UI on Linux and waits for ctx cancellation.
func RunTray(ctx context.Context, uiURL string) error {
	if err := OpenBrowser(uiURL); err != nil {
		return err
	}
	<-ctx.Done()
	return nil
}

func openBrowserPlatform(rawURL string) error {
	return exec.Command("xdg-open", rawURL).Start()
}

func writeUnitFileAtomic(path string, content []byte) error {
	tmp := path + ".tmp"
	_ = os.Remove(tmp)
	f, err := security.CreatePrivateFile(tmp)
	if err != nil {
		return err
	}
	if _, err := f.Write(content); err != nil {
		_ = f.Close()
		_ = os.Remove(tmp)
		return err
	}
	if err := f.Sync(); err != nil {
		_ = f.Close()
		_ = os.Remove(tmp)
		return err
	}
	if err := f.Close(); err != nil {
		_ = os.Remove(tmp)
		return err
	}
	return os.Rename(tmp, path)
}

func classifyLinuxCUPSError(err error, out []byte) error {
	msg := security.StripControlAndBidi(strings.TrimSpace(string(bytes.TrimSpace(out))), 512)
	lower := strings.ToLower(msg)
	if strings.Contains(lower, "unauthorized") || strings.Contains(lower, "forbidden") || strings.Contains(lower, "permission denied") {
		return fmt.Errorf("%w: %s (hint: run with sudo or add your user to the lpadmin group, or use 'openprinterd run --open-ui' for zero-admin Direct Print)", ErrElevationRequired, msg)
	}
	if strings.Contains(lower, "unable to connect") || strings.Contains(lower, "no such file") || strings.Contains(lower, "connection refused") {
		return fmt.Errorf("%w: %s", ErrCUPSUnavailable, msg)
	}
	if msg != "" {
		return fmt.Errorf("osprint: lpadmin failed: %s: %w", msg, err)
	}
	return fmt.Errorf("osprint: lpadmin failed: %w", err)
}
