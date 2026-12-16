//go:build darwin

package osprint

import (
	"bytes"
	"context"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strconv"
	"strings"
	"time"

	"github.com/David-BOOM/OpenPrinterDriver/internal/security"
)

type darwinQueueManager struct {
	opts     Options
	manifest *Manifest
}

func newPlatformQueueManager(opts Options, m *Manifest) QueueManager {
	return &darwinQueueManager{opts: opts, manifest: m}
}

func (d *darwinQueueManager) PlatformInfo(ctx context.Context) PlatformInfo {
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

func (d *darwinQueueManager) InstallQueue(ctx context.Context, spec QueueSpec) (*ActionResult, error) {
	args, err := BuildCUPSInstallArgs(spec)
	if err != nil {
		return nil, err
	}
	action := PlannedAction{
		Description: fmt.Sprintf("Install macOS CUPS IPP Everywhere queue %q -> %s", spec.QueueName, spec.IPPURL),
		Command:     "lpadmin",
		Args:        args,
	}
	if d.opts.DryRun {
		return &ActionResult{DryRun: true, Actions: []PlannedAction{action}}, nil
	}
	if _, err := exec.LookPath("lpadmin"); err != nil {
		return nil, fmt.Errorf("%w: lpadmin not found", ErrCUPSUnavailable)
	}
	if out, err := exec.CommandContext(ctx, "lpadmin", args...).CombinedOutput(); err != nil {
		return nil, classifyCUPSError(err, out)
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
	if err := d.manifest.RecordQueue(rec); err != nil {
		return nil, err
	}
	return &ActionResult{DryRun: false, Actions: []PlannedAction{action}}, nil
}

func (d *darwinQueueManager) UninstallQueue(ctx context.Context, queueName string) (*ActionResult, error) {
	args, err := BuildCUPSUninstallArgs(queueName)
	if err != nil {
		return nil, err
	}
	// F6 Invariant Gate 1: Must exist in owned_queues.json.
	if !d.manifest.IsOwnedQueue(queueName) {
		return nil, fmt.Errorf("%w: %q is not tracked in %s", ErrNotOwned, queueName, ManifestFileName)
	}
	action := PlannedAction{
		Description: fmt.Sprintf("Remove OpenPrinterDriver-owned macOS CUPS queue %q", queueName),
		Command:     "lpadmin",
		Args:        args,
	}
	if d.opts.DryRun {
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
			return nil, classifyCUPSError(err, out)
		}
	}
	if err := d.manifest.RemoveQueue(queueName); err != nil {
		return nil, err
	}
	return &ActionResult{DryRun: false, Actions: []PlannedAction{action}}, nil
}

func (d *darwinQueueManager) UninstallAllOwned(ctx context.Context) (*ActionResult, error) {
	queues := d.manifest.ListQueues()
	combined := &ActionResult{DryRun: d.opts.DryRun}
	for _, q := range queues {
		res, err := d.UninstallQueue(ctx, q.QueueName)
		if err != nil {
			return combined, err
		}
		combined.Actions = append(combined.Actions, res.Actions...)
	}
	return combined, nil
}

func (d *darwinQueueManager) ListOwnedQueues() ([]OwnedQueueRecord, error) {
	return d.manifest.ListQueues(), nil
}

func (d *darwinQueueManager) Diagnose(ctx context.Context) (*DiagnosticReport, error) {
	info := d.PlatformInfo(ctx)
	report := &DiagnosticReport{
		Platform:  info,
		CheckedAt: time.Now().UTC(),
	}
	if !info.CUPSRunning {
		report.Warnings = append(report.Warnings, "CUPS scheduler is not running; Direct Print via Web UI/CLI still works.")
		return report, nil
	}
	vOut, _ := exec.CommandContext(ctx, "lpstat", "-v").Output()
	pOut, _ := exec.CommandContext(ctx, "lpstat", "-p").Output()
	report.Queues = ParseLPStatOutput(string(vOut), string(pOut), d.manifest.OwnedMap())
	return report, nil
}

// --- macOS User LaunchAgent ServiceManager (Zero Root Required) ---

type darwinServiceManager struct {
	opts     Options
	manifest *Manifest
}

func newPlatformServiceManager(opts Options, m *Manifest) ServiceManager {
	return &darwinServiceManager{opts: opts, manifest: m}
}

func launchAgentPath() (string, error) {
	home, err := os.UserHomeDir()
	if err != nil {
		return "", err
	}
	return filepath.Join(home, "Library", "LaunchAgents", DarwinLaunchAgentLabel+".plist"), nil
}

func (s *darwinServiceManager) InstallService(ctx context.Context, cfg ServiceConfig) (*ActionResult, error) {
	plist, err := RenderLaunchAgentPlist(cfg)
	if err != nil {
		return nil, err
	}
	plistPath, err := launchAgentPath()
	if err != nil {
		return nil, err
	}
	domain := "gui/" + strconv.Itoa(os.Getuid())
	actions := []PlannedAction{
		{
			Description: "Write user LaunchAgent plist (zero root required)",
			FilePath:    plistPath,
			FileContent: plist,
		},
		{
			Description: "Bootstrap LaunchAgent via launchctl",
			Command:     "launchctl",
			Args:        []string{"bootstrap", domain, plistPath},
		},
	}
	if s.opts.DryRun {
		return &ActionResult{DryRun: true, Actions: actions}, nil
	}

	if err := os.MkdirAll(filepath.Dir(plistPath), 0o700); err != nil {
		return nil, fmt.Errorf("osprint: mkdir LaunchAgents: %w", err)
	}
	if err := writeFile0600Atomic(plistPath, []byte(plist)); err != nil {
		return nil, fmt.Errorf("osprint: write LaunchAgent plist: %w", err)
	}
	// Bootout any prior copy idempotently, then bootstrap.
	_ = exec.CommandContext(ctx, "launchctl", "bootout", domain, plistPath).Run()
	if err := exec.CommandContext(ctx, "launchctl", "bootstrap", domain, plistPath).Run(); err != nil {
		// Fallback for older macOS launchctl versions.
		_ = exec.CommandContext(ctx, "launchctl", "load", "-w", plistPath).Run()
	}

	if err := s.manifest.SetService(&OwnedServiceRecord{
		Installed:  true,
		Kind:       "launchd",
		Name:       DarwinLaunchAgentLabel,
		BinaryPath: cfg.BinaryPath,
		UnitPath:   plistPath,
		UpdatedAt:  time.Now().UTC(),
	}); err != nil {
		return nil, err
	}
	return &ActionResult{DryRun: false, Actions: actions}, nil
}

func (s *darwinServiceManager) UninstallService(ctx context.Context) (*ActionResult, error) {
	plistPath, err := launchAgentPath()
	if err != nil {
		return nil, err
	}
	domain := "gui/" + strconv.Itoa(os.Getuid())
	actions := []PlannedAction{
		{
			Description: "Bootout OpenPrinterDriver LaunchAgent",
			Command:     "launchctl",
			Args:        []string{"bootout", domain, plistPath},
		},
		{
			Description: "Remove OpenPrinterDriver LaunchAgent plist",
			FilePath:    plistPath,
		},
	}
	if s.opts.DryRun {
		return &ActionResult{DryRun: true, Actions: actions}, nil
	}
	_ = exec.CommandContext(ctx, "launchctl", "bootout", domain, plistPath).Run()
	_ = os.Remove(plistPath)
	if err := s.manifest.SetService(nil); err != nil {
		return nil, err
	}
	return &ActionResult{DryRun: false, Actions: actions}, nil
}

func (s *darwinServiceManager) ServiceStatus(ctx context.Context) (installed bool, running bool, err error) {
	plistPath, err := launchAgentPath()
	if err != nil {
		return false, false, err
	}
	if _, statErr := os.Stat(plistPath); statErr == nil {
		installed = true
	}
	target := fmt.Sprintf("gui/%d/%s", os.Getuid(), DarwinLaunchAgentLabel)
	if err := exec.CommandContext(ctx, "launchctl", "print", target).Run(); err == nil {
		running = true
	}
	return installed, running, nil
}

// IsWindowsService always returns false on macOS.
func IsWindowsService() (bool, error) { return false, nil }

// RunService is Windows-only; macOS LaunchAgents invoke `openprinterd run` directly.
func RunService(_ func(ctx context.Context) error) error { return ErrUnsupportedPlatform }

// RunTray opens the local Web UI on macOS and waits for ctx cancellation.
func RunTray(ctx context.Context, uiURL string) error {
	if err := OpenBrowser(uiURL); err != nil {
		return err
	}
	<-ctx.Done()
	return nil
}

func openBrowserPlatform(rawURL string) error {
	return exec.Command("open", rawURL).Start()
}

func writeFile0600Atomic(path string, content []byte) error {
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

func classifyCUPSError(err error, out []byte) error {
	msg := security.StripControlAndBidi(strings.TrimSpace(string(bytes.TrimSpace(out))), 512)
	lower := strings.ToLower(msg)
	if strings.Contains(lower, "unauthorized") || strings.Contains(lower, "forbidden") || strings.Contains(lower, "permission denied") {
		return fmt.Errorf("%w: %s", ErrElevationRequired, msg)
	}
	if strings.Contains(lower, "unable to connect") || strings.Contains(lower, "no such file") || strings.Contains(lower, "connection refused") {
		return fmt.Errorf("%w: %s", ErrCUPSUnavailable, msg)
	}
	if msg != "" {
		return fmt.Errorf("osprint: lpadmin failed: %s: %w", msg, err)
	}
	return fmt.Errorf("osprint: lpadmin failed: %w", err)
}
