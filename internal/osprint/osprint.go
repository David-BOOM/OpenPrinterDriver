// Package osprint manages non-destructive, command-injection-immune OS print
// queues, background user/system services, read-only print health diagnostics,
// and loopback browser launching across Windows, macOS, and Linux.
package osprint

import (
	"bytes"
	"context"
	"encoding/hex"
	"encoding/json"
	"encoding/xml"
	"errors"
	"fmt"
	"net/url"
	"os"
	stdpath "path"
	"path/filepath"
	"runtime"
	"strconv"
	"strings"
	"sync"
	"time"

	"crypto/rand"

	"github.com/David-BOOM/OpenPrinterDriver/internal/security"
)

const (
	// ManifestSchemaVersion is the on-disk schema version of owned_queues.json.
	ManifestSchemaVersion = 1
	// ManifestFileName is the ownership manifest persisted inside StateDir.
	ManifestFileName = "owned_queues.json"
	// OwnershipTagPrefix stamps every OS queue managed by OpenPrinterDriver.
	OwnershipTagPrefix = "Managed by OpenPrinterDriver"
	// WindowsServiceName is the Windows SCM service identifier.
	WindowsServiceName = "OpenPrinterDriver"
	// DarwinLaunchAgentLabel is the macOS LaunchAgent label.
	DarwinLaunchAgentLabel = "io.github.davidboom.openprinterd"
	// LinuxSystemdUnitName is the Linux systemd --user unit filename.
	LinuxSystemdUnitName = "openprinterd.service"
)

var (
	// ErrElevationRequired indicates the OS action requires administrator or print-operator privileges (CLI exit code 3).
	ErrElevationRequired = errors.New("osprint: elevated privileges required")
	// ErrNotOwned indicates a requested queue is not owned by OpenPrinterDriver (F6 non-destructive invariant).
	ErrNotOwned = errors.New("osprint: queue is not owned by OpenPrinterDriver")
	// ErrInvalidSpec indicates a QueueSpec or ServiceConfig failed strict allowlist validation.
	ErrInvalidSpec = errors.New("osprint: invalid specification")
	// ErrInvalidLoopbackURL indicates a URL is not a strict 127.0.0.1 loopback URL.
	ErrInvalidLoopbackURL = errors.New("osprint: URL must target 127.0.0.1 loopback only")
	// ErrCUPSUnavailable indicates CUPS (lpadmin/lpstat/cupsd) is not installed or not running.
	ErrCUPSUnavailable = errors.New("osprint: CUPS print subsystem unavailable")
	// ErrSystemdUnavailable indicates systemd --user is unavailable in the current environment.
	ErrSystemdUnavailable = errors.New("osprint: systemd --user unavailable")
	// ErrCorruptManifest indicates owned_queues.json is unreadable or has an unsupported schema version.
	ErrCorruptManifest = errors.New("osprint: corrupt or unsupported ownership manifest")
	// ErrSession0TrayForbidden indicates an interactive tray launch was attempted inside headless Session 0.
	ErrSession0TrayForbidden = errors.New("osprint: system tray cannot run inside Windows Session 0 service")
	// ErrUnsupportedPlatform indicates an OS-specific entrypoint was called on another operating system.
	ErrUnsupportedPlatform = errors.New("osprint: operation not supported on this platform")
)

// PlatformInfo describes read-only OS printing capabilities and policies.
type PlatformInfo struct {
	OS          string `json:"os"`
	Arch        string `json:"arch"`
	RequireIPPS bool   `json:"require_ipps"`
	WPPActive   bool   `json:"wpp_active"`
	CUPSRunning bool   `json:"cups_running"`
	HasAdmin    bool   `json:"has_admin"`
}

// QueueSpec defines a loopback IPP virtual queue to install on the host OS.
type QueueSpec struct {
	PrinterID   string `json:"printer_id"`
	QueueName   string `json:"queue_name"`
	DisplayName string `json:"display_name"`
	IPPURL      string `json:"ipp_url"`
	ModelHint   string `json:"model_hint,omitempty"`
}

// OwnedQueueRecord tracks a single OS print queue created by OpenPrinterDriver.
type OwnedQueueRecord struct {
	PrinterID   string    `json:"printer_id"`
	QueueName   string    `json:"queue_name"`
	DisplayName string    `json:"display_name"`
	IPPURL      string    `json:"ipp_url"`
	PortName    string    `json:"port_name,omitempty"`
	Comment     string    `json:"comment"`
	OS          string    `json:"os"`
	CreatedAt   time.Time `json:"created_at"`
}

// OwnedServiceRecord tracks the background service/unit registered by OpenPrinterDriver.
type OwnedServiceRecord struct {
	Installed  bool      `json:"installed"`
	Kind       string    `json:"kind"`
	Name       string    `json:"name"`
	BinaryPath string    `json:"binary_path,omitempty"`
	UnitPath   string    `json:"unit_path,omitempty"`
	UpdatedAt  time.Time `json:"updated_at"`
}

// ManifestData is the JSON schema persisted in owned_queues.json.
type ManifestData struct {
	SchemaVersion int                 `json:"schema_version"`
	Queues        []OwnedQueueRecord  `json:"queues"`
	Service       *OwnedServiceRecord `json:"service,omitempty"`
}

// DiagnosticQueue describes an installed OS printer discovered read-only.
type DiagnosticQueue struct {
	Name           string `json:"name"`
	Driver         string `json:"driver"`
	Port           string `json:"port"`
	IsWSD          bool   `json:"is_wsd"`
	IsOwned        bool   `json:"is_owned"`
	Status         string `json:"status"`
	Recommendation string `json:"recommendation,omitempty"`
}

// DiagnosticReport summarizes read-only OS print health without modifying any OS state.
type DiagnosticReport struct {
	Platform  PlatformInfo      `json:"platform"`
	Queues    []DiagnosticQueue `json:"queues"`
	Warnings  []string          `json:"warnings,omitempty"`
	CheckedAt time.Time         `json:"checked_at"`
}

// PlannedAction describes an exact OS command or file write (returned in DryRun or audit logs).
type PlannedAction struct {
	Description string            `json:"description"`
	Command     string            `json:"command,omitempty"`
	Args        []string          `json:"args,omitempty"`
	Env         map[string]string `json:"env,omitempty"`
	FilePath    string            `json:"file_path,omitempty"`
	FileContent string            `json:"file_content,omitempty"`
}

// ActionResult reports the concrete actions executed or planned (when DryRun is true).
type ActionResult struct {
	DryRun  bool            `json:"dry_run"`
	Actions []PlannedAction `json:"actions"`
}

// Options configures QueueManager and ServiceManager instances.
type Options struct {
	StateDir string
	DryRun   bool
}

// ServiceConfig configures OS background service installation.
type ServiceConfig struct {
	BinaryPath string
	StateDir   string
	IPPPort    int
	UIPort     int
}

// QueueManager manages OpenPrinterDriver-owned OS print queues and read-only diagnostics.
type QueueManager interface {
	PlatformInfo(ctx context.Context) PlatformInfo
	InstallQueue(ctx context.Context, spec QueueSpec) (*ActionResult, error)
	UninstallQueue(ctx context.Context, queueName string) (*ActionResult, error)
	UninstallAllOwned(ctx context.Context) (*ActionResult, error)
	ListOwnedQueues() ([]OwnedQueueRecord, error)
	Diagnose(ctx context.Context) (*DiagnosticReport, error)
}

// ServiceManager manages the OpenPrinterDriver OS background service / LaunchAgent / systemd user unit.
type ServiceManager interface {
	InstallService(ctx context.Context, cfg ServiceConfig) (*ActionResult, error)
	UninstallService(ctx context.Context) (*ActionResult, error)
	ServiceStatus(ctx context.Context) (installed bool, running bool, err error)
}

// NewQueueManager returns the OS-specific QueueManager implementation.
func NewQueueManager(opts Options) (QueueManager, error) {
	if opts.StateDir == "" {
		return nil, fmt.Errorf("%w: StateDir is required", ErrInvalidSpec)
	}
	m := NewManifest(opts.StateDir)
	if err := m.Load(); err != nil {
		return nil, err
	}
	return newPlatformQueueManager(opts, m), nil
}

// NewServiceManager returns the OS-specific ServiceManager implementation.
func NewServiceManager(opts Options) (ServiceManager, error) {
	if opts.StateDir == "" {
		return nil, fmt.Errorf("%w: StateDir is required", ErrInvalidSpec)
	}
	m := NewManifest(opts.StateDir)
	if err := m.Load(); err != nil {
		return nil, err
	}
	return newPlatformServiceManager(opts, m), nil
}

// OwnershipComment returns the standardized ownership comment stamped onto managed OS queues.
func OwnershipComment(printerID string) string {
	return fmt.Sprintf("%s (%s)", OwnershipTagPrefix, printerID)
}

// HasOwnershipTag reports whether comment carries the OpenPrinterDriver ownership prefix.
func HasOwnershipTag(comment string) bool {
	return strings.HasPrefix(strings.TrimSpace(comment), OwnershipTagPrefix)
}

// ValidateLoopbackIPPURL strictly validates that raw is an http://127.0.0.1:<port>/ipp/printers/<slug>
// or https://127.0.0.1:<port>/ipp/printers/<slug> URL with zero query/fragment/userinfo/control chars.
func ValidateLoopbackIPPURL(raw string) error {
	if raw == "" || len(raw) > 512 {
		return fmt.Errorf("%w: empty or too long", ErrInvalidLoopbackURL)
	}
	if hasUnsafeText(raw) || strings.ContainsAny(raw, " \t\\") {
		return fmt.Errorf("%w: control, whitespace, or backslash disallowed", ErrInvalidLoopbackURL)
	}
	u, err := url.Parse(raw)
	if err != nil {
		return fmt.Errorf("%w: %v", ErrInvalidLoopbackURL, err)
	}
	if u.Scheme != "http" && u.Scheme != "https" {
		return fmt.Errorf("%w: scheme must be http or https", ErrInvalidLoopbackURL)
	}
	if u.User != nil {
		return fmt.Errorf("%w: userinfo disallowed", ErrInvalidLoopbackURL)
	}
	if u.Hostname() != "127.0.0.1" {
		return fmt.Errorf("%w: host must be strictly 127.0.0.1", ErrInvalidLoopbackURL)
	}
	portStr := u.Port()
	port, err := strconv.Atoi(portStr)
	if err != nil || port < 1 || port > 65535 {
		return fmt.Errorf("%w: valid numeric port required", ErrInvalidLoopbackURL)
	}
	if u.RawQuery != "" || u.Fragment != "" {
		return fmt.Errorf("%w: query and fragment disallowed", ErrInvalidLoopbackURL)
	}
	const prefix = "/ipp/printers/"
	if !strings.HasPrefix(u.Path, prefix) {
		return fmt.Errorf("%w: path must start with %s", ErrInvalidLoopbackURL, prefix)
	}
	slug := u.Path[len(prefix):]
	if err := security.ValidatePrinterSlug(slug); err != nil {
		return fmt.Errorf("%w: invalid path slug: %v", ErrInvalidLoopbackURL, err)
	}
	return nil
}

// ValidateLoopbackBrowserURL strictly validates that raw is an http://127.0.0.1:<port>/...
// URL safe to pass to the OS browser launcher (blocking external sites, file://, javascript:, and metacharacters).
func ValidateLoopbackBrowserURL(raw string) error {
	if raw == "" || len(raw) > 1024 {
		return fmt.Errorf("%w: empty or too long", ErrInvalidLoopbackURL)
	}
	if hasUnsafeText(raw) || strings.ContainsAny(raw, " \t\\\"'`<>|&;()$%{}") {
		return fmt.Errorf("%w: unsafe character in browser URL", ErrInvalidLoopbackURL)
	}
	u, err := url.Parse(raw)
	if err != nil {
		return fmt.Errorf("%w: %v", ErrInvalidLoopbackURL, err)
	}
	if u.Scheme != "http" {
		return fmt.Errorf("%w: browser URL scheme must be http", ErrInvalidLoopbackURL)
	}
	if u.User != nil || u.Hostname() != "127.0.0.1" {
		return fmt.Errorf("%w: browser URL host must be strictly 127.0.0.1", ErrInvalidLoopbackURL)
	}
	port, err := strconv.Atoi(u.Port())
	if err != nil || port < 1 || port > 65535 {
		return fmt.Errorf("%w: browser URL requires valid numeric port", ErrInvalidLoopbackURL)
	}
	return nil
}

// OpenBrowser launches the user's default browser ONLY for a strictly validated
// http://127.0.0.1:<port>/... URL using native argv/API invocation (zero shell).
func OpenBrowser(rawURL string) error {
	if err := ValidateLoopbackBrowserURL(rawURL); err != nil {
		return err
	}
	return openBrowserPlatform(rawURL)
}

// ValidateQueueSpec validates every field of spec against strict command-injection allowlists.
// When requireCUPSID is true, QueueName must additionally satisfy security.ValidateCUPSQueueID.
func ValidateQueueSpec(spec QueueSpec, requireCUPSID bool) error {
	if err := security.ValidatePrinterSlug(spec.PrinterID); err != nil {
		return fmt.Errorf("%w: printer_id: %v", ErrInvalidSpec, err)
	}
	if requireCUPSID {
		if err := security.ValidateCUPSQueueID(spec.QueueName); err != nil {
			return fmt.Errorf("%w: queue_name: %v", ErrInvalidSpec, err)
		}
	} else {
		if err := security.ValidateQueueName(spec.QueueName); err != nil {
			return fmt.Errorf("%w: queue_name: %v", ErrInvalidSpec, err)
		}
	}
	if spec.DisplayName != "" {
		if err := security.ValidateQueueName(spec.DisplayName); err != nil {
			return fmt.Errorf("%w: display_name: %v", ErrInvalidSpec, err)
		}
	}
	if err := ValidateLoopbackIPPURL(spec.IPPURL); err != nil {
		return fmt.Errorf("%w: ipp_url: %v", ErrInvalidSpec, err)
	}
	if spec.ModelHint != "" {
		if err := security.ValidateQueueName(spec.ModelHint); err != nil {
			return fmt.Errorf("%w: model_hint: %v", ErrInvalidSpec, err)
		}
	}
	return nil
}

// ValidateBinaryPath ensures binaryPath is an absolute path free of control characters
// and metacharacters that could corrupt service units or launch plists.
func ValidateBinaryPath(p string) error {
	if p == "" || len(p) > 512 {
		return fmt.Errorf("%w: empty or overly long binary path", ErrInvalidSpec)
	}
	if hasUnsafeText(p) || strings.ContainsAny(p, "\"'`$;|&<>") {
		return fmt.Errorf("%w: unsafe character in binary path", ErrInvalidSpec)
	}
	if !isAbsolutePathAnyOS(p) {
		return fmt.Errorf("%w: binary path must be absolute", ErrInvalidSpec)
	}
	return nil
}

func isAbsolutePathAnyOS(p string) bool {
	if filepath.IsAbs(p) || strings.HasPrefix(p, "/") {
		return true
	}
	if len(p) >= 3 && ((p[0] >= 'A' && p[0] <= 'Z') || (p[0] >= 'a' && p[0] <= 'z')) && p[1] == ':' && (p[2] == '\\' || p[2] == '/') {
		return true
	}
	return false
}

// ValidateServiceConfig validates ServiceConfig fields before generating or installing a service.
func ValidateServiceConfig(cfg ServiceConfig) error {
	if err := ValidateBinaryPath(cfg.BinaryPath); err != nil {
		return err
	}
	if cfg.StateDir != "" {
		if hasUnsafeText(cfg.StateDir) || strings.ContainsAny(cfg.StateDir, "\"'`$;|&<>") {
			return fmt.Errorf("%w: unsafe character in state dir", ErrInvalidSpec)
		}
	}
	if cfg.IPPPort < 0 || cfg.IPPPort > 65535 || cfg.UIPort < 0 || cfg.UIPort > 65535 {
		return fmt.Errorf("%w: invalid port in service config", ErrInvalidSpec)
	}
	return nil
}

func (cfg ServiceConfig) normalizedPorts() (ippPort, uiPort int) {
	ippPort = cfg.IPPPort
	if ippPort == 0 {
		ippPort = 16310
	}
	uiPort = cfg.UIPort
	if uiPort == 0 {
		uiPort = 16311
	}
	return ippPort, uiPort
}

// BuildWindowsInstallEnv validates spec and produces the strict environment map
// passed to the static PowerShell queue-install script (zero string interpolation).
func BuildWindowsInstallEnv(spec QueueSpec) (map[string]string, error) {
	if err := ValidateQueueSpec(spec, false); err != nil {
		return nil, err
	}
	return map[string]string{
		"OPD_QUEUE_NAME": spec.QueueName,
		"OPD_IPP_URL":    spec.IPPURL,
		"OPD_COMMENT":    OwnershipComment(spec.PrinterID),
	}, nil
}

// BuildWindowsUninstallEnv validates queueName and produces the strict environment
// map passed to the static PowerShell queue-uninstall script.
func BuildWindowsUninstallEnv(queueName string) (map[string]string, error) {
	if err := security.ValidateQueueName(queueName); err != nil {
		return nil, fmt.Errorf("%w: queue_name: %v", ErrInvalidSpec, err)
	}
	return map[string]string{
		"OPD_QUEUE_NAME": queueName,
		"OPD_TAG_PREFIX": OwnershipTagPrefix,
	}, nil
}

// BuildCUPSInstallArgs validates spec and builds discrete argv arguments for lpadmin
// (never executed via a shell).
func BuildCUPSInstallArgs(spec QueueSpec) ([]string, error) {
	if err := ValidateQueueSpec(spec, true); err != nil {
		return nil, err
	}
	display := spec.DisplayName
	if display == "" {
		display = spec.QueueName
	}
	return []string{
		"-p", spec.QueueName,
		"-E",
		"-v", spec.IPPURL,
		"-m", "everywhere",
		"-D", display,
		"-L", OwnershipComment(spec.PrinterID),
	}, nil
}

// BuildCUPSUninstallArgs validates queueID and builds discrete argv arguments for lpadmin -x.
func BuildCUPSUninstallArgs(queueID string) ([]string, error) {
	if err := security.ValidateCUPSQueueID(queueID); err != nil {
		return nil, fmt.Errorf("%w: queue_name: %v", ErrInvalidSpec, err)
	}
	return []string{"-x", queueID}, nil
}

// RenderLaunchAgentPlist generates a macOS user LaunchAgent XML plist for openprinterd.
func RenderLaunchAgentPlist(cfg ServiceConfig) (string, error) {
	if err := ValidateServiceConfig(cfg); err != nil {
		return "", err
	}
	ippPort, uiPort := cfg.normalizedPorts()
	args := []string{
		cfg.BinaryPath,
		"run",
		"--ipp-port", strconv.Itoa(ippPort),
		"--ui-port", strconv.Itoa(uiPort),
	}
	if cfg.StateDir != "" {
		args = append(args, "--state-dir", cfg.StateDir)
	}

	var b strings.Builder
	b.WriteString("<?xml version=\"1.0\" encoding=\"UTF-8\"?>\n")
	b.WriteString("<!DOCTYPE plist PUBLIC \"-//Apple//DTD PLIST 1.0//EN\" \"http://www.apple.com/DTDs/PropertyList-1.0.dtd\">\n")
	b.WriteString("<plist version=\"1.0\">\n<dict>\n")
	b.WriteString("\t<key>Label</key>\n\t<string>")
	b.WriteString(xmlEscape(DarwinLaunchAgentLabel))
	b.WriteString("</string>\n")
	b.WriteString("\t<key>ProgramArguments</key>\n\t<array>\n")
	for _, a := range args {
		b.WriteString("\t\t<string>")
		b.WriteString(xmlEscape(a))
		b.WriteString("</string>\n")
	}
	b.WriteString("\t</array>\n")
	b.WriteString("\t<key>RunAtLoad</key>\n\t<true/>\n")
	b.WriteString("\t<key>KeepAlive</key>\n\t<true/>\n")
	if cfg.StateDir != "" {
		b.WriteString("\t<key>StandardOutPath</key>\n\t<string>")
		b.WriteString(xmlEscape(stdpath.Join(cfg.StateDir, "openprinterd.log")))
		b.WriteString("</string>\n")
		b.WriteString("\t<key>StandardErrorPath</key>\n\t<string>")
		b.WriteString(xmlEscape(stdpath.Join(cfg.StateDir, "openprinterd.err.log")))
		b.WriteString("</string>\n")
	}
	b.WriteString("</dict>\n</plist>\n")
	return b.String(), nil
}

// RenderSystemdUserUnit generates a Linux systemd --user service unit for openprinterd.
func RenderSystemdUserUnit(cfg ServiceConfig) (string, error) {
	if err := ValidateServiceConfig(cfg); err != nil {
		return "", err
	}
	ippPort, uiPort := cfg.normalizedPorts()
	execParts := []string{
		systemdQuote(cfg.BinaryPath),
		"run",
		"--ipp-port", strconv.Itoa(ippPort),
		"--ui-port", strconv.Itoa(uiPort),
	}
	if cfg.StateDir != "" {
		execParts = append(execParts, "--state-dir", systemdQuote(cfg.StateDir))
	}

	var b strings.Builder
	b.WriteString("[Unit]\n")
	b.WriteString("Description=OpenPrinterDriver Local IPP Everywhere Print Service\n")
	b.WriteString("After=network-online.target\n\n")
	b.WriteString("[Service]\n")
	b.WriteString("Type=simple\n")
	b.WriteString("ExecStart=")
	b.WriteString(strings.Join(execParts, " "))
	b.WriteString("\n")
	b.WriteString("Restart=on-failure\n")
	b.WriteString("RestartSec=3\n")
	b.WriteString("NoNewPrivileges=true\n\n")
	b.WriteString("[Install]\n")
	b.WriteString("WantedBy=default.target\n")
	return b.String(), nil
}

// ParseWindowsPrintersJSON parses read-only JSON output from Windows Get-Printer
// (handling empty output, single-object JSON, or JSON arrays) into DiagnosticQueues.
func ParseWindowsPrintersJSON(raw []byte, owned map[string]OwnedQueueRecord) ([]DiagnosticQueue, error) {
	trimmed := bytes.TrimSpace(raw)
	if len(trimmed) == 0 || string(trimmed) == "null" {
		return nil, nil
	}

	type winPrinterRow struct {
		Name          string `json:"Name"`
		DriverName    string `json:"DriverName"`
		PortName      string `json:"PortName"`
		PortDesc      string `json:"PortDesc"`
		Comment       string `json:"Comment"`
		PrinterStatus string `json:"PrinterStatus"`
	}

	var rows []winPrinterRow
	if trimmed[0] == '[' {
		if err := json.Unmarshal(trimmed, &rows); err != nil {
			return nil, fmt.Errorf("osprint: parse Get-Printer array: %w", err)
		}
	} else {
		var single winPrinterRow
		if err := json.Unmarshal(trimmed, &single); err != nil {
			return nil, fmt.Errorf("osprint: parse Get-Printer object: %w", err)
		}
		if single.Name != "" {
			rows = []winPrinterRow{single}
		}
	}

	out := make([]DiagnosticQueue, 0, len(rows))
	for _, r := range rows {
		name := security.StripControlAndBidi(r.Name, 128)
		driver := security.StripControlAndBidi(r.DriverName, 128)
		port := security.StripControlAndBidi(r.PortName, 128)
		status := security.StripControlAndBidi(r.PrinterStatus, 64)
		comment := security.StripControlAndBidi(r.Comment, 128)

		upperPort := strings.ToUpper(port)
		upperDesc := strings.ToUpper(r.PortDesc)
		isWSD := strings.HasPrefix(upperPort, "WSD-") || strings.Contains(upperDesc, "WSD")

		_, inManifest := owned[name]
		isOwned := inManifest || HasOwnershipTag(comment)

		var rec string
		switch {
		case isOwned:
			rec = "Managed by OpenPrinterDriver (loopback IPP Everywhere)."
		case isWSD:
			rec = "Uses legacy Windows WSD port (prone to stale-Ready hangs & DHCP drift); pair via OpenPrinterDriver without removing existing queue."
		case strings.Contains(strings.ToLower(driver), "class driver") && !strings.Contains(strings.ToLower(driver), "ipp"):
			rec = "Uses legacy V4 class driver; OpenPrinterDriver can provide an IPP Everywhere queue alongside it."
		}

		out = append(out, DiagnosticQueue{
			Name:           name,
			Driver:         driver,
			Port:           port,
			IsWSD:          isWSD,
			IsOwned:        isOwned,
			Status:         status,
			Recommendation: rec,
		})
	}
	return out, nil
}

// ParseLPStatOutput parses read-only `lpstat -v` and `lpstat -p` output into DiagnosticQueues.
func ParseLPStatOutput(vOut, pOut string, owned map[string]OwnedQueueRecord) []DiagnosticQueue {
	statusByName := make(map[string]string)
	for _, line := range strings.Split(pOut, "\n") {
		line = strings.TrimSpace(line)
		if !strings.HasPrefix(line, "printer ") {
			continue
		}
		rest := strings.TrimPrefix(line, "printer ")
		fields := strings.Fields(rest)
		if len(fields) < 2 {
			continue
		}
		name := security.StripControlAndBidi(fields[0], 128)
		status := security.StripControlAndBidi(strings.Join(fields[1:], " "), 128)
		statusByName[name] = status
	}

	var out []DiagnosticQueue
	seen := make(map[string]bool)
	for _, line := range strings.Split(vOut, "\n") {
		line = strings.TrimSpace(line)
		const pfx = "device for "
		if !strings.HasPrefix(line, pfx) {
			continue
		}
		rest := strings.TrimPrefix(line, pfx)
		colon := strings.IndexByte(rest, ':')
		if colon <= 0 {
			continue
		}
		name := security.StripControlAndBidi(strings.TrimSpace(rest[:colon]), 128)
		uri := security.StripControlAndBidi(strings.TrimSpace(rest[colon+1:]), 256)
		seen[name] = true

		_, inManifest := owned[name]
		isOwned := inManifest || strings.HasPrefix(name, "opd-")
		rec := ""
		if isOwned {
			rec = "Managed by OpenPrinterDriver (loopback IPP Everywhere)."
		} else if strings.HasPrefix(uri, "socket://") || strings.HasPrefix(uri, "lpd://") {
			rec = "Uses static raw network URI (breaks on DHCP IP change); pair via OpenPrinterDriver for resilient rebinding."
		} else if strings.HasPrefix(uri, "ipp://") && !strings.Contains(uri, "127.0.0.1") {
			rec = "Direct LAN IPP URI may break if printer IP changes; OpenPrinterDriver adds automatic identity rebinding."
		}

		out = append(out, DiagnosticQueue{
			Name:           name,
			Driver:         "CUPS",
			Port:           uri,
			IsWSD:          false,
			IsOwned:        isOwned,
			Status:         statusByName[name],
			Recommendation: rec,
		})
	}
	for name, st := range statusByName {
		if seen[name] {
			continue
		}
		_, inManifest := owned[name]
		out = append(out, DiagnosticQueue{
			Name:    name,
			Driver:  "CUPS",
			IsOwned: inManifest || strings.HasPrefix(name, "opd-"),
			Status:  st,
		})
	}
	return out
}

// Manifest manages thread-safe atomic persistence of owned_queues.json (schema_version: 1).
type Manifest struct {
	mu   sync.RWMutex
	path string
	data ManifestData
}

// NewManifest returns a Manifest bound to stateDir/owned_queues.json.
func NewManifest(stateDir string) *Manifest {
	return &Manifest{
		path: filepath.Join(stateDir, ManifestFileName),
		data: ManifestData{
			SchemaVersion: ManifestSchemaVersion,
			Queues:        []OwnedQueueRecord{},
		},
	}
}

// Path returns the full filesystem path to owned_queues.json.
func (m *Manifest) Path() string {
	return m.path
}

// Load reads owned_queues.json from disk. Missing files initialize an empty v1 manifest.
func (m *Manifest) Load() error {
	m.mu.Lock()
	defer m.mu.Unlock()

	raw, err := os.ReadFile(m.path)
	if err != nil {
		if os.IsNotExist(err) {
			m.data = ManifestData{
				SchemaVersion: ManifestSchemaVersion,
				Queues:        []OwnedQueueRecord{},
			}
			return nil
		}
		return fmt.Errorf("osprint: read manifest: %w", err)
	}

	var parsed ManifestData
	if err := json.Unmarshal(raw, &parsed); err != nil {
		return fmt.Errorf("%w: %v", ErrCorruptManifest, err)
	}
	if parsed.SchemaVersion != ManifestSchemaVersion {
		return fmt.Errorf("%w: unsupported schema_version %d", ErrCorruptManifest, parsed.SchemaVersion)
	}
	if parsed.Queues == nil {
		parsed.Queues = []OwnedQueueRecord{}
	}
	m.data = parsed
	return nil
}

// Save atomically persists the manifest via private temp file + fsync + replace.
func (m *Manifest) Save() error {
	m.mu.Lock()
	defer m.mu.Unlock()
	return m.saveLocked()
}

func (m *Manifest) saveLocked() error {
	dir := filepath.Dir(m.path)
	if err := security.EnsurePrivateDir(dir); err != nil {
		return fmt.Errorf("osprint: ensure manifest dir: %w", err)
	}
	m.data.SchemaVersion = ManifestSchemaVersion
	payload, err := json.MarshalIndent(m.data, "", "  ")
	if err != nil {
		return fmt.Errorf("osprint: marshal manifest: %w", err)
	}
	payload = append(payload, '\n')

	var rnd [8]byte
	if _, err := rand.Read(rnd[:]); err != nil {
		return fmt.Errorf("osprint: temp suffix: %w", err)
	}
	tmpPath := filepath.Join(dir, "."+ManifestFileName+"."+hex.EncodeToString(rnd[:])+".tmp")

	f, err := security.CreatePrivateFile(tmpPath)
	if err != nil {
		return fmt.Errorf("osprint: create temp manifest: %w", err)
	}
	if _, err := f.Write(payload); err != nil {
		_ = f.Close()
		_ = os.Remove(tmpPath)
		return fmt.Errorf("osprint: write temp manifest: %w", err)
	}
	if err := f.Sync(); err != nil {
		_ = f.Close()
		_ = os.Remove(tmpPath)
		return fmt.Errorf("osprint: sync temp manifest: %w", err)
	}
	if err := f.Close(); err != nil {
		_ = os.Remove(tmpPath)
		return fmt.Errorf("osprint: close temp manifest: %w", err)
	}
	if err := replaceFileAtomic(tmpPath, m.path); err != nil {
		_ = os.Remove(tmpPath)
		return fmt.Errorf("osprint: replace manifest: %w", err)
	}
	return nil
}

// RecordQueue upserts an owned queue entry and saves atomically.
func (m *Manifest) RecordQueue(rec OwnedQueueRecord) error {
	m.mu.Lock()
	defer m.mu.Unlock()

	if rec.CreatedAt.IsZero() {
		rec.CreatedAt = time.Now().UTC()
	}
	if rec.OS == "" {
		rec.OS = runtime.GOOS
	}

	prev := append([]OwnedQueueRecord(nil), m.data.Queues...)
	replaced := false
	for i := range m.data.Queues {
		if m.data.Queues[i].QueueName == rec.QueueName || m.data.Queues[i].PrinterID == rec.PrinterID {
			m.data.Queues[i] = rec
			replaced = true
			break
		}
	}
	if !replaced {
		m.data.Queues = append(m.data.Queues, rec)
	}
	if err := m.saveLocked(); err != nil {
		m.data.Queues = prev
		return err
	}
	return nil
}

// RemoveQueue deletes queueName from the manifest and saves atomically.
func (m *Manifest) RemoveQueue(queueName string) error {
	m.mu.Lock()
	defer m.mu.Unlock()

	prev := append([]OwnedQueueRecord(nil), m.data.Queues...)
	next := make([]OwnedQueueRecord, 0, len(m.data.Queues))
	for _, q := range m.data.Queues {
		if q.QueueName != queueName {
			next = append(next, q)
		}
	}
	m.data.Queues = next
	if err := m.saveLocked(); err != nil {
		m.data.Queues = prev
		return err
	}
	return nil
}

// FindQueue looks up an owned queue record by exact OS queue name.
func (m *Manifest) FindQueue(queueName string) (OwnedQueueRecord, bool) {
	m.mu.RLock()
	defer m.mu.RUnlock()
	for _, q := range m.data.Queues {
		if q.QueueName == queueName {
			return q, true
		}
	}
	return OwnedQueueRecord{}, false
}

// FindByPrinterID looks up an owned queue record by stable printer ID/slug.
func (m *Manifest) FindByPrinterID(printerID string) (OwnedQueueRecord, bool) {
	m.mu.RLock()
	defer m.mu.RUnlock()
	for _, q := range m.data.Queues {
		if q.PrinterID == printerID {
			return q, true
		}
	}
	return OwnedQueueRecord{}, false
}

// IsOwnedQueue reports whether queueName is registered in owned_queues.json.
func (m *Manifest) IsOwnedQueue(queueName string) bool {
	_, ok := m.FindQueue(queueName)
	return ok
}

// ListQueues returns a defensive copy of all owned queue records.
func (m *Manifest) ListQueues() []OwnedQueueRecord {
	m.mu.RLock()
	defer m.mu.RUnlock()
	out := make([]OwnedQueueRecord, len(m.data.Queues))
	copy(out, m.data.Queues)
	return out
}

// OwnedMap returns owned queues indexed by QueueName.
func (m *Manifest) OwnedMap() map[string]OwnedQueueRecord {
	m.mu.RLock()
	defer m.mu.RUnlock()
	res := make(map[string]OwnedQueueRecord, len(m.data.Queues))
	for _, q := range m.data.Queues {
		res[q.QueueName] = q
	}
	return res
}

// SetService updates the owned service record and persists atomically.
func (m *Manifest) SetService(rec *OwnedServiceRecord) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	prev := m.data.Service
	if rec != nil {
		cp := *rec
		if cp.UpdatedAt.IsZero() {
			cp.UpdatedAt = time.Now().UTC()
		}
		m.data.Service = &cp
	} else {
		m.data.Service = nil
	}
	if err := m.saveLocked(); err != nil {
		m.data.Service = prev
		return err
	}
	return nil
}

// Service returns a defensive copy of the owned service record (or nil).
func (m *Manifest) Service() *OwnedServiceRecord {
	m.mu.RLock()
	defer m.mu.RUnlock()
	if m.data.Service == nil {
		return nil
	}
	cp := *m.data.Service
	return &cp
}

func replaceFileAtomic(tmpPath, dstPath string) error {
	if err := os.Rename(tmpPath, dstPath); err == nil {
		return nil
	}
	// On Windows, Rename fails if destination exists; replace via remove + rename retry.
	var lastErr error
	for attempt := 0; attempt < 3; attempt++ {
		_ = os.Remove(dstPath)
		if err := os.Rename(tmpPath, dstPath); err == nil {
			return nil
		} else {
			lastErr = err
		}
		time.Sleep(15 * time.Millisecond)
	}
	return lastErr
}

func hasUnsafeText(s string) bool {
	for _, r := range s {
		if r <= 0x1F || (r >= 0x7F && r <= 0x9F) {
			return true
		}
		if (r >= 0x202A && r <= 0x202E) || (r >= 0x2066 && r <= 0x2069) {
			return true
		}
	}
	return false
}

func xmlEscape(s string) string {
	var b bytes.Buffer
	_ = xml.EscapeText(&b, []byte(s))
	return b.String()
}

func systemdQuote(s string) string {
	if strings.ContainsAny(s, " \t") {
		return `"` + s + `"`
	}
	return s
}
