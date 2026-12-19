package main

import (
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"time"

	"github.com/David-BOOM/OpenPrinterDriver/internal/security"
)

const (
	// ConfigSchemaVersion is the on-disk schema version of config.json.
	ConfigSchemaVersion = 1
	// DefaultIPPPort is the default loopback IPP Everywhere server port.
	DefaultIPPPort = 16310
	// DefaultUIPort is the default opt-in loopback Web UI port.
	DefaultUIPort = 16311

	// ConfigFileName is the atomic daemon configuration file in StateDir.
	ConfigFileName = "config.json"
	// APITokenFileName stores the private 256-bit Web UI bearer token when --web-ui is enabled.
	APITokenFileName = "api.token"
	// PrintersFileName is the Identity Graph persistence file in StateDir.
	PrintersFileName = "printers.json"
)

// AppVersion is the OpenPrinterDriver release version (overrideable at build time via -ldflags).
var AppVersion = "0.1.0"

// ErrCorruptConfig indicates config.json is unreadable or has an unsupported schema version.
var ErrCorruptConfig = errors.New("config: corrupt or unsupported config.json")

// Config holds daemon, loopback server, IPC, and UI launch settings.
type Config struct {
	SchemaVersion  int    `json:"schema_version"`
	IPPPort        int    `json:"ipp_port"`
	UIPort         int    `json:"ui_port"`
	StateDir       string `json:"state_dir,omitempty"`
	IPCAddr        string `json:"ipc_addr,omitempty"`
	EnableWebUI    bool   `json:"enable_web_ui,omitempty"`
	OpenWebUI      bool   `json:"open_web_ui,omitempty"`
	MockPrinter    bool   `json:"mock_printer,omitempty"`
	Headless       bool   `json:"headless,omitempty"`
	ForceTUI       bool   `json:"force_tui,omitempty"`
	StartMinimized bool   `json:"start_minimized,omitempty"`

	// Runtime/test-only overrides (never persisted to config.json).
	EphemeralIPPPort bool `json:"-"`
	EphemeralUIPort  bool `json:"-"`
	DisableTray      bool `json:"-"`
	DryRunOS         bool `json:"-"`
}

// DefaultConfig returns a Config populated with safe production defaults.
func DefaultConfig() Config {
	return Config{
		SchemaVersion: ConfigSchemaVersion,
		IPPPort:       DefaultIPPPort,
		UIPort:        DefaultUIPort,
	}
}

// Normalize validates ports and fills defaults without touching the filesystem.
func (c Config) Normalize() (Config, error) {
	if c.SchemaVersion == 0 {
		c.SchemaVersion = ConfigSchemaVersion
	}
	if c.IPPPort == 0 && !c.EphemeralIPPPort {
		c.IPPPort = DefaultIPPPort
	}
	if c.UIPort == 0 && !c.EphemeralUIPort {
		c.UIPort = DefaultUIPort
	}
	if c.IPPPort < 0 || c.IPPPort > 65535 || (!c.EphemeralIPPPort && c.IPPPort == 0) {
		return c, fmt.Errorf("invalid --ipp-port %d (must be 1..65535)", c.IPPPort)
	}
	if c.UIPort < 0 || c.UIPort > 65535 || (!c.EphemeralUIPort && c.UIPort == 0) {
		return c, fmt.Errorf("invalid --ui-port %d (must be 1..65535)", c.UIPort)
	}
	if c.OpenWebUI {
		c.EnableWebUI = true
	}
	c.StateDir = strings.TrimSpace(c.StateDir)
	c.IPCAddr = strings.TrimSpace(c.IPCAddr)
	return c, nil
}

// DefaultStateDir returns the OS-appropriate private per-user state directory
// for OpenPrinterDriver without modifying the filesystem yet.
func DefaultStateDir() (string, error) {
	switch runtime.GOOS {
	case "windows":
		if local := strings.TrimSpace(os.Getenv("LOCALAPPDATA")); local != "" {
			return filepath.Join(local, "OpenPrinterDriver"), nil
		}
		if cfgDir, err := os.UserConfigDir(); err == nil && cfgDir != "" {
			return filepath.Join(cfgDir, "OpenPrinterDriver"), nil
		}
		home, err := os.UserHomeDir()
		if err != nil {
			return "", fmt.Errorf("resolve Windows state dir: %w", err)
		}
		return filepath.Join(home, "AppData", "Local", "OpenPrinterDriver"), nil

	case "darwin":
		home, err := os.UserHomeDir()
		if err == nil && home != "" {
			return filepath.Join(home, "Library", "Application Support", "OpenPrinterDriver"), nil
		}
		cfgDir, err := os.UserConfigDir()
		if err != nil {
			return "", fmt.Errorf("resolve macOS state dir: %w", err)
		}
		return filepath.Join(cfgDir, "OpenPrinterDriver"), nil

	default:
		if xdg := strings.TrimSpace(os.Getenv("XDG_STATE_HOME")); xdg != "" {
			return filepath.Join(xdg, "openprinterd"), nil
		}
		home, err := os.UserHomeDir()
		if err != nil {
			return "", fmt.Errorf("resolve Linux state dir: %w", err)
		}
		return filepath.Join(home, ".local", "state", "openprinterd"), nil
	}
}

// ResolveStateDir resolves explicit (or DefaultStateDir) and optionally ensures
// the private directory ACL exists on disk.
func ResolveStateDir(explicit string, create bool) (string, error) {
	dir := strings.TrimSpace(explicit)
	if dir == "" {
		var err error
		dir, err = DefaultStateDir()
		if err != nil {
			return "", err
		}
	}
	dir = filepath.Clean(dir)
	if create {
		if err := security.EnsurePrivateDir(dir); err != nil {
			return "", fmt.Errorf("secure state directory %s: %w", dir, err)
		}
	}
	return dir, nil
}

// LoadConfig reads config.json from stateDir, returning DefaultConfig when absent.
func LoadConfig(stateDir string) (Config, error) {
	cfg := DefaultConfig()
	cfg.StateDir = stateDir
	if strings.TrimSpace(stateDir) == "" {
		return cfg, nil
	}

	path := filepath.Join(stateDir, ConfigFileName)
	f, err := security.OpenPrivateFile(path)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return cfg, nil
		}
		return cfg, fmt.Errorf("open %s: %w", path, err)
	}
	defer f.Close()

	data, err := io.ReadAll(io.LimitReader(f, 256<<10))
	if err != nil {
		return cfg, fmt.Errorf("read %s: %w", path, err)
	}
	if len(data) == 0 {
		return cfg, fmt.Errorf("%w: empty file", ErrCorruptConfig)
	}

	var loaded Config
	if err := json.Unmarshal(data, &loaded); err != nil {
		return cfg, fmt.Errorf("%w: %v", ErrCorruptConfig, err)
	}
	if loaded.SchemaVersion != ConfigSchemaVersion {
		return cfg, fmt.Errorf("%w: unsupported schema_version %d (want %d)", ErrCorruptConfig, loaded.SchemaVersion, ConfigSchemaVersion)
	}
	if loaded.IPPPort == 0 {
		loaded.IPPPort = DefaultIPPPort
	}
	if loaded.UIPort == 0 {
		loaded.UIPort = DefaultUIPort
	}
	loaded.StateDir = stateDir
	return loaded, nil
}

// SaveConfig atomically writes config.json (schema_version=1) inside a
// private-ACL stateDir (tmp -> fsync -> close -> atomic replace).
func SaveConfig(stateDir string, cfg Config) error {
	if strings.TrimSpace(stateDir) == "" {
		return errors.New("config: stateDir is required")
	}
	if err := security.EnsurePrivateDir(stateDir); err != nil {
		return fmt.Errorf("ensure state dir: %w", err)
	}

	toWrite := cfg
	toWrite.SchemaVersion = ConfigSchemaVersion
	if toWrite.IPPPort == 0 {
		toWrite.IPPPort = DefaultIPPPort
	}
	if toWrite.UIPort == 0 {
		toWrite.UIPort = DefaultUIPort
	}
	toWrite.StateDir = ""

	data, err := json.MarshalIndent(toWrite, "", "  ")
	if err != nil {
		return fmt.Errorf("marshal config: %w", err)
	}
	data = append(data, '\n')
	return writePrivateFileAtomic(filepath.Join(stateDir, ConfigFileName), data)
}

// LoadOrCreateAPIToken loads an existing private api.token or generates and
// persists a fresh 256-bit CSPRNG token under strict OS ACLs. Called ONLY when
// opt-in Web UI (--web-ui / --open-ui) is active.
func LoadOrCreateAPIToken(stateDir string) (*security.TokenStore, error) {
	if err := security.EnsurePrivateDir(stateDir); err != nil {
		return nil, fmt.Errorf("ensure state dir for api.token: %w", err)
	}
	tokenPath := filepath.Join(stateDir, APITokenFileName)
	if tok, err := ReadAPIToken(stateDir); err == nil && tok != "" {
		if ts, err := security.NewTokenStoreWithToken(tok); err == nil {
			return ts, nil
		}
	}

	ts, err := security.NewTokenStore()
	if err != nil {
		return nil, fmt.Errorf("generate API token: %w", err)
	}
	if err := writePrivateFileAtomic(tokenPath, []byte(ts.Token()+"\n")); err != nil {
		return nil, fmt.Errorf("persist api.token: %w", err)
	}
	return ts, nil
}

// ReadAPIToken reads the persisted private Web UI bearer token from stateDir.
func ReadAPIToken(stateDir string) (string, error) {
	if strings.TrimSpace(stateDir) == "" {
		return "", errors.New("stateDir is required")
	}
	path := filepath.Join(stateDir, APITokenFileName)
	f, err := security.OpenPrivateFile(path)
	if err != nil {
		return "", err
	}
	defer f.Close()

	data, err := io.ReadAll(io.LimitReader(f, 4096))
	if err != nil {
		return "", err
	}
	tok := strings.TrimSpace(string(data))
	if tok == "" {
		return "", security.ErrInvalidToken
	}
	return tok, nil
}

func writePrivateFileAtomic(path string, content []byte) error {
	dir := filepath.Dir(path)
	var rnd [8]byte
	if _, err := rand.Read(rnd[:]); err != nil {
		return fmt.Errorf("random tmp suffix: %w", err)
	}
	tmpPath := filepath.Join(dir, fmt.Sprintf(".%s.%s.tmp", filepath.Base(path), hex.EncodeToString(rnd[:])))

	f, err := security.CreatePrivateFile(tmpPath)
	if err != nil {
		return err
	}
	cleanup := true
	defer func() {
		if cleanup {
			_ = os.Remove(tmpPath)
		}
	}()

	if _, err := f.Write(content); err != nil {
		_ = f.Close()
		return err
	}
	if err := f.Sync(); err != nil {
		_ = f.Close()
		return err
	}
	if err := f.Close(); err != nil {
		return err
	}

	var renameErr error
	for attempt := 0; attempt < 5; attempt++ {
		renameErr = os.Rename(tmpPath, path)
		if renameErr == nil {
			cleanup = false
			return nil
		}
		if runtime.GOOS != "windows" {
			break
		}
		time.Sleep(time.Duration(attempt+1) * 15 * time.Millisecond)
	}
	return fmt.Errorf("atomic replace %s: %w", path, renameErr)
}
