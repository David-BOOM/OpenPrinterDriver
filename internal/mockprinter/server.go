// Package mockprinter implements an in-process Chaos Mock Printer Harness for
// automated integration testing (Chaos 1..8, CSO SSRF/TOFU regressions) and
// zero-hardware demo mode (`openprinterd run --mock-printer`).
//
// All network listeners bind strictly to loopback (127.0.0.1:0) using pure Go
// stdlib, goipp, internal/raster, internal/identity, and internal/security.
package mockprinter

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"errors"
	"fmt"
	"io"
	"log"
	"math/big"
	"net"
	"net/http"
	"slices"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/OpenPrinting/goipp"

	"github.com/David-BOOM/OpenPrinterDriver/internal/identity"
	"github.com/David-BOOM/OpenPrinterDriver/internal/security"
)

// ErrClosed is returned when mutating or restarting a MockPrinter after Close().
var ErrClosed = errors.New("mockprinter: server closed")

const (
	maxIPPRequestHeaderBytes = 1 << 20 // 1 MiB cap for IPP header framing
	minTestEphemeralPort     = 32768   // Matches security.SafeDialContext loopback test range
)

// MarkerSupply describes a single ink or toner supply reported via IPP
// marker-* / printer-supply attributes and SNMP Printer-MIB OIDs.
type MarkerSupply struct {
	Name      string // e.g. "Black Ink"
	Type      string // e.g. "ink", "toner"
	Color     string // e.g. "#000000"
	Level     int    // 0..100, or -1 (N/A), -2 (Unknown), -3 (OK)
	HighLevel int    // e.g. 100
	LowLevel  int    // e.g. 10
}

// Profile defines the static identity, transport mix, PDL capabilities,
// supply levels, and initial chaos configuration for a MockPrinter.
type Profile struct {
	Name         string
	MakeAndModel string
	UUID         string
	Serial       string
	MAC          string
	WSDUUID      string
	ResourcePath string // Default "ipp/print"
	LPRQueue     string // Default "lp"

	EnableIPP     bool
	EnableIPPS    bool
	EnableRAW9100 bool
	EnableLPR515  bool
	EnableSNMP    bool

	Capabilities   identity.Capabilities
	ColorSupported bool
	Markers        []MarkerSupply
	IPPFeatures    []string
	InitialChaos   ChaosConfig
}

// Clone returns a defensive deep copy of Profile.
func (p Profile) Clone() Profile {
	out := p
	out.Capabilities = cloneCapabilities(p.Capabilities)
	if p.Markers != nil {
		out.Markers = slices.Clone(p.Markers)
	}
	if p.IPPFeatures != nil {
		out.IPPFeatures = slices.Clone(p.IPPFeatures)
	}
	out.InitialChaos = p.InitialChaos.Clone()
	return out
}

func cloneCapabilities(c identity.Capabilities) identity.Capabilities {
	out := c
	if c.DocumentFormats != nil {
		out.DocumentFormats = slices.Clone(c.DocumentFormats)
	}
	if c.ColorModes != nil {
		out.ColorModes = slices.Clone(c.ColorModes)
	}
	if c.SidesSupported != nil {
		out.SidesSupported = slices.Clone(c.SidesSupported)
	}
	if c.MediaSupported != nil {
		out.MediaSupported = slices.Clone(c.MediaSupported)
	}
	if c.ResolutionsDPI != nil {
		out.ResolutionsDPI = slices.Clone(c.ResolutionsDPI)
	}
	if c.URFSupported != nil {
		out.URFSupported = slices.Clone(c.URFSupported)
	}
	if c.PWGRasterSpaces != nil {
		out.PWGRasterSpaces = slices.Clone(c.PWGRasterSpaces)
	}
	if c.SupportsCreateJob != nil {
		v := *c.SupportsCreateJob
		out.SupportsCreateJob = &v
	}
	return out
}

// ProfileHPSmartTank returns a realistic HP Smart Tank 670 series profile:
// PWG Raster + Apple URF + PCLm (NO native PDF), automatic duplex (long & short
// edge, flipped sheet-back), RejectChunked=true, FailExpect100=true, and
// realistic CMYK ink-tank levels.
func ProfileHPSmartTank() Profile {
	supportsCreate := true
	return Profile{
		Name:           "HP Smart Tank 670 series",
		MakeAndModel:   "HP Smart Tank 670 series",
		UUID:           "58f93a40-6700-4a1b-9c2d-001122334455",
		Serial:         "TH28A4G091",
		MAC:            "a4:5d:36:67:01:02",
		WSDUUID:        "58f93a40-6700-4a1b-9c2d-001122334455",
		ResourcePath:   "ipp/print",
		EnableIPP:      true,
		EnableIPPS:     true,
		EnableSNMP:     true,
		ColorSupported: true,
		Capabilities: identity.Capabilities{
			DocumentFormats: []string{
				"image/pwg-raster",
				"image/urf",
				"application/PCLm",
				"image/jpeg",
			},
			ColorModes: []string{"color", "monochrome", "auto"},
			SidesSupported: []string{
				"one-sided",
				"two-sided-long-edge",
				"two-sided-short-edge",
			},
			MediaSupported: []string{
				"na_letter_8.5x11in",
				"iso_a4_210x297mm",
				"na_legal_8.5x14in",
				"iso_a5_148x210mm",
				"na_index-4x6_4x6in",
			},
			MediaDefault:      "na_letter_8.5x11in",
			ResolutionsDPI:    []int{300, 600},
			MaxCopies:         99,
			SheetBack:         "flipped",
			URFSupported:      []string{"CP1", "W8", "SRGB24", "RS300-600", "DM2", "PQ3-4-5"},
			PWGRasterSpaces:   []string{"srgb_8", "sgray_8"},
			NativePDF:         false,
			NativeDuplex:      true,
			SupportsCreateJob: &supportsCreate,
		},
		Markers: []MarkerSupply{
			{Name: "Black Ink", Type: "ink", Color: "#000000", Level: 78, HighLevel: 100, LowLevel: 10},
			{Name: "Cyan Ink", Type: "ink", Color: "#00FFFF", Level: 64, HighLevel: 100, LowLevel: 10},
			{Name: "Magenta Ink", Type: "ink", Color: "#FF00FF", Level: 52, HighLevel: 100, LowLevel: 10},
			{Name: "Yellow Ink", Type: "ink", Color: "#FFFF00", Level: 41, HighLevel: 100, LowLevel: 10},
		},
		IPPFeatures: []string{"ipp-everywhere", "airprint-1.7", "mopria-2.0"},
		InitialChaos: ChaosConfig{
			RejectChunked: true,
			FailExpect100: true,
			PrinterState:  PrinterStateIdle,
			StateReasons:  []string{"none"},
		},
	}
}

// ProfileAirPrintURF returns an AirPrint URF-only consumer printer profile
// (no PWG Raster, no native PDF, CP1 copy limit, rotated sheet-back).
func ProfileAirPrintURF() Profile {
	supportsCreate := true
	return Profile{
		Name:           "Canon PIXMA TS8300 series",
		MakeAndModel:   "Canon PIXMA TS8300 series",
		UUID:           "a1b2c3d4-8300-4e5f-8a9b-112233445566",
		Serial:         "CN8300AIR01",
		MAC:            "00:1e:8f:83:00:01",
		WSDUUID:        "a1b2c3d4-8300-4e5f-8a9b-112233445566",
		ResourcePath:   "ipp/print",
		EnableIPP:      true,
		EnableIPPS:     true,
		EnableSNMP:     true,
		ColorSupported: true,
		Capabilities: identity.Capabilities{
			DocumentFormats: []string{"image/urf", "image/jpeg"},
			ColorModes:      []string{"color", "monochrome", "auto"},
			SidesSupported: []string{
				"one-sided",
				"two-sided-long-edge",
				"two-sided-short-edge",
			},
			MediaSupported: []string{
				"na_letter_8.5x11in",
				"iso_a4_210x297mm",
				"na_index-4x6_4x6in",
			},
			MediaDefault:      "na_letter_8.5x11in",
			ResolutionsDPI:    []int{300, 600},
			MaxCopies:         1,
			SheetBack:         "rotated",
			URFSupported:      []string{"CP1", "W8", "SRGB24", "RS300-600", "DM3", "PQ3-4-5"},
			NativePDF:         false,
			NativeDuplex:      true,
			SupportsCreateJob: &supportsCreate,
		},
		Markers: []MarkerSupply{
			{Name: "Black Ink", Type: "ink", Color: "#000000", Level: 85, HighLevel: 100, LowLevel: 10},
			{Name: "Cyan Ink", Type: "ink", Color: "#00FFFF", Level: 60, HighLevel: 100, LowLevel: 10},
			{Name: "Magenta Ink", Type: "ink", Color: "#FF00FF", Level: 55, HighLevel: 100, LowLevel: 10},
			{Name: "Yellow Ink", Type: "ink", Color: "#FFFF00", Level: 48, HighLevel: 100, LowLevel: 10},
		},
		IPPFeatures: []string{"airprint-1.7"},
		InitialChaos: ChaosConfig{
			PrinterState: PrinterStateIdle,
			StateReasons: []string{"none"},
		},
	}
}

// ProfilePDFEverywhere returns a full IPP Everywhere printer profile supporting
// native application/pdf pass-through AND image/pwg-raster (including black_1).
func ProfilePDFEverywhere() Profile {
	supportsCreate := true
	return Profile{
		Name:           "Brother MFC-L3770CDW series",
		MakeAndModel:   "Brother MFC-L3770CDW series",
		UUID:           "b7e8f9a0-3770-4c1d-8e2f-223344556677",
		Serial:         "U64912B3J3770",
		MAC:            "3c:2a:f4:37:70:01",
		WSDUUID:        "b7e8f9a0-3770-4c1d-8e2f-223344556677",
		ResourcePath:   "ipp/print",
		EnableIPP:      true,
		EnableIPPS:     true,
		EnableSNMP:     true,
		ColorSupported: true,
		Capabilities: identity.Capabilities{
			DocumentFormats: []string{
				"application/pdf",
				"image/pwg-raster",
				"image/urf",
				"application/octet-stream",
			},
			ColorModes: []string{"color", "monochrome", "bi-level", "auto"},
			SidesSupported: []string{
				"one-sided",
				"two-sided-long-edge",
				"two-sided-short-edge",
			},
			MediaSupported: []string{
				"na_letter_8.5x11in",
				"iso_a4_210x297mm",
				"na_legal_8.5x14in",
				"iso_a5_148x210mm",
			},
			MediaDefault:      "iso_a4_210x297mm",
			ResolutionsDPI:    []int{300, 600},
			MaxCopies:         999,
			SheetBack:         "normal",
			URFSupported:      []string{"CP99", "W8", "SRGB24", "RS300-600", "DM1"},
			PWGRasterSpaces:   []string{"srgb_8", "sgray_8", "black_1"},
			NativePDF:         true,
			NativeDuplex:      true,
			SupportsCreateJob: &supportsCreate,
		},
		Markers: []MarkerSupply{
			{Name: "Black Toner", Type: "toner", Color: "#000000", Level: 90, HighLevel: 100, LowLevel: 10},
			{Name: "Cyan Toner", Type: "toner", Color: "#00FFFF", Level: 75, HighLevel: 100, LowLevel: 10},
			{Name: "Magenta Toner", Type: "toner", Color: "#FF00FF", Level: 80, HighLevel: 100, LowLevel: 10},
			{Name: "Yellow Toner", Type: "toner", Color: "#FFFF00", Level: 65, HighLevel: 100, LowLevel: 10},
		},
		IPPFeatures: []string{"ipp-everywhere"},
		InitialChaos: ChaosConfig{
			PrinterState: PrinterStateIdle,
			StateReasons: []string{"none"},
		},
	}
}

// ProfileLegacyRAW9100 returns a legacy AppSocket TCP 9100 + PJL + PCL 5e laser
// printer profile with SNMP telemetry and no IPP listener.
func ProfileLegacyRAW9100() Profile {
	return Profile{
		Name:           "HP LaserJet 4250",
		MakeAndModel:   "HP LaserJet 4250",
		UUID:           "c3d4e5f6-4250-4b2c-9d3e-334455667788",
		Serial:         "CNRX425001",
		MAC:            "00:14:38:42:50:01",
		EnableRAW9100:  true,
		EnableSNMP:     true,
		ColorSupported: false,
		Capabilities: identity.Capabilities{
			DocumentFormats: []string{"application/vnd.hp-PCL"},
			ColorModes:      []string{"monochrome", "bi-level"},
			SidesSupported:  []string{"one-sided", "two-sided-long-edge"},
			MediaSupported:  []string{"na_letter_8.5x11in", "iso_a4_210x297mm"},
			MediaDefault:    "na_letter_8.5x11in",
			ResolutionsDPI:  []int{300, 600},
			MaxCopies:       99,
			NativePDF:       false,
			NativeDuplex:    true,
		},
		Markers: []MarkerSupply{
			{Name: "Black Toner", Type: "toner", Color: "#000000", Level: 62, HighLevel: 100, LowLevel: 10},
		},
		InitialChaos: ChaosConfig{
			PrinterState: PrinterStateIdle,
			StateReasons: []string{"none"},
		},
	}
}

// ProfileLegacyLPR515 returns a legacy RFC 1179 LPR/LPD TCP 515 printer profile
// with SNMP telemetry and no IPP listener.
func ProfileLegacyLPR515() Profile {
	return Profile{
		Name:           "Kyocera FS-1030D",
		MakeAndModel:   "Kyocera FS-1030D",
		UUID:           "d4e5f6a7-1030-4c3d-8e4f-445566778899",
		Serial:         "KYLPR1030D",
		MAC:            "00:c0:ee:10:30:01",
		LPRQueue:       "lp",
		EnableLPR515:   true,
		EnableSNMP:     true,
		ColorSupported: false,
		Capabilities: identity.Capabilities{
			DocumentFormats: []string{"application/vnd.hp-PCL"},
			ColorModes:      []string{"monochrome", "bi-level"},
			SidesSupported:  []string{"one-sided", "two-sided-long-edge"},
			MediaSupported:  []string{"iso_a4_210x297mm", "na_letter_8.5x11in"},
			MediaDefault:    "iso_a4_210x297mm",
			ResolutionsDPI:  []int{300},
			MaxCopies:       1,
			NativePDF:       false,
			NativeDuplex:    true,
		},
		Markers: []MarkerSupply{
			{Name: "Black Toner", Type: "toner", Color: "#000000", Level: 45, HighLevel: 100, LowLevel: 10},
		},
		InitialChaos: ChaosConfig{
			PrinterState: PrinterStateIdle,
			StateReasons: []string{"none"},
		},
	}
}

// ProfileProprietaryGDI returns a Tier 5 host-based proprietary GDI printer
// profile that advertises only a closed vendor MIME format (no PWG/URF/PCLm/PDF/PCL).
func ProfileProprietaryGDI() Profile {
	return Profile{
		Name:           "Canon LBP2900 CAPT (GDI)",
		MakeAndModel:   "Canon LBP2900 CAPT (GDI)",
		UUID:           "e5f6a7b8-2900-4d4e-9f5a-556677889900",
		Serial:         "CAPT2900GDI",
		MAC:            "00:00:85:29:00:01",
		ResourcePath:   "ipp/print",
		EnableIPP:      true,
		EnableSNMP:     true,
		ColorSupported: false,
		Capabilities: identity.Capabilities{
			DocumentFormats: []string{"application/vnd.canon-capt"},
			ColorModes:      []string{"monochrome"},
			SidesSupported:  []string{"one-sided"},
			MediaSupported:  []string{"iso_a4_210x297mm"},
			MediaDefault:    "iso_a4_210x297mm",
			ResolutionsDPI:  []int{600},
			MaxCopies:       1,
			NativePDF:       false,
			NativeDuplex:    false,
		},
		Markers: []MarkerSupply{
			{Name: "Black Cartridge", Type: "toner", Color: "#000000", Level: 50, HighLevel: 100, LowLevel: 10},
		},
		InitialChaos: ChaosConfig{
			PrinterState: PrinterStateIdle,
			StateReasons: []string{"none"},
		},
	}
}

// RemoteJob exposes the IPP job state tracked inside MockPrinter.
type RemoteJob struct {
	ID                   int
	Name                 string
	DocumentFormat       string
	State                int // RFC 8011 job-state (3=pending, 5=processing, 7=canceled, 8=aborted, 9=completed)
	StateReasons         []string
	ImpressionsCompleted int
	CreatedAt            time.Time

	attrs          map[string]any
	rawBuf         []byte
	transport      string
	chunkedRequest bool
	hadExpect100   bool
}

// MockPrinter is an in-process multi-protocol virtual printer with runtime chaos
// fault injection, port migration, TLS certificate rotation, and job capture.
type MockPrinter struct {
	lifecycleMu sync.Mutex

	mu         sync.RWMutex
	profile    Profile
	chaos      ChaosConfig
	markers    []MarkerSupply
	startedAt  time.Time
	closed     bool

	// TLS state (for IPPS)
	tlsCert *tls.Certificate
	spki    string

	// Active ports
	ippPort  uint16
	ippsPort uint16
	rawPort  uint16
	lprPort  uint16
	snmpPort uint16

	// Active servers/listeners (managed under lifecycleMu)
	genDone    chan struct{}
	ippServer  *http.Server
	ippLn      net.Listener
	ippsServer *http.Server
	ippsLn     net.Listener
	rawLn      net.Listener
	lprLn      net.Listener
	snmpPC     net.PacketConn
	wg         sync.WaitGroup

	// Tracked connections for clean shutdown & RotateCert idle eviction
	connMu        sync.Mutex
	activeConns   map[net.Conn]struct{}
	ippsIdleConns map[net.Conn]struct{}

	// Jobs & telemetry (protected by mu)
	nextJobID      int
	remoteJobs     map[int]*RemoteJob
	captured       []CapturedJob
	canceledJobIDs []int
	opCounts       map[goipp.Op]int
}

// Start creates and starts a MockPrinter on ephemeral loopback ports according
// to profile. Call Close() to cleanly stop all listeners and goroutines.
func Start(profile Profile) (*MockPrinter, error) {
	prof := profile.Clone()
	if strings.TrimSpace(prof.ResourcePath) == "" {
		prof.ResourcePath = "ipp/print"
	}
	prof.ResourcePath = strings.TrimPrefix(strings.TrimSpace(prof.ResourcePath), "/")
	if strings.TrimSpace(prof.LPRQueue) == "" {
		prof.LPRQueue = "lp"
	}
	if strings.TrimSpace(prof.UUID) != "" {
		prof.UUID = identity.NormalizeUUID(prof.UUID)
	}
	if strings.TrimSpace(prof.WSDUUID) != "" {
		prof.WSDUUID = identity.NormalizeUUID(prof.WSDUUID)
	}
	if strings.TrimSpace(prof.MAC) != "" {
		prof.MAC = identity.NormalizeMAC(prof.MAC)
	}

	m := &MockPrinter{
		profile:       prof,
		chaos:         prof.InitialChaos.Clone(),
		markers:       slices.Clone(prof.Markers),
		startedAt:     time.Now().UTC(),
		activeConns:   make(map[net.Conn]struct{}),
		ippsIdleConns: make(map[net.Conn]struct{}),
		remoteJobs:    make(map[int]*RemoteJob),
		opCounts:      make(map[goipp.Op]int),
	}

	if prof.EnableIPPS {
		cert, spki, err := generateSelfSignedCert(prof.MakeAndModel)
		if err != nil {
			return nil, fmt.Errorf("mockprinter: generate TLS cert: %w", err)
		}
		m.tlsCert = cert
		m.spki = spki
	}

	if !m.chaos.Offline {
		m.lifecycleMu.Lock()
		_, err := m.startListenersLocked(false)
		m.lifecycleMu.Unlock()
		if err != nil {
			_ = m.Close()
			return nil, err
		}
	}

	return m, nil
}

// Close shuts down all active listeners, closes open connections, and waits
// until all internal goroutines exit cleanly. Close is idempotent.
func (m *MockPrinter) Close() error {
	m.lifecycleMu.Lock()
	defer m.lifecycleMu.Unlock()

	m.mu.Lock()
	if m.closed {
		m.mu.Unlock()
		return nil
	}
	m.closed = true
	m.mu.Unlock()

	m.stopListenersLocked()
	return nil
}

// MoveToNewPort cleanly shuts down existing listeners and re-binds all enabled
// print transports onto brand-new ephemeral loopback ports while preserving the
// exact same printer-uuid, serial, MAC, and TLS certificate (simulating DHCP
// IP/port shift). Returns the new primary port.
func (m *MockPrinter) MoveToNewPort() (uint16, error) {
	m.lifecycleMu.Lock()
	defer m.lifecycleMu.Unlock()

	m.mu.Lock()
	if m.closed {
		m.mu.Unlock()
		return 0, ErrClosed
	}
	m.chaos.Offline = false
	m.mu.Unlock()

	m.stopListenersLocked()
	return m.startListenersLocked(true)
}

// RestartOnNewPort brings an offline MockPrinter back online on fresh loopback
// ports while keeping the same identity and TLS certificate.
func (m *MockPrinter) RestartOnNewPort() (uint16, error) {
	return m.MoveToNewPort()
}

// RotateCert replaces the IPPS TLS listener's self-signed certificate with a
// brand-new ECDSA P-256 keypair and evicts idle IPPS keep-alive connections so
// the next TLS handshake immediately observes the new SPKI fingerprint (testing
// TOFU pin mismatch hard-pause).
func (m *MockPrinter) RotateCert() (string, error) {
	m.mu.RLock()
	if m.closed {
		m.mu.RUnlock()
		return "", ErrClosed
	}
	cn := m.profile.MakeAndModel
	m.mu.RUnlock()

	cert, spki, err := generateSelfSignedCert(cn)
	if err != nil {
		return "", fmt.Errorf("mockprinter: rotate TLS cert: %w", err)
	}

	m.mu.Lock()
	if m.closed {
		m.mu.Unlock()
		return "", ErrClosed
	}
	m.tlsCert = cert
	m.spki = spki
	m.mu.Unlock()

	// Evict idle IPPS keep-alive connections so pooled HTTP clients must re-handshake.
	m.connMu.Lock()
	for c := range m.ippsIdleConns {
		_ = c.Close()
		delete(m.ippsIdleConns, c)
	}
	m.connMu.Unlock()

	return spki, nil
}

// Observation returns a live discovery observation for the MockPrinter's
// highest-ranked configured transport (IPPS > IPP > RAW 9100 > LPR 515).
func (m *MockPrinter) Observation() identity.Observation {
	m.mu.RLock()
	defer m.mu.RUnlock()

	ep := m.primaryEndpointLocked()
	caps := cloneCapabilities(m.profile.Capabilities)
	return identity.Observation{
		Identity:     m.identityLocked(),
		Endpoint:     ep,
		Capabilities: &caps,
		Source:       "mockprinter",
		ObservedAt:   time.Now().UTC(),
	}
}

// Observations returns one live identity.Observation per currently active
// online print transport (IPPS, IPP, RAW 9100, LPR 515). Returns nil when the
// MockPrinter is Offline or Closed (ideal for discovery.Manager.ExtraProbers).
func (m *MockPrinter) Observations() []identity.Observation {
	m.mu.RLock()
	defer m.mu.RUnlock()

	if m.closed || m.chaos.Offline {
		return nil
	}

	now := time.Now().UTC()
	id := m.identityLocked()
	var out []identity.Observation
	add := func(kind identity.TransportKind, port uint16, rp string) {
		if port == 0 {
			return
		}
		caps := cloneCapabilities(m.profile.Capabilities)
		out = append(out, identity.Observation{
			Identity: id,
			Endpoint: identity.Endpoint{
				Transport:    kind,
				Host:         "127.0.0.1",
				Port:         port,
				ResourcePath: rp,
				LastSeen:     now,
			},
			Capabilities: &caps,
			Source:       "mockprinter",
			ObservedAt:   now,
		})
	}

	if m.profile.EnableIPPS && m.ippsPort > 0 {
		add(identity.TransportIPPS, m.ippsPort, m.profile.ResourcePath)
	}
	if m.profile.EnableIPP && m.ippPort > 0 {
		add(identity.TransportIPP, m.ippPort, m.profile.ResourcePath)
	}
	if m.profile.EnableRAW9100 && m.rawPort > 0 {
		add(identity.TransportRAW9100, m.rawPort, "")
	}
	if m.profile.EnableLPR515 && m.lprPort > 0 {
		add(identity.TransportLPR515, m.lprPort, m.profile.LPRQueue)
	}
	return out
}

// Endpoint returns the current identity.Endpoint for a specific transport kind.
func (m *MockPrinter) Endpoint(kind identity.TransportKind) (identity.Endpoint, bool) {
	m.mu.RLock()
	defer m.mu.RUnlock()

	now := time.Now().UTC()
	switch kind {
	case identity.TransportIPPS:
		if !m.profile.EnableIPPS || m.ippsPort == 0 {
			return identity.Endpoint{}, false
		}
		return identity.Endpoint{Transport: identity.TransportIPPS, Host: "127.0.0.1", Port: m.ippsPort, ResourcePath: m.profile.ResourcePath, LastSeen: now}, true
	case identity.TransportIPP:
		if !m.profile.EnableIPP || m.ippPort == 0 {
			return identity.Endpoint{}, false
		}
		return identity.Endpoint{Transport: identity.TransportIPP, Host: "127.0.0.1", Port: m.ippPort, ResourcePath: m.profile.ResourcePath, LastSeen: now}, true
	case identity.TransportRAW9100:
		if !m.profile.EnableRAW9100 || m.rawPort == 0 {
			return identity.Endpoint{}, false
		}
		return identity.Endpoint{Transport: identity.TransportRAW9100, Host: "127.0.0.1", Port: m.rawPort, LastSeen: now}, true
	case identity.TransportLPR515:
		if !m.profile.EnableLPR515 || m.lprPort == 0 {
			return identity.Endpoint{}, false
		}
		return identity.Endpoint{Transport: identity.TransportLPR515, Host: "127.0.0.1", Port: m.lprPort, ResourcePath: m.profile.LPRQueue, LastSeen: now}, true
	default:
		return identity.Endpoint{}, false
	}
}

func (m *MockPrinter) identityLocked() identity.PrinterIdentity {
	var macs []string
	if m.profile.MAC != "" {
		macs = []string{m.profile.MAC}
	}
	return identity.PrinterIdentity{
		UUID:          m.profile.UUID,
		Serial:        m.profile.Serial,
		MACs:          macs,
		WSDUUID:       m.profile.WSDUUID,
		TLSSPKISHA256: m.spki,
		MakeAndModel:  m.profile.MakeAndModel,
		MDNSInstance:  m.profile.Name,
		Hostname:      "127.0.0.1",
	}
}

func (m *MockPrinter) primaryEndpointLocked() identity.Endpoint {
	now := time.Now().UTC()
	switch {
	case m.profile.EnableIPPS && m.ippsPort > 0:
		return identity.Endpoint{Transport: identity.TransportIPPS, Host: "127.0.0.1", Port: m.ippsPort, ResourcePath: m.profile.ResourcePath, LastSeen: now}
	case m.profile.EnableIPP && m.ippPort > 0:
		return identity.Endpoint{Transport: identity.TransportIPP, Host: "127.0.0.1", Port: m.ippPort, ResourcePath: m.profile.ResourcePath, LastSeen: now}
	case m.profile.EnableRAW9100 && m.rawPort > 0:
		return identity.Endpoint{Transport: identity.TransportRAW9100, Host: "127.0.0.1", Port: m.rawPort, LastSeen: now}
	case m.profile.EnableLPR515 && m.lprPort > 0:
		return identity.Endpoint{Transport: identity.TransportLPR515, Host: "127.0.0.1", Port: m.lprPort, ResourcePath: m.profile.LPRQueue, LastSeen: now}
	default:
		return identity.Endpoint{Transport: identity.TransportIPP, Host: "127.0.0.1", Port: m.ippPort, ResourcePath: m.profile.ResourcePath, LastSeen: now}
	}
}

func (m *MockPrinter) primaryPortLocked() uint16 {
	switch {
	case m.profile.EnableIPPS && m.ippsPort > 0:
		return m.ippsPort
	case m.profile.EnableIPP && m.ippPort > 0:
		return m.ippPort
	case m.profile.EnableRAW9100 && m.rawPort > 0:
		return m.rawPort
	case m.profile.EnableLPR515 && m.lprPort > 0:
		return m.lprPort
	default:
		return 0
	}
}

// Port and URL accessors (all thread-safe).

func (m *MockPrinter) IPPPort() uint16  { m.mu.RLock(); defer m.mu.RUnlock(); return m.ippPort }
func (m *MockPrinter) IPPSPort() uint16 { m.mu.RLock(); defer m.mu.RUnlock(); return m.ippsPort }
func (m *MockPrinter) RAWPort() uint16  { m.mu.RLock(); defer m.mu.RUnlock(); return m.rawPort }
func (m *MockPrinter) LPRPort() uint16  { m.mu.RLock(); defer m.mu.RUnlock(); return m.lprPort }
func (m *MockPrinter) SNMPPort() uint16 { m.mu.RLock(); defer m.mu.RUnlock(); return m.snmpPort }
func (m *MockPrinter) PrimaryPort() uint16 {
	m.mu.RLock()
	defer m.mu.RUnlock()
	return m.primaryPortLocked()
}

func (m *MockPrinter) IPPURL() string {
	m.mu.RLock()
	defer m.mu.RUnlock()
	if m.ippPort == 0 {
		return ""
	}
	return fmt.Sprintf("http://127.0.0.1:%d/%s", m.ippPort, m.profile.ResourcePath)
}

func (m *MockPrinter) IPPSURL() string {
	m.mu.RLock()
	defer m.mu.RUnlock()
	if m.ippsPort == 0 {
		return ""
	}
	return fmt.Sprintf("https://127.0.0.1:%d/%s", m.ippsPort, m.profile.ResourcePath)
}

func (m *MockPrinter) IPPURI() string {
	m.mu.RLock()
	defer m.mu.RUnlock()
	if m.ippPort == 0 {
		return ""
	}
	return fmt.Sprintf("ipp://127.0.0.1:%d/%s", m.ippPort, m.profile.ResourcePath)
}

func (m *MockPrinter) IPPSURI() string {
	m.mu.RLock()
	defer m.mu.RUnlock()
	if m.ippsPort == 0 {
		return ""
	}
	return fmt.Sprintf("ipps://127.0.0.1:%d/%s", m.ippsPort, m.profile.ResourcePath)
}

func (m *MockPrinter) SPKI() string {
	m.mu.RLock()
	defer m.mu.RUnlock()
	return m.spki
}

func (m *MockPrinter) Profile() Profile {
	m.mu.RLock()
	defer m.mu.RUnlock()
	return m.profile.Clone()
}

func (m *MockPrinter) IsOnline() bool {
	m.mu.RLock()
	defer m.mu.RUnlock()
	return !m.closed && !m.chaos.Offline
}

// CapturedJobs returns a defensive copy of all captured jobs in arrival order.
func (m *MockPrinter) CapturedJobs() []CapturedJob {
	m.mu.RLock()
	defer m.mu.RUnlock()
	out := make([]CapturedJob, len(m.captured))
	for i, j := range m.captured {
		out[i] = j.Clone()
	}
	return out
}

// ResetJobs clears all captured jobs, tracked remote IPP jobs, canceled IDs,
// and operation counters.
func (m *MockPrinter) ResetJobs() {
	m.mu.Lock()
	m.captured = nil
	m.remoteJobs = make(map[int]*RemoteJob)
	m.canceledJobIDs = nil
	m.opCounts = make(map[goipp.Op]int)
	m.nextJobID = 0
	m.mu.Unlock()
}

// RemoteJob returns a snapshot of a tracked IPP job by ID.
func (m *MockPrinter) RemoteJob(jobID int) (RemoteJob, bool) {
	m.mu.RLock()
	defer m.mu.RUnlock()
	j, ok := m.remoteJobs[jobID]
	if !ok {
		return RemoteJob{}, false
	}
	cp := *j
	cp.StateReasons = slices.Clone(j.StateReasons)
	cp.attrs = nil
	cp.rawBuf = nil
	return cp, true
}

// CanceledJobIDs returns the IDs of all jobs for which Cancel-Job succeeded.
func (m *MockPrinter) CanceledJobIDs() []int {
	m.mu.RLock()
	defer m.mu.RUnlock()
	return slices.Clone(m.canceledJobIDs)
}

// RequestCount returns the total number of IPP requests handled for op.
func (m *MockPrinter) RequestCount(op goipp.Op) int {
	m.mu.RLock()
	defer m.mu.RUnlock()
	return m.opCounts[op]
}

// --- Listener lifecycle (called strictly under m.lifecycleMu) ---

func (m *MockPrinter) startListenersLocked(avoidPreviousPorts bool) (uint16, error) {
	m.mu.RLock()
	prof := m.profile
	oldIPP := m.ippPort
	oldIPPS := m.ippsPort
	oldRAW := m.rawPort
	oldLPR := m.lprPort
	m.mu.RUnlock()

	if !avoidPreviousPorts {
		oldIPP, oldIPPS, oldRAW, oldLPR = 0, 0, 0, 0
	}

	genDone := make(chan struct{})
	m.genDone = genDone

	var (
		ippLn  net.Listener
		ippsLn net.Listener
		rawLn  net.Listener
		lprLn  net.Listener
		snmpPC net.PacketConn
		err    error

		newIPP  uint16
		newIPPS uint16
		newRAW  uint16
		newLPR  uint16
		newSNMP uint16
	)

	cleanupPartial := func() {
		if ippLn != nil {
			_ = ippLn.Close()
		}
		if ippsLn != nil {
			_ = ippsLn.Close()
		}
		if rawLn != nil {
			_ = rawLn.Close()
		}
		if lprLn != nil {
			_ = lprLn.Close()
		}
		if snmpPC != nil {
			_ = snmpPC.Close()
		}
		close(genDone)
		m.genDone = nil
	}

	if prof.EnableIPP {
		ippLn, newIPP, err = listenLoopbackTCP(oldIPP)
		if err != nil {
			cleanupPartial()
			return 0, fmt.Errorf("mockprinter: bind IPP: %w", err)
		}
	}
	if prof.EnableIPPS {
		ippsLn, newIPPS, err = listenLoopbackTCP(oldIPPS)
		if err != nil {
			cleanupPartial()
			return 0, fmt.Errorf("mockprinter: bind IPPS: %w", err)
		}
	}
	if prof.EnableRAW9100 {
		rawLn, newRAW, err = listenLoopbackTCP(oldRAW)
		if err != nil {
			cleanupPartial()
			return 0, fmt.Errorf("mockprinter: bind RAW 9100: %w", err)
		}
	}
	if prof.EnableLPR515 {
		lprLn, newLPR, err = listenLoopbackTCP(oldLPR)
		if err != nil {
			cleanupPartial()
			return 0, fmt.Errorf("mockprinter: bind LPR 515: %w", err)
		}
	}
	if prof.EnableSNMP {
		snmpPC, err = net.ListenPacket("udp4", "127.0.0.1:0")
		if err != nil {
			cleanupPartial()
			return 0, fmt.Errorf("mockprinter: bind SNMP UDP: %w", err)
		}
		newSNMP = uint16(snmpPC.LocalAddr().(*net.UDPAddr).Port)
	}

	m.mu.Lock()
	m.ippPort = newIPP
	m.ippsPort = newIPPS
	m.rawPort = newRAW
	m.lprPort = newLPR
	m.snmpPort = newSNMP
	primary := m.primaryPortLocked()
	m.mu.Unlock()

	if ippLn != nil {
		srv := &http.Server{
			Handler:           m.ippHandler("ipp", genDone),
			ReadHeaderTimeout: 15 * time.Second,
			ErrorLog:          log.New(io.Discard, "", 0),
		}
		m.ippLn = ippLn
		m.ippServer = srv
		m.wg.Add(1)
		go func() {
			defer m.wg.Done()
			_ = srv.Serve(ippLn)
		}()
	}

	if ippsLn != nil {
		tlsCfg := &tls.Config{
			MinVersion:             tls.VersionTLS12,
			SessionTicketsDisabled: true, // Always present current cert after RotateCert()
			GetCertificate: func(*tls.ClientHelloInfo) (*tls.Certificate, error) {
				m.mu.RLock()
				cert := m.tlsCert
				m.mu.RUnlock()
				if cert == nil {
					return nil, errors.New("mockprinter: no TLS certificate configured")
				}
				return cert, nil
			},
		}
		tlsLn := tls.NewListener(ippsLn, tlsCfg)
		srv := &http.Server{
			Handler:           m.ippHandler("ipps", genDone),
			ReadHeaderTimeout: 15 * time.Second,
			ErrorLog:          log.New(io.Discard, "", 0),
			// Force HTTP/1.1 on IPPS (realistic for printers & guarantees http.Hijacker works).
			TLSNextProto: make(map[string]func(*http.Server, *tls.Conn, http.Handler)),
			ConnState: func(c net.Conn, state http.ConnState) {
				m.connMu.Lock()
				switch state {
				case http.StateIdle:
					m.ippsIdleConns[c] = struct{}{}
				case http.StateActive, http.StateHijacked, http.StateClosed:
					delete(m.ippsIdleConns, c)
				}
				m.connMu.Unlock()
			},
		}
		m.ippsLn = tlsLn
		m.ippsServer = srv
		m.wg.Add(1)
		go func() {
			defer m.wg.Done()
			_ = srv.Serve(tlsLn)
		}()
	}

	if rawLn != nil {
		m.rawLn = rawLn
		m.wg.Add(1)
		go m.serveRAW9100(rawLn, genDone)
	}

	if lprLn != nil {
		m.lprLn = lprLn
		m.wg.Add(1)
		go m.serveLPR515(lprLn, genDone)
	}

	if snmpPC != nil {
		m.snmpPC = snmpPC
		m.wg.Add(1)
		go m.serveSNMP(snmpPC, genDone)
	}

	return primary, nil
}

func (m *MockPrinter) stopListenersLocked() {
	if m.genDone != nil {
		close(m.genDone)
		m.genDone = nil
	}
	if m.ippServer != nil {
		_ = m.ippServer.Close()
		m.ippServer = nil
		m.ippLn = nil
	} else if m.ippLn != nil {
		_ = m.ippLn.Close()
		m.ippLn = nil
	}
	if m.ippsServer != nil {
		_ = m.ippsServer.Close()
		m.ippsServer = nil
		m.ippsLn = nil
	} else if m.ippsLn != nil {
		_ = m.ippsLn.Close()
		m.ippsLn = nil
	}
	if m.rawLn != nil {
		_ = m.rawLn.Close()
		m.rawLn = nil
	}
	if m.lprLn != nil {
		_ = m.lprLn.Close()
		m.lprLn = nil
	}
	if m.snmpPC != nil {
		_ = m.snmpPC.Close()
		m.snmpPC = nil
	}

	m.connMu.Lock()
	for c := range m.activeConns {
		_ = c.Close()
		delete(m.activeConns, c)
	}
	for c := range m.ippsIdleConns {
		_ = c.Close()
		delete(m.ippsIdleConns, c)
	}
	m.connMu.Unlock()

	m.wg.Wait()
}

func (m *MockPrinter) trackConn(c net.Conn) {
	m.connMu.Lock()
	m.activeConns[c] = struct{}{}
	m.connMu.Unlock()
}

func (m *MockPrinter) untrackConn(c net.Conn) {
	m.connMu.Lock()
	delete(m.activeConns, c)
	m.connMu.Unlock()
}

func (m *MockPrinter) sleepWithCancel(d time.Duration, cancelChs ...<-chan struct{}) bool {
	if d <= 0 {
		return true
	}
	timer := time.NewTimer(d)
	defer timer.Stop()

	switch len(cancelChs) {
	case 0:
		<-timer.C
		return true
	case 1:
		select {
		case <-timer.C:
			return true
		case <-cancelChs[0]:
			return false
		}
	default:
		select {
		case <-timer.C:
			return true
		case <-cancelChs[0]:
			return false
		case <-cancelChs[1]:
			return false
		}
	}
}

func listenLoopbackTCP(avoidPort uint16) (net.Listener, uint16, error) {
	var held []net.Listener
	defer func() {
		for _, h := range held {
			_ = h.Close()
		}
	}()

	var fallbackLn net.Listener
	var fallbackPort uint16

	for range 16 {
		ln, err := net.Listen("tcp4", "127.0.0.1:0")
		if err != nil {
			if fallbackLn != nil {
				_ = fallbackLn.Close()
			}
			return nil, 0, err
		}
		port := uint16(ln.Addr().(*net.TCPAddr).Port)
		if port != avoidPort && port >= minTestEphemeralPort {
			if fallbackLn != nil {
				_ = fallbackLn.Close()
			}
			return ln, port, nil
		}
		if port != avoidPort && fallbackLn == nil {
			fallbackLn = ln
			fallbackPort = port
		} else {
			held = append(held, ln)
		}
	}
	if fallbackLn != nil {
		return fallbackLn, fallbackPort, nil
	}
	return nil, 0, errors.New("could not allocate distinct ephemeral loopback port")
}

func generateSelfSignedCert(commonName string) (*tls.Certificate, string, error) {
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return nil, "", err
	}
	serialLimit := new(big.Int).Lsh(big.NewInt(1), 128)
	serialNum, err := rand.Int(rand.Reader, serialLimit)
	if err != nil {
		return nil, "", err
	}
	if commonName == "" {
		commonName = "OpenPrinterDriver Mock Printer"
	}

	now := time.Now().UTC()
	tmpl := &x509.Certificate{
		SerialNumber: serialNum,
		Subject: pkix.Name{
			CommonName:   commonName,
			Organization: []string{"OpenPrinterDriver Mock"},
		},
		NotBefore:             now.Add(-1 * time.Hour),
		NotAfter:              now.Add(24 * time.Hour),
		KeyUsage:              x509.KeyUsageDigitalSignature | x509.KeyUsageKeyEncipherment,
		ExtKeyUsage:           []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
		BasicConstraintsValid: true,
		IPAddresses:           []net.IP{net.ParseIP("127.0.0.1")},
		DNSNames:              []string{"localhost"},
	}

	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &key.PublicKey, key)
	if err != nil {
		return nil, "", err
	}
	leaf, err := x509.ParseCertificate(der)
	if err != nil {
		return nil, "", err
	}
	spki := security.CertSPKISHA256(leaf)
	cert := &tls.Certificate{
		Certificate: [][]byte{der},
		PrivateKey:  key,
		Leaf:        leaf,
	}
	return cert, spki, nil
}

// --- IPP / IPPS HTTP Handler ---

func isChunkedRequest(r *http.Request) bool {
	for _, te := range r.TransferEncoding {
		if strings.EqualFold(te, "chunked") {
			return true
		}
	}
	return r.Method == http.MethodPost && r.ContentLength < 0
}

func hasExpect100(r *http.Request) bool {
	return strings.Contains(strings.ToLower(r.Header.Get("Expect")), "100-continue")
}

func (m *MockPrinter) ippHandler(transport string, genDone <-chan struct{}) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		cfg := m.Chaos()

		// 1. SSRF redirect fault injector (returns HTTP 302 before reading body).
		if cfg.RedirectURL != "" {
			http.Redirect(w, r, cfg.RedirectURL, http.StatusFound)
			return
		}

		// 2. Wi-Fi deep-sleep wake latency.
		if !m.sleepWithCancel(cfg.SleepDelay, r.Context().Done(), genDone) {
			return
		}

		if r.Method != http.MethodPost {
			w.WriteHeader(http.StatusMethodNotAllowed)
			return
		}

		// 3. Chaos 4: Expect: 100-continue rejection (MUST run before first r.Body.Read!).
		hadExp100 := hasExpect100(r)
		if cfg.FailExpect100 && hadExp100 {
			w.Header().Set("Connection", "close")
			w.WriteHeader(http.StatusExpectationFailed)
			return
		}

		// 4. Chaos 4: Reject Transfer-Encoding: chunked (HP Smart Tank stall/411 quirk).
		chunked := isChunkedRequest(r)
		if cfg.RejectChunked && chunked {
			w.Header().Set("Connection", "close")
			w.WriteHeader(http.StatusLengthRequired)
			return
		}

		if cfg.CloseKeepAliveEarly {
			w.Header().Set("Connection", "close")
		}

		// Decode bounded IPP request header; trailing document bytes remain unread in r.Body.
		var req goipp.Message
		if err := req.Decode(io.LimitReader(r.Body, maxIPPRequestHeaderBytes)); err != nil {
			writeIPPResponse(w, newBaseResponse(goipp.DefaultVersion, goipp.StatusErrorBadRequest, 1, "malformed IPP request"))
			return
		}

		op := goipp.Op(req.Code)
		m.mu.Lock()
		m.opCounts[op]++
		m.mu.Unlock()

		// 5. Chaos: IPP 2.0 -> 1.1 downgrade check.
		if cfg.RequireIPP11 && req.Version >= goipp.MakeVersion(2, 0) {
			resp := newBaseResponse(goipp.MakeVersion(1, 1), goipp.StatusErrorVersionNotSupported, req.RequestID, "IPP 2.0 not supported; use IPP 1.1")
			writeIPPResponse(w, resp)
			return
		}

		respVer := req.Version
		if respVer == 0 {
			respVer = goipp.DefaultVersion
		}

		switch op {
		case goipp.OpGetPrinterAttributes:
			m.handleGetPrinterAttributes(w, &req, respVer, transport, cfg)
		case goipp.OpValidateJob:
			m.handleValidateJob(w, &req, respVer)
		case goipp.OpCreateJob:
			m.handleCreateJob(w, &req, respVer, transport, chunked, hadExp100, cfg)
		case goipp.OpSendDocument:
			m.handleSendDocument(w, r, &req, respVer, transport, chunked, hadExp100, cfg)
		case goipp.OpPrintJob:
			m.handlePrintJob(w, r, &req, respVer, transport, chunked, hadExp100, cfg)
		case goipp.OpGetJobAttributes:
			m.handleGetJobAttributes(w, &req, respVer, transport)
		case goipp.OpGetJobs:
			m.handleGetJobs(w, &req, respVer, transport)
		case goipp.OpCancelJob:
			m.handleCancelJob(w, &req, respVer, transport)
		default:
			writeIPPResponse(w, newBaseResponse(respVer, goipp.StatusErrorOperationNotSupported, req.RequestID, "operation not supported"))
		}
	})
}

func newBaseResponse(ver goipp.Version, status goipp.Status, reqID uint32, statusMsg string) *goipp.Message {
	resp := goipp.NewResponse(ver, status, reqID)
	resp.Operation.Add(goipp.MakeAttribute("attributes-charset", goipp.TagCharset, goipp.String("utf-8")))
	resp.Operation.Add(goipp.MakeAttribute("attributes-natural-language", goipp.TagLanguage, goipp.String("en-us")))
	if statusMsg != "" {
		resp.Operation.Add(goipp.MakeAttribute("status-message", goipp.TagText, goipp.String(statusMsg)))
	}
	return resp
}

func writeIPPResponse(w http.ResponseWriter, resp *goipp.Message) {
	payload, err := resp.EncodeBytes()
	if err != nil {
		w.WriteHeader(http.StatusInternalServerError)
		return
	}
	w.Header().Set("Content-Type", goipp.ContentType)
	w.Header().Set("Content-Length", strconv.Itoa(len(payload)))
	w.WriteHeader(http.StatusOK)
	_, _ = w.Write(payload)
}

func (m *MockPrinter) handleGetPrinterAttributes(w http.ResponseWriter, req *goipp.Message, ver goipp.Version, transport string, cfg ChaosConfig) {
	m.mu.RLock()
	prof := m.profile
	markers := slices.Clone(m.markers)
	ippPort := m.ippPort
	ippsPort := m.ippsPort
	uptime := int(time.Since(m.startedAt).Seconds())
	if uptime < 1 {
		uptime = 1
	}
	queuedCount := 0
	for _, j := range m.remoteJobs {
		if j.State == JobStatePending || j.State == JobStatePendingHeld || j.State == JobStateProcessing {
			queuedCount++
		}
	}
	m.mu.RUnlock()

	effectiveUUID := prof.UUID
	if cfg.OverrideUUID != "" {
		effectiveUUID = identity.NormalizeUUID(cfg.OverrideUUID)
	}
	uuidURN := formatUUIDURN(effectiveUUID)

	// Build URI lists placing the active transport first.
	var uris []goipp.Value
	var secModes []goipp.Value
	var authModes []goipp.Value
	addURI := func(scheme string, port uint16, sec string) {
		if port == 0 {
			return
		}
		uris = append(uris, goipp.String(fmt.Sprintf("%s://127.0.0.1:%d/%s", scheme, port, prof.ResourcePath)))
		secModes = append(secModes, goipp.String(sec))
		authModes = append(authModes, goipp.String("none"))
	}
	if transport == "ipps" {
		addURI("ipps", ippsPort, "tls")
		addURI("ipp", ippPort, "none")
	} else {
		addURI("ipp", ippPort, "none")
		addURI("ipps", ippsPort, "tls")
	}

	var allAttrs goipp.Attributes
	addAttr := func(attr goipp.Attribute) {
		allAttrs.Add(attr)
	}

	if len(uris) > 0 {
		addAttr(makeMultiAttr("printer-uri-supported", goipp.TagURI, uris))
		addAttr(makeMultiAttr("uri-security-supported", goipp.TagKeyword, secModes))
		addAttr(makeMultiAttr("uri-authentication-supported", goipp.TagKeyword, authModes))
	}

	addAttr(goipp.MakeAttribute("printer-name", goipp.TagName, goipp.String(prof.Name)))
	addAttr(goipp.MakeAttribute("printer-info", goipp.TagText, goipp.String(prof.Name)))
	addAttr(goipp.MakeAttribute("printer-make-and-model", goipp.TagText, goipp.String(prof.MakeAndModel)))
	if uuidURN != "" {
		addAttr(goipp.MakeAttribute("printer-uuid", goipp.TagURI, goipp.String(uuidURN)))
	}
	if prof.Serial != "" {
		addAttr(goipp.MakeAttribute("printer-serial-number", goipp.TagText, goipp.String(prof.Serial)))
		addAttr(goipp.MakeAttribute("printer-device-id", goipp.TagText, goipp.String(fmt.Sprintf("MDL:%s;SN:%s;", prof.MakeAndModel, prof.Serial))))
	}

	addAttr(goipp.MakeAttribute("printer-state", goipp.TagEnum, goipp.Integer(cfg.effectiveState())))
	addAttr(makeStringListAttr("printer-state-reasons", goipp.TagKeyword, cfg.effectiveReasons()))
	addAttr(goipp.MakeAttribute("printer-is-accepting-jobs", goipp.TagBoolean, goipp.Boolean(true)))
	addAttr(goipp.MakeAttribute("queued-job-count", goipp.TagInteger, goipp.Integer(queuedCount)))
	addAttr(goipp.MakeAttribute("printer-up-time", goipp.TagInteger, goipp.Integer(uptime)))

	if cfg.RequireIPP11 {
		addAttr(makeStringListAttr("ipp-versions-supported", goipp.TagKeyword, []string{"1.1"}))
	} else {
		addAttr(makeStringListAttr("ipp-versions-supported", goipp.TagKeyword, []string{"1.1", "2.0"}))
	}

	ops := []goipp.Value{
		goipp.Integer(goipp.OpPrintJob),
		goipp.Integer(goipp.OpValidateJob),
		goipp.Integer(goipp.OpCreateJob),
		goipp.Integer(goipp.OpSendDocument),
		goipp.Integer(goipp.OpCancelJob),
		goipp.Integer(goipp.OpGetJobAttributes),
		goipp.Integer(goipp.OpGetJobs),
		goipp.Integer(goipp.OpGetPrinterAttributes),
	}
	addAttr(makeMultiAttr("operations-supported", goipp.TagEnum, ops))
	addAttr(goipp.MakeAttribute("charset-configured", goipp.TagCharset, goipp.String("utf-8")))
	addAttr(goipp.MakeAttribute("charset-supported", goipp.TagCharset, goipp.String("utf-8")))
	addAttr(goipp.MakeAttribute("natural-language-configured", goipp.TagLanguage, goipp.String("en-us")))
	addAttr(goipp.MakeAttribute("generated-natural-language-supported", goipp.TagLanguage, goipp.String("en-us")))
	addAttr(goipp.MakeAttribute("compression-supported", goipp.TagKeyword, goipp.String("none")))

	caps := prof.Capabilities
	if len(caps.DocumentFormats) > 0 {
		addAttr(makeStringListAttr("document-format-supported", goipp.TagMimeType, caps.DocumentFormats))
		addAttr(goipp.MakeAttribute("document-format-default", goipp.TagMimeType, goipp.String(caps.DocumentFormats[0])))
	}
	addAttr(goipp.MakeAttribute("color-supported", goipp.TagBoolean, goipp.Boolean(prof.ColorSupported)))
	if len(caps.ColorModes) > 0 {
		addAttr(makeStringListAttr("print-color-mode-supported", goipp.TagKeyword, caps.ColorModes))
		addAttr(goipp.MakeAttribute("print-color-mode-default", goipp.TagKeyword, goipp.String(caps.ColorModes[0])))
	}
	if len(caps.SidesSupported) > 0 {
		addAttr(makeStringListAttr("sides-supported", goipp.TagKeyword, caps.SidesSupported))
		addAttr(goipp.MakeAttribute("sides-default", goipp.TagKeyword, goipp.String(caps.SidesSupported[0])))
	}
	if len(caps.MediaSupported) > 0 {
		addAttr(makeStringListAttr("media-supported", goipp.TagKeyword, caps.MediaSupported))
		mediaDef := caps.MediaDefault
		if mediaDef == "" {
			mediaDef = caps.MediaSupported[0]
		}
		addAttr(goipp.MakeAttribute("media-default", goipp.TagKeyword, goipp.String(mediaDef)))
		addAttr(goipp.MakeAttribute("media-ready", goipp.TagKeyword, goipp.String(mediaDef)))
	}
	if len(caps.ResolutionsDPI) > 0 {
		resVals := make([]goipp.Value, len(caps.ResolutionsDPI))
		for i, dpi := range caps.ResolutionsDPI {
			resVals[i] = goipp.Resolution{Xres: dpi, Yres: dpi, Units: goipp.UnitsDpi}
		}
		addAttr(makeMultiAttr("printer-resolution-supported", goipp.TagResolution, resVals))
		addAttr(goipp.MakeAttribute("printer-resolution-default", goipp.TagResolution, resVals[0]))
	}
	maxCopies := caps.MaxCopies
	if maxCopies < 1 {
		maxCopies = 1
	}
	addAttr(goipp.MakeAttribute("copies-supported", goipp.TagRange, goipp.Range{Lower: 1, Upper: maxCopies}))
	addAttr(goipp.MakeAttribute("copies-default", goipp.TagInteger, goipp.Integer(1)))
	addAttr(goipp.MakeAttribute("number-up-supported", goipp.TagInteger, goipp.Integer(1)))
	addAttr(makeMultiAttr("print-quality-supported", goipp.TagEnum, []goipp.Value{
		goipp.Integer(3), goipp.Integer(4), goipp.Integer(5),
	}))
	addAttr(goipp.MakeAttribute("print-quality-default", goipp.TagEnum, goipp.Integer(4)))

	if len(prof.IPPFeatures) > 0 {
		addAttr(makeStringListAttr("ipp-features-supported", goipp.TagKeyword, prof.IPPFeatures))
	}

	// PWG Raster capabilities.
	if slices.Contains(caps.DocumentFormats, "image/pwg-raster") {
		if len(caps.PWGRasterSpaces) > 0 {
			addAttr(makeStringListAttr("pwg-raster-document-type-supported", goipp.TagKeyword, caps.PWGRasterSpaces))
		}
		if len(caps.ResolutionsDPI) > 0 {
			resVals := make([]goipp.Value, len(caps.ResolutionsDPI))
			for i, dpi := range caps.ResolutionsDPI {
				resVals[i] = goipp.Resolution{Xres: dpi, Yres: dpi, Units: goipp.UnitsDpi}
			}
			addAttr(makeMultiAttr("pwg-raster-document-resolution-supported", goipp.TagResolution, resVals))
		}
		sheetBack := caps.SheetBack
		if sheetBack == "" {
			sheetBack = "normal"
		}
		addAttr(goipp.MakeAttribute("pwg-raster-document-sheet-back", goipp.TagKeyword, goipp.String(sheetBack)))
	}

	// Apple URF capabilities.
	if len(caps.URFSupported) > 0 {
		addAttr(makeStringListAttr("urf-supported", goipp.TagKeyword, caps.URFSupported))
	}

	// Mopria PCLm capabilities.
	if slices.Contains(caps.DocumentFormats, "application/PCLm") {
		addAttr(makeMultiAttr("pclm-strip-height-supported", goipp.TagInteger, []goipp.Value{
			goipp.Integer(16), goipp.Integer(32), goipp.Integer(64),
		}))
		addAttr(goipp.MakeAttribute("pclm-strip-height-preferred", goipp.TagInteger, goipp.Integer(16)))
		addAttr(makeStringListAttr("pclm-compression-method-preferred", goipp.TagKeyword, []string{"flate", "jpeg"}))
	}

	// Supplies (both CUPS/AirPrint marker-* arrays and PWG 5100.13 printer-supply).
	if len(markers) > 0 {
		names := make([]goipp.Value, len(markers))
		types := make([]goipp.Value, len(markers))
		colors := make([]goipp.Value, len(markers))
		levels := make([]goipp.Value, len(markers))
		highs := make([]goipp.Value, len(markers))
		lows := make([]goipp.Value, len(markers))
		supplies := make([]goipp.Value, len(markers))
		descs := make([]goipp.Value, len(markers))
		for i, mk := range markers {
			names[i] = goipp.String(mk.Name)
			types[i] = goipp.String(mk.Type)
			colors[i] = goipp.String(mk.Color)
			levels[i] = goipp.Integer(mk.Level)
			highs[i] = goipp.Integer(mk.HighLevel)
			lows[i] = goipp.Integer(mk.LowLevel)
			supplies[i] = goipp.Binary(fmt.Sprintf("type=%s;maxcapacity=%d;level=%d;class=supplyThatIsConsumed;unit=percent;",
				mk.Type, mk.HighLevel, mk.Level))
			descs[i] = goipp.String(mk.Name)
		}
		addAttr(makeMultiAttr("marker-names", goipp.TagName, names))
		addAttr(makeMultiAttr("marker-types", goipp.TagKeyword, types))
		addAttr(makeMultiAttr("marker-colors", goipp.TagName, colors))
		addAttr(makeMultiAttr("marker-levels", goipp.TagInteger, levels))
		addAttr(makeMultiAttr("marker-high-levels", goipp.TagInteger, highs))
		addAttr(makeMultiAttr("marker-low-levels", goipp.TagInteger, lows))
		addAttr(makeMultiAttr("printer-supply", goipp.TagString, supplies))
		addAttr(makeMultiAttr("printer-supply-description", goipp.TagText, descs))
	}

	// Honor requested-attributes filtering when caller asks for specific attributes.
	requested := getOperationStrings(req, "requested-attributes")
	filter := buildAttrFilter(requested)

	resp := newBaseResponse(ver, goipp.StatusOk, req.RequestID, "successful-ok")
	for _, attr := range allAttrs {
		if filter == nil || filter[attr.Name] {
			resp.Printer.Add(attr)
		}
	}
	writeIPPResponse(w, resp)
}

func (m *MockPrinter) handleValidateJob(w http.ResponseWriter, req *goipp.Message, ver goipp.Version) {
	docFmt := getOperationString(req, "document-format")
	if !m.isFormatSupported(docFmt) {
		writeIPPResponse(w, newBaseResponse(ver, goipp.StatusErrorDocumentFormatNotSupported, req.RequestID, "document-format not supported"))
		return
	}
	writeIPPResponse(w, newBaseResponse(ver, goipp.StatusOk, req.RequestID, "successful-ok"))
}

func (m *MockPrinter) handleCreateJob(w http.ResponseWriter, req *goipp.Message, ver goipp.Version, transport string, chunked, hadExp100 bool, cfg ChaosConfig) {
	if cfg.DisableCreateJob {
		writeIPPResponse(w, newBaseResponse(ver, goipp.StatusErrorOperationNotSupported, req.RequestID, "Create-Job not supported"))
		return
	}

	attrs := extractIPPAttrs(req)
	jobName := getOperationString(req, "job-name")
	if jobName == "" {
		jobName = "Untitled"
	}

	m.mu.Lock()
	m.nextJobID++
	jobID := m.nextJobID
	rj := &RemoteJob{
		ID:             jobID,
		Name:           jobName,
		DocumentFormat: getOperationString(req, "document-format"),
		State:          JobStatePending,
		StateReasons:   []string{"job-data-insufficient"},
		CreatedAt:      time.Now().UTC(),
		attrs:          attrs,
		transport:      transport,
		chunkedRequest: chunked,
		hadExpect100:   hadExp100,
	}
	m.remoteJobs[jobID] = rj
	m.mu.Unlock()

	resp := newBaseResponse(ver, goipp.StatusOk, req.RequestID, "successful-ok")
	m.addJobAttrsToGroup(&resp.Job, rj, transport)
	writeIPPResponse(w, resp)
}

func (m *MockPrinter) handleSendDocument(w http.ResponseWriter, r *http.Request, req *goipp.Message, ver goipp.Version, transport string, chunked, hadExp100 bool, cfg ChaosConfig) {
	jobID := extractJobID(req)
	if jobID <= 0 {
		writeIPPResponse(w, newBaseResponse(ver, goipp.StatusErrorNotFound, req.RequestID, "job-id missing or invalid"))
		return
	}

	docFmt := getOperationString(req, "document-format")
	if !m.isFormatSupported(docFmt) {
		writeIPPResponse(w, newBaseResponse(ver, goipp.StatusErrorDocumentFormatNotSupported, req.RequestID, "document-format not supported"))
		return
	}

	lastDoc := getOperationBool(req, "last-document", true)
	sendAttrs := extractIPPAttrs(req)

	m.mu.Lock()
	rj, ok := m.remoteJobs[jobID]
	if !ok {
		m.mu.Unlock()
		writeIPPResponse(w, newBaseResponse(ver, goipp.StatusErrorNotFound, req.RequestID, "job not found"))
		return
	}
	if rj.State != JobStateCanceled {
		rj.State = JobStateProcessing
		rj.StateReasons = []string{"job-printing"}
	}
	rj.attrs = mergeAttrMaps(rj.attrs, sendAttrs)
	if docFmt != "" {
		rj.DocumentFormat = docFmt
	}
	if chunked {
		rj.chunkedRequest = true
	}
	if hadExp100 {
		rj.hadExpect100 = true
	}
	m.mu.Unlock()

	// Chaos 5: Mid-stream TCP drop simulation.
	if mode := m.consumeMidStreamDropMode(); mode != MidStreamDropNone {
		m.executeMidStreamDrop(w, r, rj, mode)
		return
	}

	body, err := io.ReadAll(io.LimitReader(r.Body, maxCapturedBodyBytes+1))
	if err != nil {
		// Client canceled or disconnected mid-stream.
		m.mu.Lock()
		if rj.State != JobStateCanceled {
			rj.State = JobStateAborted
			rj.StateReasons = []string{"aborted-by-system"}
		}
		m.mu.Unlock()
		return
	}
	if len(body) > maxCapturedBodyBytes {
		writeIPPResponse(w, newBaseResponse(ver, goipp.StatusErrorRequestEntity, req.RequestID, "document exceeds 256 MiB limit"))
		return
	}

	m.mu.Lock()
	rj.rawBuf = append(rj.rawBuf, body...)
	canceled := rj.State == JobStateCanceled
	finalRaw := append([]byte(nil), rj.rawBuf...)
	finalFmt := SniffDocumentFormat(rj.DocumentFormat, finalRaw)
	finalName := rj.Name
	finalAttrs := cloneAttrMap(rj.attrs)
	finalTransport := rj.transport
	finalChunked := rj.chunkedRequest
	finalExpect100 := rj.hadExpect100
	m.mu.Unlock()

	if lastDoc {
		pages, decodeErr := DecodeCapturedPages(finalFmt, finalRaw)
		impressions := len(pages)
		if impressions == 0 && len(finalRaw) > 0 {
			impressions = 1
		}

		m.mu.Lock()
		if rj.State != JobStateCanceled {
			rj.DocumentFormat = finalFmt
			rj.State = JobStateCompleted
			rj.StateReasons = []string{"job-completed-successfully"}
			rj.ImpressionsCompleted = impressions
			m.captured = append(m.captured, CapturedJob{
				JobID:          rj.ID,
				JobName:        finalName,
				DocumentFormat: finalFmt,
				IPPAttrs:       finalAttrs,
				RawBytes:       finalRaw,
				DecodedPages:   pages,
				DecodeErr:      decodeErr,
				ReceivedAt:     time.Now().UTC(),
				Transport:      finalTransport,
				ChunkedRequest: finalChunked,
				HadExpect100:   finalExpect100,
			})
		} else {
			canceled = true
		}
		snap := *rj
		snap.StateReasons = slices.Clone(rj.StateReasons)
		m.mu.Unlock()

		status := goipp.StatusOk
		msg := "successful-ok"
		if canceled {
			status = goipp.StatusErrorJobCanceled
			msg = "job canceled"
		}
		resp := newBaseResponse(ver, status, req.RequestID, msg)
		m.addJobAttrsToGroup(&resp.Job, &snap, transport)
		writeIPPResponse(w, resp)
		return
	}

	m.mu.RLock()
	snap := *rj
	snap.StateReasons = slices.Clone(rj.StateReasons)
	m.mu.RUnlock()

	resp := newBaseResponse(ver, goipp.StatusOk, req.RequestID, "successful-ok")
	m.addJobAttrsToGroup(&resp.Job, &snap, transport)
	writeIPPResponse(w, resp)
}

func (m *MockPrinter) handlePrintJob(w http.ResponseWriter, r *http.Request, req *goipp.Message, ver goipp.Version, transport string, chunked, hadExp100 bool, cfg ChaosConfig) {
	docFmt := getOperationString(req, "document-format")
	if !m.isFormatSupported(docFmt) {
		writeIPPResponse(w, newBaseResponse(ver, goipp.StatusErrorDocumentFormatNotSupported, req.RequestID, "document-format not supported"))
		return
	}

	attrs := extractIPPAttrs(req)
	jobName := getOperationString(req, "job-name")
	if jobName == "" {
		jobName = "Untitled"
	}

	m.mu.Lock()
	m.nextJobID++
	jobID := m.nextJobID
	rj := &RemoteJob{
		ID:             jobID,
		Name:           jobName,
		DocumentFormat: docFmt,
		State:          JobStateProcessing,
		StateReasons:   []string{"job-printing"},
		CreatedAt:      time.Now().UTC(),
		attrs:          attrs,
		transport:      transport,
		chunkedRequest: chunked,
		hadExpect100:   hadExp100,
	}
	m.remoteJobs[jobID] = rj
	m.mu.Unlock()

	if mode := m.consumeMidStreamDropMode(); mode != MidStreamDropNone {
		m.executeMidStreamDrop(w, r, rj, mode)
		return
	}

	body, err := io.ReadAll(io.LimitReader(r.Body, maxCapturedBodyBytes+1))
	if err != nil {
		m.mu.Lock()
		if rj.State != JobStateCanceled {
			rj.State = JobStateAborted
			rj.StateReasons = []string{"aborted-by-system"}
		}
		m.mu.Unlock()
		return
	}
	if len(body) > maxCapturedBodyBytes {
		writeIPPResponse(w, newBaseResponse(ver, goipp.StatusErrorRequestEntity, req.RequestID, "document exceeds 256 MiB limit"))
		return
	}

	finalFmt := SniffDocumentFormat(docFmt, body)
	pages, decodeErr := DecodeCapturedPages(finalFmt, body)
	impressions := len(pages)
	if impressions == 0 && len(body) > 0 {
		impressions = 1
	}

	m.mu.Lock()
	rj.rawBuf = body
	rj.DocumentFormat = finalFmt
	if rj.State != JobStateCanceled {
		rj.State = JobStateCompleted
		rj.StateReasons = []string{"job-completed-successfully"}
		rj.ImpressionsCompleted = impressions
		m.captured = append(m.captured, CapturedJob{
			JobID:          rj.ID,
			JobName:        jobName,
			DocumentFormat: finalFmt,
			IPPAttrs:       cloneAttrMap(attrs),
			RawBytes:       body,
			DecodedPages:   pages,
			DecodeErr:      decodeErr,
			ReceivedAt:     time.Now().UTC(),
			Transport:      transport,
			ChunkedRequest: chunked,
			HadExpect100:   hadExp100,
		})
	}
	snap := *rj
	snap.StateReasons = slices.Clone(rj.StateReasons)
	m.mu.Unlock()

	resp := newBaseResponse(ver, goipp.StatusOk, req.RequestID, "successful-ok")
	m.addJobAttrsToGroup(&resp.Job, &snap, transport)
	writeIPPResponse(w, resp)
}

func (m *MockPrinter) consumeMidStreamDropMode() string {
	m.mu.Lock()
	defer m.mu.Unlock()
	mode := m.chaos.MidStreamDropMode
	if mode != MidStreamDropNone && m.chaos.MidStreamDropOnce {
		m.chaos.MidStreamDropMode = MidStreamDropNone
		m.chaos.MidStreamDropOnce = false
	}
	return mode
}

func (m *MockPrinter) executeMidStreamDrop(w http.ResponseWriter, r *http.Request, rj *RemoteJob, mode string) {
	switch mode {
	case MidStreamDropAfterComplete:
		// Read incoming document payload so golden assertions can verify it, record
		// remote job as completed, then abruptly close TCP before writing HTTP response.
		body, _ := io.ReadAll(io.LimitReader(r.Body, maxCapturedBodyBytes))
		m.mu.Lock()
		rj.rawBuf = append(rj.rawBuf, body...)
		finalRaw := append([]byte(nil), rj.rawBuf...)
		finalFmt := SniffDocumentFormat(rj.DocumentFormat, finalRaw)
		finalName := rj.Name
		finalAttrs := cloneAttrMap(rj.attrs)
		finalTransport := rj.transport
		finalChunked := rj.chunkedRequest
		finalExpect100 := rj.hadExpect100
		m.mu.Unlock()

		pages, decodeErr := DecodeCapturedPages(finalFmt, finalRaw)
		impressions := len(pages)
		if impressions == 0 {
			impressions = 1
		}

		m.mu.Lock()
		rj.DocumentFormat = finalFmt
		rj.State = JobStateCompleted
		rj.StateReasons = []string{"job-completed-successfully"}
		rj.ImpressionsCompleted = impressions
		m.captured = append(m.captured, CapturedJob{
			JobID:          rj.ID,
			JobName:        finalName,
			DocumentFormat: finalFmt,
			IPPAttrs:       finalAttrs,
			RawBytes:       finalRaw,
			DecodedPages:   pages,
			DecodeErr:      decodeErr,
			ReceivedAt:     time.Now().UTC(),
			Transport:      finalTransport,
			ChunkedRequest: finalChunked,
			HadExpect100:   finalExpect100,
		})
		m.mu.Unlock()

	case MidStreamDropAfterAbort:
		// Read a small prefix to simulate mid-stream drop, mark remote job aborted
		// with 0 impressions, and do NOT record a completed CapturedJob.
		var prefix [512]byte
		_, _ = r.Body.Read(prefix[:])
		m.mu.Lock()
		rj.State = JobStateAborted
		rj.StateReasons = []string{"aborted-by-system"}
		rj.ImpressionsCompleted = 0
		m.mu.Unlock()
	}

	// Abruptly terminate the TCP connection without writing an HTTP response.
	if hj, ok := w.(http.Hijacker); ok {
		if conn, _, err := hj.Hijack(); err == nil {
			_ = conn.Close()
			return
		}
	}
	w.Header().Set("Connection", "close")
	w.WriteHeader(http.StatusInternalServerError)
}

func (m *MockPrinter) handleGetJobAttributes(w http.ResponseWriter, req *goipp.Message, ver goipp.Version, transport string) {
	jobID := extractJobID(req)
	m.mu.RLock()
	rj, ok := m.remoteJobs[jobID]
	var snap RemoteJob
	if ok {
		snap = *rj
		snap.StateReasons = slices.Clone(rj.StateReasons)
	}
	m.mu.RUnlock()

	if !ok {
		writeIPPResponse(w, newBaseResponse(ver, goipp.StatusErrorNotFound, req.RequestID, "job not found"))
		return
	}

	resp := newBaseResponse(ver, goipp.StatusOk, req.RequestID, "successful-ok")
	m.addJobAttrsToGroup(&resp.Job, &snap, transport)
	writeIPPResponse(w, resp)
}

func (m *MockPrinter) handleGetJobs(w http.ResponseWriter, req *goipp.Message, ver goipp.Version, transport string) {
	which := strings.ToLower(strings.TrimSpace(getOperationString(req, "which-jobs")))
	if which == "" {
		which = "not-completed"
	}

	m.mu.RLock()
	ids := make([]int, 0, len(m.remoteJobs))
	for id := range m.remoteJobs {
		ids = append(ids, id)
	}
	slices.Sort(ids)

	var matching []RemoteJob
	for _, id := range ids {
		j := m.remoteJobs[id]
		isTerminal := j.State == JobStateCompleted || j.State == JobStateCanceled || j.State == JobStateAborted
		switch which {
		case "all":
			// include
		case "completed":
			if !isTerminal {
				continue
			}
		default: // "not-completed"
			if isTerminal {
				continue
			}
		}
		cp := *j
		cp.StateReasons = slices.Clone(j.StateReasons)
		matching = append(matching, cp)
	}
	m.mu.RUnlock()

	resp := newBaseResponse(ver, goipp.StatusOk, req.RequestID, "successful-ok")
	resp.Groups.Add(goipp.Group{Tag: goipp.TagOperationGroup, Attrs: resp.Operation})
	for i := range matching {
		var grp goipp.Attributes
		m.addJobAttrsToGroup(&grp, &matching[i], transport)
		resp.Groups.Add(goipp.Group{Tag: goipp.TagJobGroup, Attrs: grp})
	}
	writeIPPResponse(w, resp)
}

func (m *MockPrinter) handleCancelJob(w http.ResponseWriter, req *goipp.Message, ver goipp.Version, transport string) {
	jobID := extractJobID(req)
	m.mu.Lock()
	rj, ok := m.remoteJobs[jobID]
	if !ok {
		m.mu.Unlock()
		writeIPPResponse(w, newBaseResponse(ver, goipp.StatusErrorNotFound, req.RequestID, "job not found"))
		return
	}
	if rj.State == JobStateCompleted || rj.State == JobStateCanceled || rj.State == JobStateAborted {
		m.mu.Unlock()
		writeIPPResponse(w, newBaseResponse(ver, goipp.StatusErrorNotPossible, req.RequestID, "job already in terminal state"))
		return
	}
	rj.State = JobStateCanceled
	rj.StateReasons = []string{"job-canceled-by-user"}
	m.canceledJobIDs = append(m.canceledJobIDs, jobID)
	snap := *rj
	snap.StateReasons = slices.Clone(rj.StateReasons)
	m.mu.Unlock()

	resp := newBaseResponse(ver, goipp.StatusOk, req.RequestID, "successful-ok")
	m.addJobAttrsToGroup(&resp.Job, &snap, transport)
	writeIPPResponse(w, resp)
}

func (m *MockPrinter) addJobAttrsToGroup(dst *goipp.Attributes, j *RemoteJob, transport string) {
	m.mu.RLock()
	port := m.ippPort
	scheme := "ipp"
	if transport == "ipps" && m.ippsPort > 0 {
		port = m.ippsPort
		scheme = "ipps"
	}
	m.mu.RUnlock()

	jobURI := fmt.Sprintf("%s://127.0.0.1:%d/ipp/jobs/%d", scheme, port, j.ID)
	dst.Add(goipp.MakeAttribute("job-id", goipp.TagInteger, goipp.Integer(j.ID)))
	dst.Add(goipp.MakeAttribute("job-uri", goipp.TagURI, goipp.String(jobURI)))
	if j.Name != "" {
		dst.Add(goipp.MakeAttribute("job-name", goipp.TagName, goipp.String(j.Name)))
	}
	dst.Add(goipp.MakeAttribute("job-state", goipp.TagEnum, goipp.Integer(j.State)))
	reasons := j.StateReasons
	if len(reasons) == 0 {
		reasons = []string{"none"}
	}
	dst.Add(makeStringListAttr("job-state-reasons", goipp.TagKeyword, reasons))
	dst.Add(goipp.MakeAttribute("job-impressions-completed", goipp.TagInteger, goipp.Integer(j.ImpressionsCompleted)))
}

func (m *MockPrinter) isFormatSupported(format string) bool {
	f := strings.TrimSpace(format)
	if f == "" || strings.EqualFold(f, "application/octet-stream") {
		return true
	}
	m.mu.RLock()
	supported := m.profile.Capabilities.DocumentFormats
	m.mu.RUnlock()
	if len(supported) == 0 {
		return true
	}
	for _, s := range supported {
		if strings.EqualFold(s, f) {
			return true
		}
	}
	return false
}

// --- IPP Attribute Helpers ---

func makeMultiAttr(name string, tag goipp.Tag, vals []goipp.Value) goipp.Attribute {
	if len(vals) == 0 {
		return goipp.Attribute{Name: name}
	}
	return goipp.MakeAttr(name, tag, vals[0], vals[1:]...)
}

func makeStringListAttr(name string, tag goipp.Tag, items []string) goipp.Attribute {
	vals := make([]goipp.Value, len(items))
	for i, s := range items {
		vals[i] = goipp.String(s)
	}
	return makeMultiAttr(name, tag, vals)
}

func formatUUIDURN(uuid string) string {
	u := strings.TrimSpace(uuid)
	if u == "" {
		return ""
	}
	if strings.HasPrefix(strings.ToLower(u), "urn:uuid:") {
		return "urn:uuid:" + strings.ToLower(u[len("urn:uuid:"):])
	}
	return "urn:uuid:" + strings.ToLower(u)
}

func getOperationString(msg *goipp.Message, name string) string {
	for _, a := range msg.Operation {
		if a.Name == name && len(a.Values) > 0 {
			switch v := a.Values[0].V.(type) {
			case goipp.String:
				return string(v)
			case goipp.TextWithLang:
				return v.Text
			default:
				return v.String()
			}
		}
	}
	return ""
}

func getOperationStrings(msg *goipp.Message, name string) []string {
	var out []string
	for _, a := range msg.Operation {
		if a.Name == name {
			for _, item := range a.Values {
				if s, ok := item.V.(goipp.String); ok {
					out = append(out, string(s))
				} else {
					out = append(out, item.V.String())
				}
			}
		}
	}
	return out
}

func getOperationBool(msg *goipp.Message, name string, def bool) bool {
	for _, a := range msg.Operation {
		if a.Name == name && len(a.Values) > 0 {
			if b, ok := a.Values[0].V.(goipp.Boolean); ok {
				return bool(b)
			}
		}
	}
	return def
}

func extractJobID(msg *goipp.Message) int {
	for _, a := range msg.Operation {
		if a.Name == "job-id" && len(a.Values) > 0 {
			if iv, ok := a.Values[0].V.(goipp.Integer); ok {
				return int(iv)
			}
		}
	}
	jobURI := getOperationString(msg, "job-uri")
	if jobURI != "" {
		idx := strings.LastIndexByte(jobURI, '/')
		if idx >= 0 && idx+1 < len(jobURI) {
			if n, err := strconv.Atoi(jobURI[idx+1:]); err == nil && n > 0 {
				return n
			}
		}
	}
	return 0
}

func buildAttrFilter(requested []string) map[string]bool {
	if len(requested) == 0 {
		return nil
	}
	for _, r := range requested {
		switch strings.ToLower(strings.TrimSpace(r)) {
		case "all", "printer-description", "job-template":
			return nil
		}
	}
	m := make(map[string]bool, len(requested))
	for _, r := range requested {
		m[strings.TrimSpace(r)] = true
	}
	return m
}
