// Package webui implements the loopback-only embedded Web UI, authenticated
// REST API, single-use /auth/redeem session bootstrap, and Server-Sent Events
// (SSE) hub for OpenPrinterDriver.
package webui

import (
	"context"
	"errors"
	"fmt"
	"io"
	"net/http"
	"strings"
	"time"

	"github.com/David-BOOM/OpenPrinterDriver/internal/identity"
	"github.com/David-BOOM/OpenPrinterDriver/internal/osprint"
	"github.com/David-BOOM/OpenPrinterDriver/internal/raster"
	"github.com/David-BOOM/OpenPrinterDriver/internal/security"
)

const (
	// DefaultPort is the default loopback Web UI port (127.0.0.1:16311).
	DefaultPort = 16311
	// DefaultIPPPort is the default loopback IPP port displayed in status views.
	DefaultIPPPort = 16310
	// MaxUploadBytes is the hard S7 per-job direct-print upload cap (256 MiB).
	MaxUploadBytes int64 = 256 << 20
	// MaxJSONBodyBytes is the hard request body limit for JSON API calls (1 MiB).
	MaxJSONBodyBytes int64 = 1 << 20
	// MaxSSEClients bounds concurrent SSE subscribers to prevent FD exhaustion.
	MaxSSEClients = 32
)

// Sentinel errors that Backend implementations may return to map cleanly to
// deterministic HTTP status codes and Problem+Cause+Fix error envelopes.
var (
	ErrNotFound     = errors.New("webui: resource not found")
	ErrConflict     = errors.New("webui: resource conflict")
	ErrBusy         = errors.New("webui: spool or printer busy")
	ErrRateLimited  = errors.New("webui: rate limit exceeded")
	ErrBadRequest   = errors.New("webui: invalid request")
	ErrCertMismatch = errors.New("webui: IPPS certificate SPKI mismatch")
	ErrUnavailable  = errors.New("webui: subsystem unavailable")
)

// ErrorDetail is the structured Problem + Cause + Exact Fix payload mandated
// across all OpenPrinterDriver API and CLI responses.
type ErrorDetail struct {
	Code    string `json:"code"`
	Message string `json:"message"`
	Cause   string `json:"cause,omitempty"`
	Hint    string `json:"hint,omitempty"`
}

// ErrorEnvelope wraps ErrorDetail as {"error": {...}}.
type ErrorEnvelope struct {
	Error ErrorDetail `json:"error"`
}

// APIError is an error carrying an explicit HTTP status and structured ErrorDetail.
type APIError struct {
	HTTPStatus int
	Detail     ErrorDetail
}

func (e *APIError) Error() string {
	if e == nil {
		return ""
	}
	if e.Detail.Cause != "" {
		return fmt.Sprintf("%s: %s (%s)", e.Detail.Code, e.Detail.Message, e.Detail.Cause)
	}
	return fmt.Sprintf("%s: %s", e.Detail.Code, e.Detail.Message)
}

// NewAPIError builds an *APIError with an explicit HTTP status and Problem+Cause+Fix fields.
func NewAPIError(status int, code, message, cause, hint string) *APIError {
	return &APIError{
		HTTPStatus: status,
		Detail: ErrorDetail{
			Code:    code,
			Message: message,
			Cause:   cause,
			Hint:    hint,
		},
	}
}

// PrinterState represents the 6-state printer health model plus IPPS TOFU hard-pause.
type PrinterState string

const (
	StateReady              PrinterState = "ready"
	StateSleeping           PrinterState = "sleeping"
	StateBusy               PrinterState = "busy"
	StateAttention          PrinterState = "attention"
	StateOffline            PrinterState = "offline"
	StateRelocating         PrinterState = "relocating"
	StateCertMismatchPaused PrinterState = "cert_mismatch_paused"
)

// SupplyView describes a single ink, toner, or maintenance supply bar.
// Level follows RFC 3805 / IPP conventions: 0..100 percent, -1 unavailable,
// -2 unknown, -3 some remaining (not low).
type SupplyView struct {
	Name     string `json:"name"`
	Type     string `json:"type,omitempty"`
	ColorHex string `json:"color_hex,omitempty"`
	Level    int    `json:"level"`
	Max      int    `json:"max,omitempty"`
}

// HealthView captures live health, supplies, IP auto-heal, and TOFU status for a printer.
type HealthView struct {
	State             PrinterState `json:"state"`
	Summary           string       `json:"summary,omitempty"`
	Reasons           []string     `json:"reasons,omitempty"`
	Supplies          []SupplyView `json:"supplies,omitempty"`
	IPAutoHealed      bool         `json:"ip_auto_healed,omitempty"`
	PreviousHost      string       `json:"previous_host,omitempty"`
	CurrentHost       string       `json:"current_host,omitempty"`
	OldSPKI           string       `json:"old_spki,omitempty"`
	NewSPKI           string       `json:"new_spki,omitempty"`
	LastCheckedAt     time.Time    `json:"last_checked_at,omitempty"`
	ConsecutiveErrors int          `json:"consecutive_errors,omitempty"`
}

// PrinterView is the UI-facing representation of a paired printer, combining
// Identity Graph metadata, capabilities, quirks, OS queue state, and live health.
type PrinterView struct {
	ID             string                   `json:"id"`
	DisplayName    string                   `json:"display_name"`
	Paired         bool                     `json:"paired"`
	OSQueueName    string                   `json:"os_queue_name,omitempty"`
	OSQueueActive  bool                     `json:"os_queue_active"`
	LoopbackIPPURL string                   `json:"loopback_ipp_url,omitempty"`
	Identity       identity.PrinterIdentity `json:"identity"`
	ActiveEndpoint *identity.Endpoint       `json:"active_endpoint,omitempty"`
	Endpoints      []identity.Endpoint      `json:"endpoints,omitempty"`
	Capabilities   identity.Capabilities    `json:"capabilities"`
	Quirks         identity.QuirkProfile    `json:"quirks"`
	PinnedSPKI     string                   `json:"pinned_spki,omitempty"`
	PendingSPKI    string                   `json:"pending_spki,omitempty"`
	Tier           int                      `json:"tier,omitempty"`
	TierLabel      string                   `json:"tier_label,omitempty"`
	Health         HealthView               `json:"health"`
	AdminURL       string                   `json:"admin_url,omitempty"`
	CreatedAt      time.Time                `json:"created_at,omitempty"`
	UpdatedAt      time.Time                `json:"updated_at,omitempty"`
}

// DiscoveredPrinter represents an un-paired (or already paired) LAN discovery
// candidate returned by active scanning or manual IP probing.
type DiscoveredPrinter struct {
	ID              string                   `json:"id"`
	DisplayName     string                   `json:"display_name"`
	AlreadyPaired   bool                     `json:"already_paired"`
	PairedID        string                   `json:"paired_id,omitempty"`
	Identity        identity.PrinterIdentity `json:"identity"`
	Endpoints       []identity.Endpoint      `json:"endpoints"`
	Capabilities    identity.Capabilities    `json:"capabilities"`
	Tier            int                      `json:"tier"`
	TierLabel       string                   `json:"tier_label"`
	TierWarning     string                   `json:"tier_warning,omitempty"`
	Protocols       []string                 `json:"protocols"`
	SPKIFingerprint string                   `json:"spki_fingerprint,omitempty"`
	Sources         []string                 `json:"sources,omitempty"`
	AdminURL        string                   `json:"admin_url,omitempty"`
}

// DiscoverResponse wraps LAN discovery candidates and any non-fatal scan notices.
type DiscoverResponse struct {
	Candidates []DiscoveredPrinter `json:"candidates"`
	Warnings   []string            `json:"warnings,omitempty"`
	ScannedAt  time.Time           `json:"scanned_at"`
}

// ProbePrinterRequest requests a manual LAN probe of an explicit IP address and port.
type ProbePrinterRequest struct {
	Host         string `json:"host"`
	Port         uint16 `json:"port,omitempty"`
	Transport    string `json:"transport,omitempty"`
	ResourcePath string `json:"resource_path,omitempty"`
}

// AddPrinterRequest pairs a user-selected printer explicitly (never auto-added).
type AddPrinterRequest struct {
	CandidateID   string                   `json:"candidate_id,omitempty"`
	Slug          string                   `json:"slug,omitempty"`
	DisplayName   string                   `json:"display_name"`
	Identity      identity.PrinterIdentity `json:"identity"`
	Endpoints     []identity.Endpoint      `json:"endpoints"`
	Capabilities  identity.Capabilities    `json:"capabilities,omitempty"`
	Quirks        *identity.QuirkProfile   `json:"quirks,omitempty"`
	AcceptSPKI    string                   `json:"accept_spki,omitempty"`
	CreateOSQueue bool                     `json:"create_os_queue,omitempty"`
	OSQueueName   string                   `json:"os_queue_name,omitempty"`
}

// UpdateQuirksRequest patches per-printer Ponytail firmware calibration knobs.
type UpdateQuirksRequest struct {
	DisableExpect100Continue   *bool   `json:"disable_expect_100_continue,omitempty"`
	ForceBufferedContentLength *bool   `json:"force_buffered_content_length,omitempty"`
	ForceConnectionClose       *bool   `json:"force_connection_close,omitempty"`
	ForceIPP11                 *bool   `json:"force_ipp11,omitempty"`
	DisableCreateJob           *bool   `json:"disable_create_job,omitempty"`
	WakeRetryDelayMS           *int    `json:"wake_retry_delay_ms,omitempty"`
	SheetBackOverride          *string `json:"sheet_back_override,omitempty"`
	PreferredFormat            *string `json:"preferred_format,omitempty"`
}

// RetrustRequest confirms explicit user acceptance of a rotated IPPS leaf SPKI.
type RetrustRequest struct {
	ExpectedOldSPKI string `json:"expected_old_spki,omitempty"`
	NewSPKI         string `json:"new_spki"`
	Confirm         bool   `json:"confirm"`
}

// InstallQueueRequest optionally customizes the display name of an OPD-owned OS queue.
type InstallQueueRequest struct {
	QueueName string `json:"queue_name,omitempty"`
}

// PrintOptions captures normalized Direct Print options validated by the Web UI API.
type PrintOptions struct {
	ColorMode   raster.ColorMode  `json:"color_mode"`
	DitherMode  raster.DitherMode `json:"dither_mode"`
	Duplex      raster.DuplexMode `json:"duplex"`
	NUp         int               `json:"nup"`
	NUpBorder   bool              `json:"nup_border"`
	NUpOrder    raster.NUpOrder   `json:"nup_order"`
	ScaleMode   raster.ScaleMode  `json:"scale_mode"`
	Orientation string            `json:"orientation"`
	PageRanges  string            `json:"page_ranges,omitempty"`
	Copies      int               `json:"copies"`
	Collate     bool              `json:"collate"`
	Media       string            `json:"media"`
	Quality     int               `json:"quality"`
}

// ToRasterJobOptions converts normalized API print options into internal/raster.JobOptions.
func (o PrintOptions) ToRasterJobOptions() raster.JobOptions {
	return raster.JobOptions{
		ColorMode:   o.ColorMode,
		DitherMode:  o.DitherMode,
		Duplex:      o.Duplex,
		NUp:         o.NUp,
		NUpBorder:   o.NUpBorder,
		NUpOrder:    o.NUpOrder,
		ScaleMode:   o.ScaleMode,
		Orientation: o.Orientation,
		PageRanges:  o.PageRanges,
		Copies:      o.Copies,
		Collate:     o.Collate,
		MediaName:   o.Media,
		Quality:     o.Quality,
	}
}

// SubmitPrintRequest holds validated metadata for POST /api/jobs direct-print uploads.
type SubmitPrintRequest struct {
	PrinterID    string       `json:"printer_id"`
	DocumentName string       `json:"document_name"`
	ContentType  string       `json:"content_type"`
	Size         int64        `json:"size"`
	Options      PrintOptions `json:"options"`
}

// ManualDuplexState drives the Guided Manual Duplex Pass 1 Done UI card.
type ManualDuplexState struct {
	WaitingForPass2 bool   `json:"waiting_for_pass2"`
	FlipEdge        string `json:"flip_edge"` // "long" | "short"
	OddPageCount    bool   `json:"odd_page_count"`
	Pass1Sheets     int    `json:"pass1_sheets"`
	Pass2Sheets     int    `json:"pass2_sheets"`
	Instructions    string `json:"instructions,omitempty"`
}

// CertMismatchInfo conveys old vs new IPPS SPKI fingerprints for explicit re-trust.
type CertMismatchInfo struct {
	OldSPKI string `json:"old_spki"`
	NewSPKI string `json:"new_spki"`
	Host    string `json:"host,omitempty"`
}

// JobView represents an active or recently updated print job in the Web UI.
type JobView struct {
	ID           string             `json:"id"`
	PrinterID    string             `json:"printer_id"`
	PrinterName  string             `json:"printer_name"`
	DocumentName string             `json:"document_name"`
	State        string             `json:"state"`
	StateMessage string             `json:"state_message,omitempty"`
	PagesTotal   int                `json:"pages_total"`
	PagesDone    int                `json:"pages_done"`
	ProgressPct  int                `json:"progress_pct"`
	ColorMode    string             `json:"color_mode,omitempty"`
	Duplex       string             `json:"duplex,omitempty"`
	NUp          int                `json:"nup,omitempty"`
	Copies       int                `json:"copies,omitempty"`
	Media        string             `json:"media,omitempty"`
	ManualDuplex *ManualDuplexState `json:"manual_duplex,omitempty"`
	CertMismatch *CertMismatchInfo  `json:"cert_mismatch,omitempty"`
	Error        *ErrorDetail       `json:"error,omitempty"`
	CreatedAt    time.Time          `json:"created_at"`
	UpdatedAt    time.Time          `json:"updated_at"`
}

// DaemonHealth is returned by GET /api/health (authenticated) for already-running
// daemon detection and the top status bar.
type DaemonHealth struct {
	Status           string    `json:"status"`
	Version          string    `json:"version,omitempty"`
	IPPPort          int       `json:"ipp_port"`
	IPPListening     bool      `json:"ipp_listening"`
	UIPort           int       `json:"ui_port"`
	PairedCount      int       `json:"paired_count"`
	ActiveJobs       int       `json:"active_jobs"`
	PDFRasterEnabled bool      `json:"pdf_raster_enabled"`
	SSEClients       int       `json:"sse_clients"`
	UptimeSeconds    int64     `json:"uptime_seconds"`
	CheckedAt        time.Time `json:"checked_at"`
}

// DiagnosticsResponse bundles read-only OS print diagnostics with current paired printers.
type DiagnosticsResponse struct {
	Report         *osprint.DiagnosticReport `json:"report"`
	PairedPrinters []PrinterView             `json:"paired_printers,omitempty"`
}

// EventType enumerates SSE event names pushed on GET /api/events.
type EventType string

const (
	EventReady   EventType = "ready"
	EventHealth  EventType = "health"
	EventJob     EventType = "job"
	EventPrinter EventType = "printer"
	EventToast   EventType = "toast"
)

// ToastPayload is emitted on EventToast for non-blocking live notifications
// (e.g., IP auto-heal notifications, test page confirmations).
type ToastPayload struct {
	Level   string `json:"level"` // "info" | "success" | "warning" | "error"
	Title   string `json:"title"`
	Message string `json:"message,omitempty"`
}

// Event is a single SSE message broadcast to connected browser clients.
type Event struct {
	Type      EventType `json:"type"`
	Timestamp time.Time `json:"timestamp"`
	Data      any       `json:"data"`
}

// PrinterBackend defines narrow printer inventory, discovery, pairing, quirks,
// SPKI re-trust, test-page, and OS queue operations wired by cmd/openprinterd.
type PrinterBackend interface {
	ListPrinters(ctx context.Context) ([]PrinterView, error)
	GetPrinter(ctx context.Context, id string) (*PrinterView, error)
	DiscoverPrinters(ctx context.Context) (*DiscoverResponse, error)
	ProbePrinter(ctx context.Context, req ProbePrinterRequest) (*DiscoveredPrinter, error)
	PairPrinter(ctx context.Context, req AddPrinterRequest) (*PrinterView, error)
	UnpairPrinter(ctx context.Context, id string) error
	UpdateQuirks(ctx context.Context, id string, req UpdateQuirksRequest) (*PrinterView, error)
	RetrustPrinter(ctx context.Context, id string, req RetrustRequest) (*PrinterView, error)
	PrintTestPage(ctx context.Context, id string) (*JobView, error)
	InstallOSQueue(ctx context.Context, id string, queueName string) (*PrinterView, *osprint.ActionResult, error)
	UninstallOSQueue(ctx context.Context, id string) (*PrinterView, *osprint.ActionResult, error)
}

// JobBackend defines narrow job listing, direct-print submission, cancellation,
// retry, manual duplex continuation, and uncertain-retry confirmation hooks.
type JobBackend interface {
	ListJobs(ctx context.Context) ([]JobView, error)
	SubmitPrintJob(ctx context.Context, req SubmitPrintRequest, body io.Reader) (*JobView, error)
	CancelJob(ctx context.Context, id string) (*JobView, error)
	RetryJob(ctx context.Context, id string) (*JobView, error)
	ResumeManualDuplex(ctx context.Context, id string) (*JobView, error)
	ConfirmRetryJob(ctx context.Context, id string) (*JobView, error)
}

// DiagnosticsBackend provides read-only OS print queue and WSD health inspection.
type DiagnosticsBackend interface {
	DiagnoseOS(ctx context.Context) (*osprint.DiagnosticReport, error)
}

// DaemonStatusProvider reports live daemon health and port status.
type DaemonStatusProvider interface {
	DaemonStatus(ctx context.Context) DaemonHealth
}

// Backend composes all narrow sub-interfaces required by internal/webui.
type Backend interface {
	PrinterBackend
	JobBackend
	DiagnosticsBackend
	DaemonStatusProvider
}

// sanitizePrinterView cleans untrusted network-sourced fields in depth before JSON emission.
func sanitizePrinterView(p PrinterView) PrinterView {
	p.DisplayName = security.StripControlAndBidi(p.DisplayName, 128)
	p.OSQueueName = security.StripControlAndBidi(p.OSQueueName, 64)
	p.TierLabel = security.StripControlAndBidi(p.TierLabel, 80)
	p.Identity.MakeAndModel = security.StripControlAndBidi(p.Identity.MakeAndModel, 128)
	p.Identity.MDNSInstance = security.StripControlAndBidi(p.Identity.MDNSInstance, 128)
	p.Identity.Hostname = security.StripControlAndBidi(p.Identity.Hostname, 253)
	p.Health.Summary = security.StripControlAndBidi(p.Health.Summary, 256)
	if len(p.Health.Reasons) > 0 {
		cleanReasons := make([]string, 0, len(p.Health.Reasons))
		for _, r := range p.Health.Reasons {
			if c := security.StripControlAndBidi(r, 128); c != "" {
				cleanReasons = append(cleanReasons, c)
			}
		}
		p.Health.Reasons = cleanReasons
	}
	if len(p.Health.Supplies) > 0 {
		cleanSupplies := make([]SupplyView, len(p.Health.Supplies))
		for i, s := range p.Health.Supplies {
			s.Name = security.StripControlAndBidi(s.Name, 64)
			s.Type = security.StripControlAndBidi(s.Type, 32)
			s.ColorHex = sanitizeHexColor(s.ColorHex)
			cleanSupplies[i] = s
		}
		p.Health.Supplies = cleanSupplies
	}
	if p.AdminURL != "" {
		if valid, err := security.ValidateAdminURL(p.AdminURL); err == nil {
			p.AdminURL = valid
		} else {
			p.AdminURL = ""
		}
	}
	return p
}

// sanitizeDiscovered cleans untrusted discovery candidate fields before JSON emission.
func sanitizeDiscovered(c DiscoveredPrinter) DiscoveredPrinter {
	c.DisplayName = security.StripControlAndBidi(c.DisplayName, 128)
	c.TierLabel = security.StripControlAndBidi(c.TierLabel, 80)
	c.TierWarning = security.StripControlAndBidi(c.TierWarning, 256)
	c.Identity.MakeAndModel = security.StripControlAndBidi(c.Identity.MakeAndModel, 128)
	c.Identity.MDNSInstance = security.StripControlAndBidi(c.Identity.MDNSInstance, 128)
	c.Identity.Hostname = security.StripControlAndBidi(c.Identity.Hostname, 253)
	if c.AdminURL != "" {
		if valid, err := security.ValidateAdminURL(c.AdminURL); err == nil {
			c.AdminURL = valid
		} else {
			c.AdminURL = ""
		}
	}
	return c
}

// sanitizeJobView cleans job display fields in depth before JSON emission.
func sanitizeJobView(j JobView) JobView {
	j.PrinterName = security.StripControlAndBidi(j.PrinterName, 128)
	j.DocumentName = security.StripControlAndBidi(j.DocumentName, 128)
	j.StateMessage = security.StripControlAndBidi(j.StateMessage, 256)
	if j.ManualDuplex != nil {
		j.ManualDuplex.Instructions = security.StripControlAndBidi(j.ManualDuplex.Instructions, 512)
	}
	return j
}

func sanitizeHexColor(raw string) string {
	s := strings.TrimSpace(raw)
	if len(s) != 7 || s[0] != '#' {
		return ""
	}
	for i := 1; i < 7; i++ {
		c := s[i]
		isHex := (c >= '0' && c <= '9') || (c >= 'a' && c <= 'f') || (c >= 'A' && c <= 'F')
		if !isHex {
			return ""
		}
	}
	return strings.ToUpper(s)
}

// mapBackendError translates backend and domain sentinel errors into structured
// Problem+Cause+Fix APIErrors without leaking raw internal error strings.
func mapBackendError(err error) *APIError {
	if err == nil {
		return nil
	}
	var apiErr *APIError
	if errors.As(err, &apiErr) {
		return apiErr
	}
	switch {
	case errors.Is(err, ErrNotFound):
		return NewAPIError(http.StatusNotFound, "not_found",
			"Requested printer or job was not found.",
			"The identifier does not match any active record in openprinterd.",
			"Refresh the page to sync the latest printer and job list.")
	case errors.Is(err, ErrConflict):
		return NewAPIError(http.StatusConflict, "conflict",
			"This action conflicts with the current resource state.",
			"The printer or job is already in the target state or another operation is in progress.",
			"Wait a moment and refresh the current status.")
	case errors.Is(err, ErrBusy):
		return NewAPIError(http.StatusServiceUnavailable, "spool_busy",
			"The print spool is currently busy or at capacity.",
			"Too many active jobs or encrypted spool quota limit reached.",
			"Wait for an active job to complete or cancel an unused job, then retry.")
	case errors.Is(err, ErrRateLimited):
		return NewAPIError(http.StatusTooManyRequests, "rate_limited",
			"Discovery scans are rate-limited to protect your local network.",
			"A LAN scan was executed within the last 10 seconds.",
			"Wait a few seconds before scanning again, or add the printer directly by IP address.")
	case errors.Is(err, ErrBadRequest):
		return NewAPIError(http.StatusBadRequest, "bad_request",
			"The request parameters are invalid.",
			"One or more fields did not pass validation.",
			"Check your inputs and try again.")
	case errors.Is(err, ErrCertMismatch), errors.Is(err, security.ErrCertPinMismatch):
		return NewAPIError(http.StatusConflict, "cert_mismatch",
			"The printer's TLS certificate fingerprint changed.",
			"OpenPrinterDriver paused printing to protect against network interception (IPPS TOFU pin mismatch).",
			"Compare the old and new SPKI fingerprints on the printer's display or admin panel, then confirm Re-Trust to resume.")
	case errors.Is(err, osprint.ErrElevationRequired):
		return NewAPIError(http.StatusForbidden, "elevation_required",
			"Administrator or Print Operator privileges are required to modify OS print queues.",
			"openprinterd is running without elevated permissions.",
			"Run 'openprinterd install' or 'openprinterd install-queue <slug>' from an Administrator/sudo terminal, or print directly from the Direct Print tab.")
	case errors.Is(err, osprint.ErrNotOwned):
		return NewAPIError(http.StatusForbidden, "queue_not_owned",
			"Refused to modify an OS print queue not created by OpenPrinterDriver.",
			"OpenPrinterDriver never alters or removes pre-existing vendor print queues.",
			"Use your operating system's printer settings to manage non-OpenPrinterDriver queues.")
	case errors.Is(err, osprint.ErrCUPSUnavailable):
		return NewAPIError(http.StatusServiceUnavailable, "cups_unavailable",
			"The local CUPS printing service is not running or not installed.",
			"lpadmin/lpstat could not reach the CUPS daemon.",
			"Start CUPS (e.g. 'sudo systemctl start cups' on Linux) or print directly from the Direct Print tab.")
	case errors.Is(err, raster.ErrPDFRasterizerUnavailable):
		return NewAPIError(http.StatusUnprocessableEntity, "pdf_raster_unavailable",
			"Direct PDF rasterization is not available for this raster-only printer in the lean build.",
			"This printer does not advertise native PDF support and the local PDF rasterizer is disabled.",
			"Print the PDF from your viewer through the OpenPrinterDriver OS print queue (Ctrl+P / Cmd+P), or rebuild with '-tags pdfium'.")
	case errors.Is(err, raster.ErrInvalidPageRange):
		return NewAPIError(http.StatusBadRequest, "invalid_page_range",
			"Invalid page range specification.",
			"Page ranges must use positive page numbers such as '1-3,5,7-9'.",
			"Fix the page range field or leave it blank to print all pages.")
	case errors.Is(err, raster.ErrInvalidNUp):
		return NewAPIError(http.StatusBadRequest, "invalid_nup",
			"Unsupported pages-per-sheet (N-up) setting.",
			"Only 1, 2, 4, 6, 9, or 16 pages per sheet are supported.",
			"Select one of the supported N-up layout options.")
	case errors.Is(err, raster.ErrInvalidFormat):
		return NewAPIError(http.StatusUnsupportedMediaType, "unsupported_format",
			"Unsupported document format.",
			"The uploaded file is not a recognized PNG, JPEG, PWG Raster, URF, Plain Text, or PDF file.",
			"Upload a PNG, JPEG, PWG, TXT, or PDF file, or print from your application via the OS print queue.")
	case errors.Is(err, security.ErrBlockedAddr), errors.Is(err, security.ErrBlockedPort), errors.Is(err, security.ErrInvalidAddr):
		return NewAPIError(http.StatusBadRequest, "blocked_printer_address",
			"The requested printer IP address or port is blocked by local network security policy.",
			"Only private LAN addresses (RFC 1918 / RFC 4193) and standard printing ports are permitted.",
			"Enter the printer's local Wi-Fi or Ethernet IP address (for example, 192.168.1.50) and port 631, 443, or 9100.")
	case errors.Is(err, ErrUnavailable):
		return NewAPIError(http.StatusServiceUnavailable, "unavailable",
			"A required local daemon subsystem is currently unavailable.",
			"The requested operation cannot be completed right now.",
			"Wait a moment and retry, or check the Diagnostics tab.")
	default:
		return NewAPIError(http.StatusInternalServerError, "internal_error",
			"OpenPrinterDriver could not complete the request.",
			"An unexpected internal error occurred while talking to the printer or local spool.",
			"Retry the action or inspect openprinterd logs and the Diagnostics tab.")
	}
}
