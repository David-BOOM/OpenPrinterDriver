package ipp

import (
	"bytes"
	"context"
	"crypto/tls"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"strconv"
	"strings"
	"sync/atomic"
	"time"

	"github.com/David-BOOM/OpenPrinterDriver/internal/identity"
	"github.com/David-BOOM/OpenPrinterDriver/internal/security"
	"github.com/OpenPrinting/goipp"
)

// Client operation sentinel errors.
var (
	// ErrCreateJobUnsupported is returned when a printer rejects Create-Job with
	// IPP 0x0501 (server-error-operation-not-supported) so callers can cache and
	// seamlessly fall back to single-request Print-Job.
	ErrCreateJobUnsupported = errors.New("ipp: printer does not support Create-Job (0x0501)")
)

// StatusError represents a non-successful IPP status code returned by a printer.
type StatusError struct {
	Op      goipp.Op
	Status  goipp.Status
	Message string
}

func (e *StatusError) Error() string {
	if e.Message != "" {
		return fmt.Sprintf("ipp %s failed: %s (%s)", e.Op, e.Status, e.Message)
	}
	return fmt.Sprintf("ipp %s failed: %s", e.Op, e.Status)
}

// SupplyInfo represents one parsed ink/toner/waste supply entry from either
// CUPS marker-* parallel arrays or PWG 5100.13 printer-supply attributes.
type SupplyInfo struct {
	Name      string `json:"name"`
	Color     string `json:"color,omitempty"`
	Type      string `json:"type,omitempty"`
	Level     int    `json:"level"`      // >=0, or -1 (N/A), -2 (unknown), -3 (some remaining / OK)
	LowLevel  int    `json:"low_level"`
	HighLevel int    `json:"high_level"` // Default 100
}

// PrinterStatus captures live state, identity, capabilities, supplies, and media
// decoded from IPP Get-Printer-Attributes.
type PrinterStatus struct {
	State          int                   `json:"state"` // 3=idle, 4=processing, 5=stopped
	StateReasons   []string              `json:"state_reasons"`
	StateMessage   string                `json:"state_message,omitempty"`
	AcceptingJobs  bool                  `json:"accepting_jobs"`
	QueuedJobCount int                   `json:"queued_job_count"`
	PrinterUUID    string                `json:"printer_uuid,omitempty"`
	MakeAndModel   string                `json:"make_and_model,omitempty"`
	DeviceID       string                `json:"device_id,omitempty"`
	Capabilities   identity.Capabilities `json:"capabilities"`
	Supplies       []SupplyInfo          `json:"supplies,omitempty"`
	MediaReady     []string              `json:"media_ready,omitempty"`
	Uptime         int                   `json:"uptime"`
	IPPVersion     goipp.Version         `json:"ipp_version"`
	ObservedSPKI   string                `json:"observed_spki,omitempty"`
}

// JobRequest holds job submission attributes for Create-Job and Print-Job.
type JobRequest struct {
	JobName            string
	RequestingUserName string
	DocumentFormat     string
	ColorMode          string // "color", "monochrome", "bi-level", "auto"
	Sides              string // "one-sided", "two-sided-long-edge", "two-sided-short-edge"
	Copies             int    // Downstream IPP copies (>= 1)
	NumberUp           int    // Always 1 when imposed host-side (F1)
	Media              string // Standardized PWG media keyword
	PrintQuality       int    // 3=draft, 4=normal, 5=high
	PageRanges         string // Optional "1-3,5"
}

// JobStatus holds decoded IPP Get-Job-Attributes state for reconciliation and monitoring.
type JobStatus struct {
	JobID                int
	State                string // pending | pending-held | processing | processing-stopped | canceled | aborted | completed
	StateCode            int    // RFC 8011 enum 3..9
	StateReasons         []string
	ImpressionsCompleted int
	MediaSheetsCompleted int
}

// ClientOptions configures timeouts and test loopback allowances for Client.
type ClientOptions struct {
	AllowLoopbackForTests bool
	RequestTimeout        time.Duration // Default 60s
	InitialConnectTimeout time.Duration // Default 6s (Wi-Fi deep-sleep tolerance)
	RetryConnectTimeout   time.Duration // Default 8s (immediate wake retry)
	ExtraAllowedPorts     []uint16
}

// Client is a quirk-resilient, SSRF-hardened, TOFU-pinned IPP 2.0 / 1.1 client.
type Client struct {
	opts  ClientOptions
	reqID atomic.Uint32
}

// NewClient constructs a hardened IPP client with safe defaults.
func NewClient(opts ClientOptions) *Client {
	if opts.RequestTimeout <= 0 {
		opts.RequestTimeout = 60 * time.Second
	}
	if opts.InitialConnectTimeout <= 0 {
		opts.InitialConnectTimeout = 6 * time.Second
	}
	if opts.RetryConnectTimeout <= 0 {
		opts.RetryConnectTimeout = 8 * time.Second
	}
	return &Client{opts: opts}
}

func (c *Client) nextReqID() uint32 {
	return c.reqID.Add(1)
}

func (c *Client) chooseVersion(quirks identity.QuirkProfile) goipp.Version {
	if quirks.ForceIPP11 {
		return goipp.MakeVersion(1, 1)
	}
	return goipp.DefaultVersion // 2.0
}

// GetPrinterAttributes queries live status, capabilities, supplies, and media.
// Automatically retries with IPP 1.1 if the printer responds with 0x0503 (version not supported).
func (c *Client) GetPrinterAttributes(
	ctx context.Context,
	ep identity.Endpoint,
	quirks identity.QuirkProfile,
	pinnedSPKI string,
	onFirstSeen func(spki string),
) (*PrinterStatus, error) {
	version := c.chooseVersion(quirks)
	var observedSPKI string
	wrapFirstSeen := func(spki string) {
		observedSPKI = spki
		if onFirstSeen != nil {
			onFirstSeen(spki)
		}
	}

	buildMsg := func(v goipp.Version) (*goipp.Message, error) {
		_, ippURI, err := ToHTTPURL(ep)
		if err != nil {
			return nil, err
		}
		m := NewRequest(v, goipp.OpGetPrinterAttributes, c.nextReqID(), ippURI)
		reqAttrs := []string{
			"printer-state",
			"printer-state-reasons",
			"printer-state-message",
			"printer-is-accepting-jobs",
			"queued-job-count",
			"printer-up-time",
			"printer-uuid",
			"printer-make-and-model",
			"printer-device-id",
			"document-format-supported",
			"print-color-mode-supported",
			"sides-supported",
			"media-supported",
			"media-default",
			"media-ready",
			"printer-resolution-supported",
			"copies-supported",
			"pwg-raster-document-type-supported",
			"pwg-raster-document-resolution-supported",
			"pwg-raster-document-sheet-back",
			"urf-supported",
			"operations-supported",
			"marker-names",
			"marker-colors",
			"marker-levels",
			"marker-low-levels",
			"marker-high-levels",
			"marker-types",
			"printer-supply",
			"printer-supply-description",
		}
		vals := make([]goipp.Value, len(reqAttrs))
		for i, a := range reqAttrs {
			vals[i] = goipp.String(a)
		}
		m.Operation.Add(goipp.MakeAttr("requested-attributes", goipp.TagKeyword, vals[0], vals[1:]...))
		return m, nil
	}

	resp, effectiveVer, err := c.doWithVersionFallback(ctx, ep, quirks, pinnedSPKI, wrapFirstSeen, version, buildMsg, nil, 0)
	if err != nil {
		return nil, err
	}
	if !isStatusOK(goipp.Status(resp.Code)) {
		return nil, makeStatusError(goipp.OpGetPrinterAttributes, resp)
	}

	st := parsePrinterStatus(resp, effectiveVer)
	if observedSPKI != "" {
		st.ObservedSPKI = observedSPKI
	}
	return st, nil
}

// CreateJob creates a remote IPP job and returns its job-id.
// Returns ErrCreateJobUnsupported if the printer responds with 0x0501.
func (c *Client) CreateJob(
	ctx context.Context,
	ep identity.Endpoint,
	quirks identity.QuirkProfile,
	pinnedSPKI string,
	jobReq JobRequest,
) (int, error) {
	version := c.chooseVersion(quirks)
	buildMsg := func(v goipp.Version) (*goipp.Message, error) {
		_, ippURI, err := ToHTTPURL(ep)
		if err != nil {
			return nil, err
		}
		m := NewRequest(v, goipp.OpCreateJob, c.nextReqID(), ippURI)
		addJobRequestAttrs(m, jobReq, false)
		return m, nil
	}

	resp, _, err := c.doWithVersionFallback(ctx, ep, quirks, pinnedSPKI, nil, version, buildMsg, nil, 0)
	if err != nil {
		return 0, err
	}
	status := goipp.Status(resp.Code)
	if status == goipp.StatusErrorOperationNotSupported {
		return 0, ErrCreateJobUnsupported
	}
	if !isStatusOK(status) {
		return 0, makeStatusError(goipp.OpCreateJob, resp)
	}
	jobID, ok := GetInt(resp.Job, "job-id")
	if !ok || jobID <= 0 {
		return 0, fmt.Errorf("%w: Create-Job response missing valid job-id", ErrMalformedIPP)
	}
	return jobID, nil
}

// SendDocument streams a document payload for an existing remoteJobID with
// last-document=true and fixed Content-Length (preventing HP/Brother chunked stalls).
func (c *Client) SendDocument(
	ctx context.Context,
	ep identity.Endpoint,
	quirks identity.QuirkProfile,
	pinnedSPKI string,
	remoteJobID int,
	docFormat string,
	body io.Reader,
	contentLen int64,
) error {
	_, ippURI, err := ToHTTPURL(ep)
	if err != nil {
		return err
	}
	m := NewRequest(c.chooseVersion(quirks), goipp.OpSendDocument, c.nextReqID(), ippURI)
	m.Operation.Add(goipp.MakeAttribute("job-id", goipp.TagInteger, goipp.Integer(remoteJobID)))
	m.Operation.Add(goipp.MakeAttribute("requesting-user-name", goipp.TagName, goipp.String("OpenPrinterDriver")))
	if docFormat != "" {
		m.Operation.Add(goipp.MakeAttribute("document-format", goipp.TagMimeType, goipp.String(docFormat)))
	}
	m.Operation.Add(goipp.MakeAttribute("last-document", goipp.TagBoolean, goipp.Boolean(true)))

	resp, err := c.doIPP(ctx, ep, quirks, pinnedSPKI, nil, m, body, contentLen)
	if err != nil {
		return err
	}
	if !isStatusOK(goipp.Status(resp.Code)) {
		return makeStatusError(goipp.OpSendDocument, resp)
	}
	return nil
}

// PrintJob submits a job and document payload in a single IPP Print-Job request
// (used as automatic fallback when Create-Job is unsupported).
func (c *Client) PrintJob(
	ctx context.Context,
	ep identity.Endpoint,
	quirks identity.QuirkProfile,
	pinnedSPKI string,
	jobReq JobRequest,
	docFormat string,
	body io.Reader,
	contentLen int64,
) (int, error) {
	if docFormat != "" {
		jobReq.DocumentFormat = docFormat
	}
	_, ippURI, err := ToHTTPURL(ep)
	if err != nil {
		return 0, err
	}
	m := NewRequest(c.chooseVersion(quirks), goipp.OpPrintJob, c.nextReqID(), ippURI)
	addJobRequestAttrs(m, jobReq, true)

	resp, err := c.doIPP(ctx, ep, quirks, pinnedSPKI, nil, m, body, contentLen)
	if err != nil {
		return 0, err
	}
	if !isStatusOK(goipp.Status(resp.Code)) {
		return 0, makeStatusError(goipp.OpPrintJob, resp)
	}
	jobID, _ := GetInt(resp.Job, "job-id")
	return jobID, nil
}

// GetJobAttributes queries remote job state and impressions completed for
// monitoring and mid-stream drop reconciliation.
func (c *Client) GetJobAttributes(
	ctx context.Context,
	ep identity.Endpoint,
	quirks identity.QuirkProfile,
	pinnedSPKI string,
	remoteJobID int,
) (*JobStatus, error) {
	version := c.chooseVersion(quirks)
	buildMsg := func(v goipp.Version) (*goipp.Message, error) {
		_, ippURI, err := ToHTTPURL(ep)
		if err != nil {
			return nil, err
		}
		m := NewRequest(v, goipp.OpGetJobAttributes, c.nextReqID(), ippURI)
		m.Operation.Add(goipp.MakeAttribute("job-id", goipp.TagInteger, goipp.Integer(remoteJobID)))
		m.Operation.Add(goipp.MakeAttr("requested-attributes", goipp.TagKeyword,
			goipp.String("job-id"),
			goipp.String("job-state"),
			goipp.String("job-state-reasons"),
			goipp.String("job-impressions-completed"),
			goipp.String("job-media-sheets-completed"),
		))
		return m, nil
	}

	resp, _, err := c.doWithVersionFallback(ctx, ep, quirks, pinnedSPKI, nil, version, buildMsg, nil, 0)
	if err != nil {
		return nil, err
	}
	if !isStatusOK(goipp.Status(resp.Code)) {
		return nil, makeStatusError(goipp.OpGetJobAttributes, resp)
	}

	stateCode, _ := GetInt(resp.Job, "job-state")
	impr, _ := GetInt(resp.Job, "job-impressions-completed")
	sheets, _ := GetInt(resp.Job, "job-media-sheets-completed")
	jid, ok := GetInt(resp.Job, "job-id")
	if !ok {
		jid = remoteJobID
	}
	return &JobStatus{
		JobID:                jid,
		State:                JobStateName(stateCode),
		StateCode:            stateCode,
		StateReasons:         GetStrings(resp.Job, "job-state-reasons"),
		ImpressionsCompleted: impr,
		MediaSheetsCompleted: sheets,
	}, nil
}

// CancelJob cancels an in-progress or pending remote IPP job.
func (c *Client) CancelJob(
	ctx context.Context,
	ep identity.Endpoint,
	quirks identity.QuirkProfile,
	pinnedSPKI string,
	remoteJobID int,
) error {
	version := c.chooseVersion(quirks)
	buildMsg := func(v goipp.Version) (*goipp.Message, error) {
		_, ippURI, err := ToHTTPURL(ep)
		if err != nil {
			return nil, err
		}
		m := NewRequest(v, goipp.OpCancelJob, c.nextReqID(), ippURI)
		m.Operation.Add(goipp.MakeAttribute("job-id", goipp.TagInteger, goipp.Integer(remoteJobID)))
		m.Operation.Add(goipp.MakeAttribute("requesting-user-name", goipp.TagName, goipp.String("OpenPrinterDriver")))
		return m, nil
	}

	resp, _, err := c.doWithVersionFallback(ctx, ep, quirks, pinnedSPKI, nil, version, buildMsg, nil, 0)
	if err != nil {
		return err
	}
	if !isStatusOK(goipp.Status(resp.Code)) {
		return makeStatusError(goipp.OpCancelJob, resp)
	}
	return nil
}

func (c *Client) doWithVersionFallback(
	ctx context.Context,
	ep identity.Endpoint,
	quirks identity.QuirkProfile,
	pinnedSPKI string,
	onFirstSeen func(string),
	version goipp.Version,
	buildMsg func(goipp.Version) (*goipp.Message, error),
	body io.Reader,
	contentLen int64,
) (*goipp.Message, goipp.Version, error) {
	msg, err := buildMsg(version)
	if err != nil {
		return nil, version, err
	}
	resp, err := c.doIPP(ctx, ep, quirks, pinnedSPKI, onFirstSeen, msg, body, contentLen)
	if err != nil {
		return nil, version, err
	}
	if goipp.Status(resp.Code) == goipp.StatusErrorVersionNotSupported && version != goipp.MakeVersion(1, 1) {
		v11 := goipp.MakeVersion(1, 1)
		msg11, err := buildMsg(v11)
		if err != nil {
			return nil, v11, err
		}
		resp11, err := c.doIPP(ctx, ep, quirks, pinnedSPKI, onFirstSeen, msg11, body, contentLen)
		return resp11, v11, err
	}
	return resp, version, nil
}

func (c *Client) doIPP(
	ctx context.Context,
	ep identity.Endpoint,
	quirks identity.QuirkProfile,
	pinnedSPKI string,
	onFirstSeen func(string),
	msg *goipp.Message,
	docBody io.Reader,
	docLen int64,
) (*goipp.Message, error) {
	httpURL, _, err := ToHTTPURL(ep)
	if err != nil {
		return nil, err
	}

	ippBytes, err := msg.EncodeBytes()
	if err != nil {
		return nil, fmt.Errorf("ipp: encode message: %w", err)
	}

	// If ForceBufferedContentLength is active (or default for consumer printers)
	// and caller passed unknown length (-1), buffer bounded document bytes so we
	// emit an exact fixed Content-Length and never trigger HP/Brother chunked stalls.
	var bufferedDoc []byte
	if docBody != nil && docLen < 0 && quirks.ForceBufferedContentLength {
		b, err := io.ReadAll(io.LimitReader(docBody, MaxIPPDocumentBytes+1))
		if err != nil {
			return nil, fmt.Errorf("ipp: buffer document body: %w", err)
		}
		if len(b) > MaxIPPDocumentBytes {
			return nil, fmt.Errorf("ipp: document body exceeds %d byte cap", MaxIPPDocumentBytes)
		}
		bufferedDoc = b
		docLen = int64(len(b))
		docBody = nil
	}

	// Build TLS config ONLY for IPPS — NEVER silently downgrade IPPS -> IPP!
	var tlsCfg *tls.Config
	if ep.Transport == identity.TransportIPPS {
		tlsCfg = security.TOFUTLSConfig(pinnedSPKI, onFirstSeen)
	}

	extraPorts := append([]uint16(nil), c.opts.ExtraAllowedPorts...)
	if c.opts.AllowLoopbackForTests && ep.Port > 1024 {
		extraPorts = append(extraPorts, ep.Port)
	}

	executeAttempt := func(connectTimeout time.Duration) (*goipp.Message, error) {
		httpClient := security.SafeHTTPClient(c.opts.RequestTimeout, tlsCfg, c.opts.AllowLoopbackForTests, extraPorts...)
		if tr, ok := httpClient.Transport.(*http.Transport); ok {
			baseDial := security.SafeDialContext(c.opts.AllowLoopbackForTests, extraPorts...)
			tr.DialContext = func(dctx context.Context, network, addr string) (net.Conn, error) {
				tctx, cancel := context.WithTimeout(dctx, connectTimeout)
				defer cancel()
				return baseDial(tctx, network, addr)
			}
			// Always disable Expect: 100-continue (HP/Canon/Epson deadlock quirk).
			tr.ExpectContinueTimeout = 0
			if quirks.ForceConnectionClose {
				tr.DisableKeepAlives = true
			}
		}

		var bodyReader io.Reader
		var totalLen int64 = -1
		switch {
		case bufferedDoc != nil:
			bodyReader = io.MultiReader(bytes.NewReader(ippBytes), bytes.NewReader(bufferedDoc))
			totalLen = int64(len(ippBytes)) + int64(len(bufferedDoc))
		case docBody != nil:
			bodyReader = io.MultiReader(bytes.NewReader(ippBytes), docBody)
			if docLen >= 0 {
				totalLen = int64(len(ippBytes)) + docLen
			}
		default:
			bodyReader = bytes.NewReader(ippBytes)
			totalLen = int64(len(ippBytes))
		}

		req, err := http.NewRequestWithContext(ctx, http.MethodPost, httpURL, bodyReader)
		if err != nil {
			return nil, err
		}
		req.Header.Set("Content-Type", goipp.ContentType)
		req.Header.Set("Accept", goipp.ContentType)
		req.Header.Del("Expect")
		if totalLen >= 0 {
			req.ContentLength = totalLen
		}
		if quirks.ForceConnectionClose {
			req.Close = true
			req.Header.Set("Connection", "close")
		}

		resp, err := httpClient.Do(req)
		if err != nil {
			return nil, err
		}
		defer resp.Body.Close()

		if resp.StatusCode != http.StatusOK {
			snippet, _ := io.ReadAll(io.LimitReader(resp.Body, 512))
			return nil, fmt.Errorf("ipp: HTTP %d %s: %s", resp.StatusCode, resp.Status, security.StripControlAndBidi(string(snippet), 200))
		}
		return DecodeMessageBounded(resp.Body)
	}

	// Wi-Fi deep-sleep wake tolerance: 6s initial connect timeout + 1 immediate 8s
	// retry on connect timeout (never retry on TOFU cert mismatch or SSRF errors!).
	resp, err := executeAttempt(c.opts.InitialConnectTimeout)
	if err == nil {
		return resp, nil
	}
	if errors.Is(err, security.ErrCertPinMismatch) ||
		errors.Is(err, security.ErrBlockedAddr) ||
		errors.Is(err, security.ErrBlockedPort) ||
		errors.Is(err, security.ErrRedirectBlocked) {
		return nil, err
	}
	if isTimeoutErr(err) && ctx.Err() == nil && (docBody == nil || bufferedDoc != nil) {
		if quirks.WakeRetryDelayMS > 0 {
			timer := time.NewTimer(time.Duration(quirks.WakeRetryDelayMS) * time.Millisecond)
			select {
			case <-ctx.Done():
				timer.Stop()
				return nil, ctx.Err()
			case <-timer.C:
			}
		}
		return executeAttempt(c.opts.RetryConnectTimeout)
	}
	return nil, err
}

func isTimeoutErr(err error) bool {
	if errors.Is(err, context.DeadlineExceeded) {
		return true
	}
	var netErr net.Error
	return errors.As(err, &netErr) && netErr.Timeout()
}

func isStatusOK(s goipp.Status) bool {
	return s == goipp.StatusOk ||
		s == goipp.StatusOkIgnoredOrSubstituted ||
		s == goipp.StatusOkConflicting
}

func makeStatusError(op goipp.Op, resp *goipp.Message) error {
	msgText, _ := GetString(resp.Operation, "status-message")
	return &StatusError{
		Op:      op,
		Status:  goipp.Status(resp.Code),
		Message: msgText,
	}
}

func addJobRequestAttrs(m *goipp.Message, jr JobRequest, includeDocFormat bool) {
	user := jr.RequestingUserName
	if user == "" {
		user = "OpenPrinterDriver"
	}
	m.Operation.Add(goipp.MakeAttribute("requesting-user-name", goipp.TagName, goipp.String(user)))
	if jr.JobName != "" {
		m.Operation.Add(goipp.MakeAttribute("job-name", goipp.TagName, goipp.String(jr.JobName)))
	}
	if includeDocFormat && jr.DocumentFormat != "" {
		m.Operation.Add(goipp.MakeAttribute("document-format", goipp.TagMimeType, goipp.String(jr.DocumentFormat)))
	}

	if jr.Copies > 0 {
		m.Job.Add(goipp.MakeAttribute("copies", goipp.TagInteger, goipp.Integer(jr.Copies)))
	}
	if jr.Sides != "" {
		m.Job.Add(goipp.MakeAttribute("sides", goipp.TagKeyword, goipp.String(jr.Sides)))
	}
	if jr.ColorMode != "" {
		m.Job.Add(goipp.MakeAttribute("print-color-mode", goipp.TagKeyword, goipp.String(jr.ColorMode)))
	}
	if jr.NumberUp > 0 {
		m.Job.Add(goipp.MakeAttribute("number-up", goipp.TagInteger, goipp.Integer(jr.NumberUp)))
	}
	if jr.Media != "" {
		m.Job.Add(goipp.MakeAttribute("media", goipp.TagKeyword, goipp.String(jr.Media)))
	}
	if jr.PrintQuality >= 3 && jr.PrintQuality <= 5 {
		m.Job.Add(goipp.MakeAttribute("print-quality", goipp.TagEnum, goipp.Integer(jr.PrintQuality)))
	}
}

func parsePrinterStatus(resp *goipp.Message, ver goipp.Version) *PrinterStatus {
	pa := resp.Printer
	state, _ := GetInt(pa, "printer-state")
	reasons := GetStrings(pa, "printer-state-reasons")
	stateMsg, _ := GetString(pa, "printer-state-message")
	accepting, hasAccepting := GetBool(pa, "printer-is-accepting-jobs")
	if !hasAccepting {
		accepting = true
	}
	queued, _ := GetInt(pa, "queued-job-count")
	uptime, _ := GetInt(pa, "printer-up-time")
	rawUUID, _ := GetString(pa, "printer-uuid")
	model, _ := GetString(pa, "printer-make-and-model")
	deviceID, _ := GetString(pa, "printer-device-id")
	mediaReady := GetStrings(pa, "media-ready")

	caps := parseCapabilities(pa)
	supplies := parseSupplies(pa)

	return &PrinterStatus{
		State:          state,
		StateReasons:   reasons,
		StateMessage:   stateMsg,
		AcceptingJobs:  accepting,
		QueuedJobCount: queued,
		PrinterUUID:    identity.NormalizeUUID(rawUUID),
		MakeAndModel:   model,
		DeviceID:       deviceID,
		Capabilities:   caps,
		Supplies:       supplies,
		MediaReady:     mediaReady,
		Uptime:         uptime,
		IPPVersion:     ver,
	}
}

func parseCapabilities(pa goipp.Attributes) identity.Capabilities {
	formats := GetStrings(pa, "document-format-supported")
	colorModes := GetStrings(pa, "print-color-mode-supported")
	sides := GetStrings(pa, "sides-supported")
	mediaSup := GetStrings(pa, "media-supported")
	mediaDef, _ := GetString(pa, "media-default")
	urfSup := GetStrings(pa, "urf-supported")
	pwgSpaces := GetStrings(pa, "pwg-raster-document-type-supported")
	sheetBack, _ := GetString(pa, "pwg-raster-document-sheet-back")

	dpis := GetResolutionsDPI(pa, "pwg-raster-document-resolution-supported")
	if len(dpis) == 0 {
		dpis = GetResolutionsDPI(pa, "printer-resolution-supported")
	}

	_, maxCopies, hasCopies := GetRange(pa, "copies-supported")
	if !hasCopies {
		maxCopies = 1
	}

	// Parse URF tokens for fallback sheet-back (DM1-DM4), copies (CP*), and DPIs (RS*).
	for _, tok := range urfSup {
		upper := strings.ToUpper(strings.TrimSpace(tok))
		if sheetBack == "" {
			switch upper {
			case "DM1":
				sheetBack = "normal"
			case "DM2":
				sheetBack = "flipped"
			case "DM3":
				sheetBack = "rotated"
			case "DM4":
				sheetBack = "manual-tumble"
			}
		}
		if !hasCopies && strings.HasPrefix(upper, "CP") {
			if n, err := strconv.Atoi(upper[2:]); err == nil && n > 0 {
				maxCopies = n
			}
		}
		if len(dpis) == 0 && strings.HasPrefix(upper, "RS") {
			for _, part := range strings.Split(upper[2:], "-") {
				if n, err := strconv.Atoi(part); err == nil && n > 0 {
					dpis = append(dpis, n)
				}
			}
		}
	}

	var nativePDF bool
	for _, f := range formats {
		if strings.EqualFold(f, "application/pdf") {
			nativePDF = true
			break
		}
	}

	var nativeDuplex bool
	for _, s := range sides {
		if strings.HasPrefix(strings.ToLower(s), "two-sided") {
			nativeDuplex = true
			break
		}
	}

	var supportsCreateJob *bool
	if ops := GetInts(pa, "operations-supported"); len(ops) > 0 {
		found := false
		for _, op := range ops {
			if op == int(goipp.OpCreateJob) {
				found = true
				break
			}
		}
		supportsCreateJob = &found
	}

	return identity.Capabilities{
		DocumentFormats:   formats,
		ColorModes:        colorModes,
		SidesSupported:    sides,
		MediaSupported:    mediaSup,
		MediaDefault:      mediaDef,
		ResolutionsDPI:    dpis,
		MaxCopies:         maxCopies,
		SheetBack:         sheetBack,
		URFSupported:      urfSup,
		PWGRasterSpaces:   pwgSpaces,
		NativePDF:         nativePDF,
		NativeDuplex:      nativeDuplex,
		SupportsCreateJob: supportsCreateJob,
	}
}

func parseSupplies(pa goipp.Attributes) []SupplyInfo {
	// Priority 1: CUPS / AirPrint parallel marker-* arrays (HP Smart Tank, Canon, Epson, Brother).
	names := GetStrings(pa, "marker-names")
	levels := GetInts(pa, "marker-levels")
	if len(names) > 0 || len(levels) > 0 {
		colors := GetStrings(pa, "marker-colors")
		types := GetStrings(pa, "marker-types")
		lows := GetInts(pa, "marker-low-levels")
		highs := GetInts(pa, "marker-high-levels")

		n := len(names)
		if len(levels) > n {
			n = len(levels)
		}
		out := make([]SupplyInfo, 0, n)
		for i := 0; i < n; i++ {
			s := SupplyInfo{Level: -2, HighLevel: 100}
			if i < len(names) {
				s.Name = names[i]
			}
			if i < len(levels) {
				s.Level = levels[i]
			}
			if i < len(colors) {
				s.Color = colors[i]
			}
			if i < len(types) {
				s.Type = types[i]
			}
			if i < len(lows) {
				s.LowLevel = lows[i]
			}
			if i < len(highs) && highs[i] > 0 {
				s.HighLevel = highs[i]
			}
			out = append(out, s)
		}
		return out
	}

	// Priority 2: PWG 5100.13 printer-supply + printer-supply-description.
	rawSupplies := GetStrings(pa, "printer-supply")
	descs := GetStrings(pa, "printer-supply-description")
	if len(rawSupplies) == 0 {
		return nil
	}
	out := make([]SupplyInfo, 0, len(rawSupplies))
	for i, raw := range rawSupplies {
		s := SupplyInfo{Level: -2, HighLevel: 100}
		if i < len(descs) {
			s.Name = descs[i]
		}
		for _, kv := range strings.Split(raw, ";") {
			k, v, ok := strings.Cut(kv, "=")
			if !ok {
				continue
			}
			k = strings.ToLower(strings.TrimSpace(k))
			v = strings.TrimSpace(v)
			switch k {
			case "type":
				s.Type = v
			case "colorantname":
				if s.Color == "" {
					s.Color = v
				}
			case "level":
				if n, err := strconv.Atoi(v); err == nil {
					s.Level = n
				}
			case "maxcapacity":
				if n, err := strconv.Atoi(v); err == nil && n > 0 {
					s.HighLevel = n
				}
			}
		}
		out = append(out, s)
	}
	return out
}

// JobStateName maps an RFC 8011 job-state enum (3..9) to its canonical keyword.
func JobStateName(code int) string {
	switch code {
	case 3:
		return "pending"
	case 4:
		return "pending-held"
	case 5:
		return "processing"
	case 6:
		return "processing-stopped"
	case 7:
		return "canceled"
	case 8:
		return "aborted"
	case 9:
		return "completed"
	default:
		return "unknown"
	}
}
