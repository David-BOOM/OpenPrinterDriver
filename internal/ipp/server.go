package ipp

import (
	"context"
	"errors"
	"fmt"
	"io"
	"net/http"
	"strings"
	"time"

	"github.com/David-BOOM/OpenPrinterDriver/internal/security"
	"github.com/OpenPrinting/goipp"
)

// QueueInfo supplies live metadata and capabilities for one locally hosted IPP Everywhere queue.
type QueueInfo struct {
	Slug                string
	DisplayName         string
	UUID                string // RFC 4122 UUID without urn:uuid:
	MakeAndModel        string
	State               int      // 3=idle, 4=processing, 5=stopped
	StateReasons        []string // RFC 8011 keywords (e.g. ["none"])
	AcceptingJobs       bool
	QueuedJobCount      int
	ColorSupported      bool
	DuplexSupported     bool
	AllowPDFPassthrough bool
	ResolutionsDPI      []int    // Default [300, 600]
	MediaReady          []string // PWG 5101.1 keywords
	MediaDefault        string   // Default "na_letter_8.5x11in"
	StateChangeTime     time.Time
	ConfigChangeTime    time.Time
	UpTimeStart         time.Time
}

// QueueProvider looks up a configured local loopback queue by slug.
// Kept narrow so internal/ipp stays decoupled from internal/health and internal/spool.
type QueueProvider interface {
	GetQueue(slug string) (*QueueInfo, bool)
}

// IncomingJob captures IPP job creation attributes extracted from an OS print request.
type IncomingJob struct {
	PrinterSlug        string
	JobName            string
	RequestingUserName string
	DocumentFormat     string
	ColorMode          string
	Sides              string
	NumberUp           int
	Copies             int
	Media              string
	PrintQuality       int
	PageRanges         string
}

// LocalJobStatus describes a spooled job's state for Get-Job-Attributes and Get-Jobs.
type LocalJobStatus struct {
	JobID                int
	PrinterSlug          string
	JobName              string
	StateCode            int // RFC 8011 enum 3..9
	StateReasons         []string
	ImpressionsCompleted int
	CreatedAt            time.Time
}

// JobSink persists and queries local jobs accepted by the loopback IPP Everywhere server.
type JobSink interface {
	CreateLocalJob(ctx context.Context, job IncomingJob) (int, error)
	SubmitJobDocument(ctx context.Context, slug string, jobID int, docFormat string, body io.Reader) error
	GetLocalJob(ctx context.Context, slug string, jobID int) (*LocalJobStatus, bool)
	ListLocalJobs(ctx context.Context, slug string, whichJobs string) ([]LocalJobStatus, error)
	CancelLocalJob(ctx context.Context, slug string, jobID int) error
}

// MaxIPPCopies is the strict upper bound on IPP copies accepted per job (S7).
const MaxIPPCopies = 999

// Server implements a PWG 5100.14 IPP Everywhere loopback HTTP server serving
// immutable /ipp/printers/<slug> queues for Windows, macOS, and Linux inbox drivers.
type Server struct {
	queues       QueueProvider
	sink         JobSink
	subs         *SubscriptionStore
	allowedPorts []int
	startTime    time.Time
	maxDocBytes  int64 // optional test override; defaults to MaxIPPDocumentBytes
}

func (s *Server) maxDocumentBytes() int64 {
	if s.maxDocBytes > 0 {
		return s.maxDocBytes
	}
	return MaxIPPDocumentBytes
}

// NewServer constructs a loopback IPP Everywhere server.
// Pass allowedPorts (e.g. 16310, 16312) to enforce security.HostAllowlistMiddleware;
// omit allowedPorts in httptest.NewServer unit tests where ephemeral ports are used.
func NewServer(queues QueueProvider, sink JobSink, subs *SubscriptionStore, allowedPorts ...int) *Server {
	if subs == nil {
		subs = NewSubscriptionStore()
	}
	return &Server{
		queues:       queues,
		sink:         sink,
		subs:         subs,
		allowedPorts: append([]int(nil), allowedPorts...),
		startTime:    time.Now(),
	}
}

// Subscriptions returns the server's RFC 3995/3996 subscription store for publishing
// live printer-state-changed and job-state-changed events.
func (s *Server) Subscriptions() *SubscriptionStore {
	return s.subs
}

// Handler returns the complete hardened http.Handler wrapped with
// security.HostAllowlistMiddleware (when allowedPorts configured) and
// security.IPPBrowserBlockMiddleware (rejects browser headers with 403 and
// non-application/ipp POSTs with 415).
func (s *Server) Handler() http.Handler {
	var h http.Handler = http.HandlerFunc(s.serveHTTP)
	h = security.IPPBrowserBlockMiddleware(h)
	if len(s.allowedPorts) > 0 {
		h = security.HostAllowlistMiddleware(s.allowedPorts...)(h)
	}
	return h
}

func (s *Server) serveHTTP(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}

	const prefix = "/ipp/printers/"
	if !strings.HasPrefix(r.URL.Path, prefix) {
		http.NotFound(w, r)
		return
	}
	slug := strings.TrimPrefix(r.URL.Path, prefix)
	if strings.ContainsRune(slug, '/') || security.ValidatePrinterSlug(slug) != nil {
		http.NotFound(w, r)
		return
	}

	// Enforce 256 MiB total body cap (header + document payload).
	r.Body = http.MaxBytesReader(w, r.Body, s.maxDocumentBytes()+MaxIPPHeaderBytes)

	reqMsg, err := DecodeMessageBounded(r.Body)
	if err != nil {
		resp := NewResponse(goipp.DefaultVersion, goipp.StatusErrorBadRequest, 1)
		resp.Operation.Add(goipp.MakeAttribute("status-message", goipp.TagText, goipp.String(err.Error())))
		writeIPPResponse(w, resp)
		return
	}

	respVer := reqMsg.Version
	if respVer != goipp.MakeVersion(1, 1) && respVer != goipp.MakeVersion(2, 0) {
		respVer = goipp.DefaultVersion
	}

	if s.queues == nil {
		writeIPPError(w, respVer, reqMsg.RequestID, goipp.StatusErrorServiceUnavailable, "queue provider unavailable")
		return
	}
	q, ok := s.queues.GetQueue(slug)
	if !ok || q == nil {
		writeIPPError(w, respVer, reqMsg.RequestID, goipp.StatusErrorNotFound, "printer queue not found")
		return
	}

	scheme := "ipp"
	if r.TLS != nil {
		scheme = "ipps"
	}
	printerURI := fmt.Sprintf("%s://%s/ipp/printers/%s", scheme, r.Host, slug)

	switch goipp.Op(reqMsg.Code) {
	case goipp.OpGetPrinterAttributes:
		s.handleGetPrinterAttributes(w, respVer, reqMsg, q, printerURI)
	case goipp.OpValidateJob:
		s.handleValidateJob(w, respVer, reqMsg, q)
	case goipp.OpCreateJob:
		s.handleCreateJob(w, r.Context(), respVer, reqMsg, q, printerURI)
	case goipp.OpSendDocument:
		s.handleSendDocument(w, r.Context(), respVer, reqMsg, r.Body, q, printerURI)
	case goipp.OpPrintJob:
		s.handlePrintJob(w, r.Context(), respVer, reqMsg, r.Body, q, printerURI)
	case goipp.OpGetJobAttributes:
		s.handleGetJobAttributes(w, r.Context(), respVer, reqMsg, q, printerURI)
	case goipp.OpGetJobs:
		s.handleGetJobs(w, r.Context(), respVer, reqMsg, q, printerURI)
	case goipp.OpCancelJob:
		s.handleCancelJob(w, r.Context(), respVer, reqMsg, q, printerURI)
	case goipp.OpCreatePrinterSubscriptions:
		s.handleCreateSubscription(w, respVer, reqMsg, q)
	case goipp.OpGetNotifications:
		s.handleGetNotifications(w, respVer, reqMsg, q)
	case goipp.OpCancelSubscription:
		s.handleCancelSubscription(w, respVer, reqMsg, q)
	default:
		writeIPPError(w, respVer, reqMsg.RequestID, goipp.StatusErrorOperationNotSupported, "operation not supported")
	}
}

type pwgMediaDef struct {
	keyword string
	xDim    int // 1/100 mm
	yDim    int // 1/100 mm
	margin  int // 1/100 mm (423 = 4.23 mm)
}

var standardMediaDefs = []pwgMediaDef{
	{keyword: "na_letter_8.5x11in", xDim: 21590, yDim: 27940, margin: 423},
	{keyword: "iso_a4_210x297mm", xDim: 21000, yDim: 29700, margin: 423},
	{keyword: "na_legal_8.5x14in", xDim: 21590, yDim: 35560, margin: 423},
	{keyword: "iso_a5_148x210mm", xDim: 14800, yDim: 21000, margin: 423},
	{keyword: "na_index-4x6_4x6in", xDim: 10160, yDim: 15240, margin: 423},
}

func makeMediaCol(m pwgMediaDef) goipp.Collection {
	sizeCol := goipp.Collection{
		goipp.MakeAttribute("x-dimension", goipp.TagInteger, goipp.Integer(m.xDim)),
		goipp.MakeAttribute("y-dimension", goipp.TagInteger, goipp.Integer(m.yDim)),
	}
	return goipp.Collection{
		goipp.MakeAttribute("media-size", goipp.TagBeginCollection, sizeCol),
		goipp.MakeAttribute("media-bottom-margin", goipp.TagInteger, goipp.Integer(m.margin)),
		goipp.MakeAttribute("media-left-margin", goipp.TagInteger, goipp.Integer(m.margin)),
		goipp.MakeAttribute("media-right-margin", goipp.TagInteger, goipp.Integer(m.margin)),
		goipp.MakeAttribute("media-top-margin", goipp.TagInteger, goipp.Integer(m.margin)),
		goipp.MakeAttribute("media-type", goipp.TagKeyword, goipp.String("stationery")),
	}
}

func (s *Server) handleGetPrinterAttributes(w http.ResponseWriter, ver goipp.Version, req *goipp.Message, q *QueueInfo, printerURI string) {
	resp := NewResponse(ver, goipp.StatusOk, req.RequestID)
	p := &resp.Printer

	p.Add(goipp.MakeAttribute("printer-uri-supported", goipp.TagURI, goipp.String(printerURI)))
	p.Add(goipp.MakeAttribute("uri-authentication-supported", goipp.TagKeyword, goipp.String("none")))
	p.Add(goipp.MakeAttribute("uri-security-supported", goipp.TagKeyword, goipp.String("none")))
	p.Add(goipp.MakeAttribute("printer-name", goipp.TagName, goipp.String(defaultStr(q.DisplayName, q.Slug))))
	p.Add(goipp.MakeAttribute("printer-make-and-model", goipp.TagText, goipp.String(defaultStr(q.MakeAndModel, "OpenPrinterDriver IPP Everywhere"))))
	if q.UUID != "" {
		p.Add(goipp.MakeAttribute("printer-uuid", goipp.TagURI, goipp.String("urn:uuid:"+q.UUID)))
	}

	p.Add(goipp.MakeAttr("ipp-versions-supported", goipp.TagKeyword, goipp.String("1.1"), goipp.String("2.0")))
	p.Add(goipp.MakeAttribute("ipp-features-supported", goipp.TagKeyword, goipp.String("ipp-everywhere")))
	p.Add(goipp.MakeAttr("operations-supported", goipp.TagEnum,
		goipp.Integer(goipp.OpPrintJob),
		goipp.Integer(goipp.OpValidateJob),
		goipp.Integer(goipp.OpCreateJob),
		goipp.Integer(goipp.OpSendDocument),
		goipp.Integer(goipp.OpCancelJob),
		goipp.Integer(goipp.OpGetJobAttributes),
		goipp.Integer(goipp.OpGetJobs),
		goipp.Integer(goipp.OpGetPrinterAttributes),
		goipp.Integer(goipp.OpCreatePrinterSubscriptions),
		goipp.Integer(goipp.OpCancelSubscription),
		goipp.Integer(goipp.OpGetNotifications),
	))

	// Loopback compression policy: strictly ["none"] (closes localhost gzip-bomb surface).
	p.Add(goipp.MakeAttribute("compression-supported", goipp.TagKeyword, goipp.String("none")))
	p.Add(goipp.MakeAttribute("charset-configured", goipp.TagCharset, goipp.String("utf-8")))
	p.Add(goipp.MakeAttribute("charset-supported", goipp.TagCharset, goipp.String("utf-8")))
	p.Add(goipp.MakeAttribute("natural-language-configured", goipp.TagLanguage, goipp.String("en")))
	p.Add(goipp.MakeAttribute("generated-natural-language-supported", goipp.TagLanguage, goipp.String("en")))

	// Document formats: image/pwg-raster default, optional application/pdf passthrough.
	docFormats := []goipp.Value{
		goipp.String("image/pwg-raster"),
		goipp.String("image/jpeg"),
		goipp.String("image/png"),
		goipp.String("application/octet-stream"),
	}
	docDefault := "image/pwg-raster"
	if q.AllowPDFPassthrough {
		docFormats = append([]goipp.Value{goipp.String("application/pdf")}, docFormats...)
		docDefault = "application/pdf"
	}
	p.Add(goipp.MakeAttr("document-format-supported", goipp.TagMimeType, docFormats[0], docFormats[1:]...))
	p.Add(goipp.MakeAttribute("document-format-default", goipp.TagMimeType, goipp.String(docDefault)))

	// Color, duplex, N-up, copies, quality, orientation, page ranges.
	p.Add(goipp.MakeAttribute("color-supported", goipp.TagBoolean, goipp.Boolean(q.ColorSupported)))
	p.Add(goipp.MakeAttr("print-color-mode-supported", goipp.TagKeyword,
		goipp.String("color"), goipp.String("monochrome"), goipp.String("bi-level"), goipp.String("auto")))
	p.Add(goipp.MakeAttribute("print-color-mode-default", goipp.TagKeyword, goipp.String("auto")))

	if q.DuplexSupported {
		p.Add(goipp.MakeAttr("sides-supported", goipp.TagKeyword,
			goipp.String("one-sided"), goipp.String("two-sided-long-edge"), goipp.String("two-sided-short-edge")))
	} else {
		p.Add(goipp.MakeAttribute("sides-supported", goipp.TagKeyword, goipp.String("one-sided")))
	}
	p.Add(goipp.MakeAttribute("sides-default", goipp.TagKeyword, goipp.String("one-sided")))

	p.Add(goipp.MakeAttr("number-up-supported", goipp.TagInteger,
		goipp.Integer(1), goipp.Integer(2), goipp.Integer(4), goipp.Integer(6), goipp.Integer(9), goipp.Integer(16)))
	p.Add(goipp.MakeAttribute("number-up-default", goipp.TagInteger, goipp.Integer(1)))
	p.Add(goipp.MakeAttr("presentation-direction-number-up-supported", goipp.TagKeyword,
		goipp.String("toright-tobottom"), goipp.String("toleft-tobottom"),
		goipp.String("tobottom-toright"), goipp.String("tobottom-toleft")))
	p.Add(goipp.MakeAttr("print-scaling-supported", goipp.TagKeyword,
		goipp.String("auto"), goipp.String("auto-fit"), goipp.String("fill"), goipp.String("fit"), goipp.String("none")))

	p.Add(goipp.MakeAttribute("copies-supported", goipp.TagRange, goipp.Range{Lower: 1, Upper: 99}))
	p.Add(goipp.MakeAttribute("copies-default", goipp.TagInteger, goipp.Integer(1)))
	p.Add(goipp.MakeAttr("print-quality-supported", goipp.TagEnum, goipp.Integer(3), goipp.Integer(4), goipp.Integer(5)))
	p.Add(goipp.MakeAttribute("print-quality-default", goipp.TagEnum, goipp.Integer(4)))
	p.Add(goipp.MakeAttr("orientation-requested-supported", goipp.TagEnum,
		goipp.Integer(3), goipp.Integer(4), goipp.Integer(5), goipp.Integer(6)))
	p.Add(goipp.MakeAttribute("page-ranges-supported", goipp.TagBoolean, goipp.Boolean(true)))

	// Resolutions & PWG Raster capabilities.
	dpis := q.ResolutionsDPI
	if len(dpis) == 0 {
		dpis = []int{300, 600}
	}
	resVals := make([]goipp.Value, len(dpis))
	for i, d := range dpis {
		resVals[i] = goipp.Resolution{Xres: d, Yres: d, Units: goipp.UnitsDpi}
	}
	p.Add(goipp.MakeAttr("printer-resolution-supported", goipp.TagResolution, resVals[0], resVals[1:]...))
	p.Add(goipp.MakeAttribute("printer-resolution-default", goipp.TagResolution, resVals[0]))
	p.Add(goipp.MakeAttr("pwg-raster-document-resolution-supported", goipp.TagResolution, resVals[0], resVals[1:]...))
	p.Add(goipp.MakeAttr("pwg-raster-document-type-supported", goipp.TagKeyword,
		goipp.String("srgb_8"), goipp.String("sgray_8"), goipp.String("black_1")))
	p.Add(goipp.MakeAttribute("pwg-raster-document-sheet-back", goipp.TagKeyword, goipp.String("normal")))

	// Complete PWG 5101.1 media-supported, media-default, media-ready, media-col-database, media-col-ready.
	mediaVals := make([]goipp.Value, len(standardMediaDefs))
	colVals := make([]goipp.Value, len(standardMediaDefs))
	for i, m := range standardMediaDefs {
		mediaVals[i] = goipp.String(m.keyword)
		colVals[i] = makeMediaCol(m)
	}
	p.Add(goipp.MakeAttr("media-supported", goipp.TagKeyword, mediaVals[0], mediaVals[1:]...))
	p.Add(goipp.MakeAttribute("media-default", goipp.TagKeyword, goipp.String(defaultStr(q.MediaDefault, "na_letter_8.5x11in"))))
	p.Add(goipp.MakeAttr("media-col-database", goipp.TagBeginCollection, colVals[0], colVals[1:]...))

	readyMedia := q.MediaReady
	if len(readyMedia) == 0 {
		readyMedia = []string{"na_letter_8.5x11in", "iso_a4_210x297mm"}
	}
	readyVals := make([]goipp.Value, 0, len(readyMedia))
	readyCols := make([]goipp.Value, 0, len(readyMedia))
	for _, rm := range readyMedia {
		readyVals = append(readyVals, goipp.String(rm))
		for _, def := range standardMediaDefs {
			if def.keyword == rm {
				readyCols = append(readyCols, makeMediaCol(def))
				break
			}
		}
	}
	if len(readyVals) > 0 {
		p.Add(goipp.MakeAttr("media-ready", goipp.TagKeyword, readyVals[0], readyVals[1:]...))
	}
	if len(readyCols) > 0 {
		p.Add(goipp.MakeAttr("media-col-ready", goipp.TagBeginCollection, readyCols[0], readyCols[1:]...))
	}

	// Live truthful state & RFC 3995 notification capabilities.
	state := q.State
	if state < 3 || state > 5 {
		state = 3
	}
	p.Add(goipp.MakeAttribute("printer-state", goipp.TagEnum, goipp.Integer(state)))
	reasons := q.StateReasons
	if len(reasons) == 0 {
		reasons = []string{"none"}
	}
	reasonVals := make([]goipp.Value, len(reasons))
	for i, rs := range reasons {
		reasonVals[i] = goipp.String(rs)
	}
	p.Add(goipp.MakeAttr("printer-state-reasons", goipp.TagKeyword, reasonVals[0], reasonVals[1:]...))
	p.Add(goipp.MakeAttribute("printer-is-accepting-jobs", goipp.TagBoolean, goipp.Boolean(q.AcceptingJobs)))
	p.Add(goipp.MakeAttribute("queued-job-count", goipp.TagInteger, goipp.Integer(q.QueuedJobCount)))

	upStart := q.UpTimeStart
	if upStart.IsZero() {
		upStart = s.startTime
	}
	uptime := int(time.Since(upStart).Seconds())
	if uptime < 1 {
		uptime = 1
	}
	p.Add(goipp.MakeAttribute("printer-up-time", goipp.TagInteger, goipp.Integer(uptime)))
	stateChange := 1
	if !q.StateChangeTime.IsZero() && q.StateChangeTime.After(upStart) {
		stateChange = int(q.StateChangeTime.Sub(upStart).Seconds()) + 1
	}
	configChange := 1
	if !q.ConfigChangeTime.IsZero() && q.ConfigChangeTime.After(upStart) {
		configChange = int(q.ConfigChangeTime.Sub(upStart).Seconds()) + 1
	}
	p.Add(goipp.MakeAttribute("printer-state-change-time", goipp.TagInteger, goipp.Integer(stateChange)))
	p.Add(goipp.MakeAttribute("printer-config-change-time", goipp.TagInteger, goipp.Integer(configChange)))

	p.Add(goipp.MakeAttribute("notify-pull-method-supported", goipp.TagKeyword, goipp.String("ippget")))
	p.Add(goipp.MakeAttr("notify-events-supported", goipp.TagKeyword,
		goipp.String("printer-state-changed"),
		goipp.String("job-state-changed"),
		goipp.String("printer-config-changed")))
	p.Add(goipp.MakeAttribute("notify-lease-duration-default", goipp.TagInteger, goipp.Integer(DefaultLeaseDuration)))
	p.Add(goipp.MakeAttribute("notify-lease-duration-supported", goipp.TagRange, goipp.Range{Lower: 1, Upper: MaxLeaseDuration}))

	writeIPPResponse(w, resp)
}

func (s *Server) handleValidateJob(w http.ResponseWriter, ver goipp.Version, req *goipp.Message, q *QueueInfo) {
	if comp, ok := GetString(req.Operation, "compression"); ok && comp != "" && comp != "none" {
		writeIPPError(w, ver, req.RequestID, goipp.StatusErrorCompressionNotSupported, "only compression=none is supported")
		return
	}
	if df, ok := GetString(req.Operation, "document-format"); ok && df != "" && !isQueueFormatSupported(q, df) {
		writeIPPError(w, ver, req.RequestID, goipp.StatusErrorDocumentFormatNotSupported, "unsupported document-format")
		return
	}
	if _, err := extractIncomingJob(req, q.Slug); err != nil {
		writeIPPError(w, ver, req.RequestID, goipp.StatusErrorAttributesOrValues, err.Error())
		return
	}
	writeIPPResponse(w, NewResponse(ver, goipp.StatusOk, req.RequestID))
}

func (s *Server) handleCreateJob(w http.ResponseWriter, ctx context.Context, ver goipp.Version, req *goipp.Message, q *QueueInfo, printerURI string) {
	if s.sink == nil {
		writeIPPError(w, ver, req.RequestID, goipp.StatusErrorServiceUnavailable, "job sink unavailable")
		return
	}
	if !q.AcceptingJobs {
		writeIPPError(w, ver, req.RequestID, goipp.StatusErrorNotAcceptingJobs, "printer not accepting jobs")
		return
	}
	incoming, err := extractIncomingJob(req, q.Slug)
	if err != nil {
		writeIPPError(w, ver, req.RequestID, goipp.StatusErrorAttributesOrValues, err.Error())
		return
	}
	jobID, err := s.sink.CreateLocalJob(ctx, incoming)
	if err != nil {
		writeIPPError(w, ver, req.RequestID, goipp.StatusErrorInternal, err.Error())
		return
	}
	s.subs.Publish(q.Slug, Event{
		EventName:       "job-state-changed",
		PrinterURI:      printerURI,
		PrinterName:     q.DisplayName,
		JobID:           jobID,
		JobState:        4, // pending-held awaiting Send-Document
		JobStateReasons: []string{"job-incoming"},
	})

	resp := NewResponse(ver, goipp.StatusOk, req.RequestID)
	addLocalJobAttrs(&resp.Job, printerURI, LocalJobStatus{
		JobID:        jobID,
		PrinterSlug:  q.Slug,
		JobName:      incoming.JobName,
		StateCode:    4,
		StateReasons: []string{"job-incoming"},
	})
	writeIPPResponse(w, resp)
}

func (s *Server) handleSendDocument(w http.ResponseWriter, ctx context.Context, ver goipp.Version, req *goipp.Message, docBody io.Reader, q *QueueInfo, printerURI string) {
	if s.sink == nil {
		writeIPPError(w, ver, req.RequestID, goipp.StatusErrorServiceUnavailable, "job sink unavailable")
		return
	}
	if comp, ok := GetString(req.Operation, "compression"); ok && comp != "" && comp != "none" {
		writeIPPError(w, ver, req.RequestID, goipp.StatusErrorCompressionNotSupported, "only compression=none is supported")
		return
	}
	jobID, ok := GetInt(req.Operation, "job-id")
	if !ok || jobID <= 0 {
		writeIPPError(w, ver, req.RequestID, goipp.StatusErrorBadRequest, "missing job-id")
		return
	}
	docFormat, _ := GetString(req.Operation, "document-format")
	if docFormat == "" {
		docFormat = "image/pwg-raster"
	}
	if !isQueueFormatSupported(q, docFormat) {
		writeIPPError(w, ver, req.RequestID, goipp.StatusErrorDocumentFormatNotSupported, "unsupported document-format")
		return
	}

	// Pass MaxIPPDocumentBytes+1 so oversized uploads (e.g. 256-257 MiB)
	// trigger ErrJobTooLarge in the sink instead of silently truncating.
	if err := s.sink.SubmitJobDocument(ctx, q.Slug, jobID, docFormat, io.LimitReader(docBody, s.maxDocumentBytes()+1)); err != nil {
		writeIPPError(w, ver, req.RequestID, goipp.StatusErrorInternal, err.Error())
		return
	}
	s.subs.Publish(q.Slug, Event{
		EventName:       "job-state-changed",
		PrinterURI:      printerURI,
		PrinterName:     q.DisplayName,
		JobID:           jobID,
		JobState:        3, // pending
		JobStateReasons: []string{"none"},
	})

	resp := NewResponse(ver, goipp.StatusOk, req.RequestID)
	addLocalJobAttrs(&resp.Job, printerURI, LocalJobStatus{
		JobID:        jobID,
		PrinterSlug:  q.Slug,
		StateCode:    3,
		StateReasons: []string{"none"},
	})
	writeIPPResponse(w, resp)
}

func (s *Server) handlePrintJob(w http.ResponseWriter, ctx context.Context, ver goipp.Version, req *goipp.Message, docBody io.Reader, q *QueueInfo, printerURI string) {
	if s.sink == nil {
		writeIPPError(w, ver, req.RequestID, goipp.StatusErrorServiceUnavailable, "job sink unavailable")
		return
	}
	if !q.AcceptingJobs {
		writeIPPError(w, ver, req.RequestID, goipp.StatusErrorNotAcceptingJobs, "printer not accepting jobs")
		return
	}
	if comp, ok := GetString(req.Operation, "compression"); ok && comp != "" && comp != "none" {
		writeIPPError(w, ver, req.RequestID, goipp.StatusErrorCompressionNotSupported, "only compression=none is supported")
		return
	}

	incoming, err := extractIncomingJob(req, q.Slug)
	if err != nil {
		writeIPPError(w, ver, req.RequestID, goipp.StatusErrorAttributesOrValues, err.Error())
		return
	}
	if incoming.DocumentFormat == "" {
		incoming.DocumentFormat = "image/pwg-raster"
	}
	if !isQueueFormatSupported(q, incoming.DocumentFormat) {
		writeIPPError(w, ver, req.RequestID, goipp.StatusErrorDocumentFormatNotSupported, "unsupported document-format")
		return
	}

	jobID, err := s.sink.CreateLocalJob(ctx, incoming)
	if err != nil {
		writeIPPError(w, ver, req.RequestID, goipp.StatusErrorInternal, err.Error())
		return
	}
	// Pass MaxIPPDocumentBytes+1 so oversized uploads (e.g. 256-257 MiB)
	// trigger ErrJobTooLarge in the sink instead of silently truncating.
	if err := s.sink.SubmitJobDocument(ctx, q.Slug, jobID, incoming.DocumentFormat, io.LimitReader(docBody, s.maxDocumentBytes()+1)); err != nil {
		writeIPPError(w, ver, req.RequestID, goipp.StatusErrorInternal, err.Error())
		return
	}
	s.subs.Publish(q.Slug, Event{
		EventName:       "job-state-changed",
		PrinterURI:      printerURI,
		PrinterName:     q.DisplayName,
		JobID:           jobID,
		JobState:        3,
		JobStateReasons: []string{"none"},
	})

	resp := NewResponse(ver, goipp.StatusOk, req.RequestID)
	addLocalJobAttrs(&resp.Job, printerURI, LocalJobStatus{
		JobID:        jobID,
		PrinterSlug:  q.Slug,
		JobName:      incoming.JobName,
		StateCode:    3,
		StateReasons: []string{"none"},
	})
	writeIPPResponse(w, resp)
}

func (s *Server) handleGetJobAttributes(w http.ResponseWriter, ctx context.Context, ver goipp.Version, req *goipp.Message, q *QueueInfo, printerURI string) {
	if s.sink == nil {
		writeIPPError(w, ver, req.RequestID, goipp.StatusErrorServiceUnavailable, "job sink unavailable")
		return
	}
	jobID, ok := GetInt(req.Operation, "job-id")
	if !ok || jobID <= 0 {
		writeIPPError(w, ver, req.RequestID, goipp.StatusErrorBadRequest, "missing job-id")
		return
	}
	st, found := s.sink.GetLocalJob(ctx, q.Slug, jobID)
	if !found || st == nil {
		writeIPPError(w, ver, req.RequestID, goipp.StatusErrorNotFound, "job not found")
		return
	}
	resp := NewResponse(ver, goipp.StatusOk, req.RequestID)
	addLocalJobAttrs(&resp.Job, printerURI, *st)
	writeIPPResponse(w, resp)
}

func (s *Server) handleGetJobs(w http.ResponseWriter, ctx context.Context, ver goipp.Version, req *goipp.Message, q *QueueInfo, printerURI string) {
	if s.sink == nil {
		writeIPPError(w, ver, req.RequestID, goipp.StatusErrorServiceUnavailable, "job sink unavailable")
		return
	}
	which, _ := GetString(req.Operation, "which-jobs")
	if which == "" {
		which = "not-completed"
	}
	jobs, err := s.sink.ListLocalJobs(ctx, q.Slug, which)
	if err != nil {
		writeIPPError(w, ver, req.RequestID, goipp.StatusErrorInternal, err.Error())
		return
	}

	groups := goipp.Groups{
		{
			Tag: goipp.TagOperationGroup,
			Attrs: goipp.Attributes{
				goipp.MakeAttribute("attributes-charset", goipp.TagCharset, goipp.String("utf-8")),
				goipp.MakeAttribute("attributes-natural-language", goipp.TagLanguage, goipp.String("en")),
			},
		},
	}
	for _, j := range jobs {
		var ja goipp.Attributes
		addLocalJobAttrs(&ja, printerURI, j)
		groups.Add(goipp.Group{Tag: goipp.TagJobGroup, Attrs: ja})
	}
	resp := goipp.NewMessageWithGroups(ver, goipp.Code(goipp.StatusOk), req.RequestID, groups)
	writeIPPResponse(w, resp)
}

func (s *Server) handleCancelJob(w http.ResponseWriter, ctx context.Context, ver goipp.Version, req *goipp.Message, q *QueueInfo, printerURI string) {
	if s.sink == nil {
		writeIPPError(w, ver, req.RequestID, goipp.StatusErrorServiceUnavailable, "job sink unavailable")
		return
	}
	jobID, ok := GetInt(req.Operation, "job-id")
	if !ok || jobID <= 0 {
		writeIPPError(w, ver, req.RequestID, goipp.StatusErrorBadRequest, "missing job-id")
		return
	}
	if err := s.sink.CancelLocalJob(ctx, q.Slug, jobID); err != nil {
		writeIPPError(w, ver, req.RequestID, goipp.StatusErrorNotFound, err.Error())
		return
	}
	s.subs.Publish(q.Slug, Event{
		EventName:       "job-state-changed",
		PrinterURI:      printerURI,
		PrinterName:     q.DisplayName,
		JobID:           jobID,
		JobState:        7, // canceled
		JobStateReasons: []string{"job-canceled-by-user"},
	})
	writeIPPResponse(w, NewResponse(ver, goipp.StatusOk, req.RequestID))
}

func (s *Server) handleCreateSubscription(w http.ResponseWriter, ver goipp.Version, req *goipp.Message, q *QueueInfo) {
	subAttrs := req.Subscription
	if pullMethod, ok := GetString(subAttrs, "notify-pull-method"); ok && pullMethod != "" && pullMethod != "ippget" {
		writeIPPError(w, ver, req.RequestID, goipp.StatusErrorAttributesOrValues, "only notify-pull-method=ippget is supported")
		return
	}
	events := GetStrings(subAttrs, "notify-events")
	leaseSec, _ := GetInt(subAttrs, "notify-lease-duration")

	sub, err := s.subs.Create(q.Slug, events, leaseSec)
	if err != nil {
		if errors.Is(err, ErrTooManySubscriptions) {
			writeIPPError(w, ver, req.RequestID, goipp.StatusErrorTooManySubscriptions, err.Error())
			return
		}
		writeIPPError(w, ver, req.RequestID, goipp.StatusErrorInternal, err.Error())
		return
	}

	resp := NewResponse(ver, goipp.StatusOk, req.RequestID)
	resp.Subscription.Add(goipp.MakeAttribute("notify-subscription-id", goipp.TagInteger, goipp.Integer(sub.ID)))
	resp.Subscription.Add(goipp.MakeAttribute("notify-lease-duration", goipp.TagInteger, goipp.Integer(sub.LeaseDuration)))
	writeIPPResponse(w, resp)
}

func (s *Server) handleGetNotifications(w http.ResponseWriter, ver goipp.Version, req *goipp.Message, q *QueueInfo) {
	subIDs := GetInts(req.Operation, "notify-subscription-ids")
	if len(subIDs) == 0 {
		writeIPPError(w, ver, req.RequestID, goipp.StatusErrorBadRequest, "missing notify-subscription-ids")
		return
	}
	minSeqs := GetInts(req.Operation, "notify-sequence-numbers")
	events, err := s.subs.GetNotifications(q.Slug, subIDs, minSeqs)
	if err != nil {
		if errors.Is(err, ErrSubscriptionNotFound) {
			writeIPPError(w, ver, req.RequestID, goipp.StatusErrorNotFound, err.Error())
			return
		}
		writeIPPError(w, ver, req.RequestID, goipp.StatusErrorInternal, err.Error())
		return
	}

	groups := goipp.Groups{
		{
			Tag: goipp.TagOperationGroup,
			Attrs: goipp.Attributes{
				goipp.MakeAttribute("attributes-charset", goipp.TagCharset, goipp.String("utf-8")),
				goipp.MakeAttribute("attributes-natural-language", goipp.TagLanguage, goipp.String("en")),
				goipp.MakeAttribute("notify-get-interval", goipp.TagInteger, goipp.Integer(15)),
			},
		},
	}

	for _, ev := range events {
		ea := goipp.Attributes{
			goipp.MakeAttribute("notify-subscription-id", goipp.TagInteger, goipp.Integer(ev.SubscriptionID)),
			goipp.MakeAttribute("notify-sequence-number", goipp.TagInteger, goipp.Integer(ev.SequenceNumber)),
			goipp.MakeAttribute("notify-subscribed-event", goipp.TagKeyword, goipp.String(ev.EventName)),
		}
		if ev.PrinterURI != "" {
			ea.Add(goipp.MakeAttribute("notify-printer-uri", goipp.TagURI, goipp.String(ev.PrinterURI)))
		}
		if ev.PrinterState > 0 {
			ea.Add(goipp.MakeAttribute("printer-state", goipp.TagEnum, goipp.Integer(ev.PrinterState)))
		}
		if len(ev.PrinterStateReasons) > 0 {
			vals := make([]goipp.Value, len(ev.PrinterStateReasons))
			for i, r := range ev.PrinterStateReasons {
				vals[i] = goipp.String(r)
			}
			ea.Add(goipp.MakeAttr("printer-state-reasons", goipp.TagKeyword, vals[0], vals[1:]...))
		}
		if ev.JobID > 0 {
			ea.Add(goipp.MakeAttribute("notify-job-id", goipp.TagInteger, goipp.Integer(ev.JobID)))
			ea.Add(goipp.MakeAttribute("job-state", goipp.TagEnum, goipp.Integer(ev.JobState)))
		}
		groups.Add(goipp.Group{Tag: goipp.TagEventNotificationGroup, Attrs: ea})
	}

	resp := goipp.NewMessageWithGroups(ver, goipp.Code(goipp.StatusOk), req.RequestID, groups)
	writeIPPResponse(w, resp)
}

func (s *Server) handleCancelSubscription(w http.ResponseWriter, ver goipp.Version, req *goipp.Message, q *QueueInfo) {
	subID, ok := GetInt(req.Operation, "notify-subscription-id")
	if !ok || subID <= 0 {
		writeIPPError(w, ver, req.RequestID, goipp.StatusErrorBadRequest, "missing notify-subscription-id")
		return
	}
	if err := s.subs.Cancel(q.Slug, subID); err != nil {
		writeIPPError(w, ver, req.RequestID, goipp.StatusErrorNotFound, err.Error())
		return
	}
	writeIPPResponse(w, NewResponse(ver, goipp.StatusOk, req.RequestID))
}

func extractIncomingJob(req *goipp.Message, slug string) (IncomingJob, error) {
	jobName, _ := GetString(req.Operation, "job-name")
	user, _ := GetString(req.Operation, "requesting-user-name")
	docFormat, _ := GetString(req.Operation, "document-format")

	colorMode, _ := GetString(req.Job, "print-color-mode")
	sides, _ := GetString(req.Job, "sides")
	nup, _ := GetInt(req.Job, "number-up")
	media, _ := GetString(req.Job, "media")
	quality, _ := GetInt(req.Job, "print-quality")

	copies := 1
	if attr, ok := FindAttr(req.Job, "copies"); ok {
		n, isInt := GetInt(req.Job, "copies")
		if !isInt || len(attr.Values) != 1 || n < 1 || n > MaxIPPCopies {
			return IncomingJob{}, fmt.Errorf("copies must be an integer between 1 and %d", MaxIPPCopies)
		}
		copies = n
	}

	// Extract page-ranges if provided as 1setOf rangeOfInteger.
	var pageRanges string
	if attr, ok := FindAttr(req.Job, "page-ranges"); ok && len(attr.Values) > 0 {
		parts := make([]string, 0, len(attr.Values))
		for _, v := range attr.Values {
			if rng, ok := v.V.(goipp.Range); ok {
				if rng.Lower == rng.Upper {
					parts = append(parts, fmt.Sprintf("%d", rng.Lower))
				} else {
					parts = append(parts, fmt.Sprintf("%d-%d", rng.Lower, rng.Upper))
				}
			}
		}
		pageRanges = strings.Join(parts, ",")
	}

	if nup <= 0 {
		nup = 1
	}
	if quality == 0 {
		quality = 4
	}

	return IncomingJob{
		PrinterSlug:        slug,
		JobName:            jobName,
		RequestingUserName: user,
		DocumentFormat:     docFormat,
		ColorMode:          colorMode,
		Sides:              sides,
		NumberUp:           nup,
		Copies:             copies,
		Media:              media,
		PrintQuality:       quality,
		PageRanges:         pageRanges,
	}, nil
}

func addLocalJobAttrs(attrs *goipp.Attributes, printerURI string, j LocalJobStatus) {
	attrs.Add(goipp.MakeAttribute("job-id", goipp.TagInteger, goipp.Integer(j.JobID)))
	attrs.Add(goipp.MakeAttribute("job-uri", goipp.TagURI, goipp.String(fmt.Sprintf("%s/jobs/%d", printerURI, j.JobID))))
	if j.JobName != "" {
		attrs.Add(goipp.MakeAttribute("job-name", goipp.TagName, goipp.String(j.JobName)))
	}
	state := j.StateCode
	if state < 3 || state > 9 {
		state = 3
	}
	attrs.Add(goipp.MakeAttribute("job-state", goipp.TagEnum, goipp.Integer(state)))
	reasons := j.StateReasons
	if len(reasons) == 0 {
		reasons = []string{"none"}
	}
	vals := make([]goipp.Value, len(reasons))
	for i, r := range reasons {
		vals[i] = goipp.String(r)
	}
	attrs.Add(goipp.MakeAttr("job-state-reasons", goipp.TagKeyword, vals[0], vals[1:]...))
	attrs.Add(goipp.MakeAttribute("job-impressions-completed", goipp.TagInteger, goipp.Integer(j.ImpressionsCompleted)))
}

func isQueueFormatSupported(q *QueueInfo, mimeType string) bool {
	if idx := strings.IndexByte(mimeType, ';'); idx >= 0 {
		mimeType = mimeType[:idx]
	}
	switch strings.ToLower(strings.TrimSpace(mimeType)) {
	case "image/pwg-raster", "image/jpeg", "image/png", "application/octet-stream":
		return true
	case "application/pdf":
		return q.AllowPDFPassthrough
	default:
		return false
	}
}

func writeIPPError(w http.ResponseWriter, ver goipp.Version, reqID uint32, status goipp.Status, message string) {
	resp := NewResponse(ver, status, reqID)
	if message != "" {
		resp.Operation.Add(goipp.MakeAttribute("status-message", goipp.TagText, goipp.String(message)))
	}
	writeIPPResponse(w, resp)
}

func writeIPPResponse(w http.ResponseWriter, msg *goipp.Message) {
	b, err := msg.EncodeBytes()
	if err != nil {
		http.Error(w, "ipp encode error", http.StatusInternalServerError)
		return
	}
	w.Header().Set("Content-Type", goipp.ContentType)
	w.Header().Set("Content-Length", fmt.Sprintf("%d", len(b)))
	w.WriteHeader(http.StatusOK)
	_, _ = w.Write(b)
}

func defaultStr(s, fallback string) string {
	if strings.TrimSpace(s) == "" {
		return fallback
	}
	return s
}
