package ipp

import (
	"bytes"
	"context"
	"encoding/binary"
	"errors"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/David-BOOM/OpenPrinterDriver/internal/identity"
	"github.com/David-BOOM/OpenPrinterDriver/internal/security"
	"github.com/OpenPrinting/goipp"
)

// ============================================================================
// 1. Bounded Codec Security & Wire Conformance Tests
// ============================================================================

func TestDecodeMessageBoundedLimitsAndSanitization(t *testing.T) {
	// 1. Valid request with trailing document payload leaves trailing bytes intact!
	req := NewRequest(goipp.DefaultVersion, goipp.OpPrintJob, 42, "http://127.0.0.1:16310/ipp/printers/hp")
	req.Operation.Add(goipp.MakeAttribute("job-name", goipp.TagName, goipp.String("Report\x00\u202Eevil.pdf")))
	rawReq, err := req.EncodeBytes()
	if err != nil {
		t.Fatalf("EncodeBytes: %v", err)
	}
	payload := []byte("RASTER-PAYLOAD-BYTES-12345")
	stream := bytes.NewReader(append(rawReq, payload...))

	dec, err := DecodeMessageBounded(stream)
	if err != nil {
		t.Fatalf("DecodeMessageBounded failed: %v", err)
	}
	rest, _ := io.ReadAll(stream)
	if !bytes.Equal(rest, payload) {
		t.Fatalf("trailing document bytes = %q, want %q", rest, payload)
	}
	if uri, _ := GetString(dec.Operation, "printer-uri"); uri != "ipp://127.0.0.1:16310/ipp/printers/hp" {
		t.Errorf("ToIPPURI failed: got %q", uri)
	}
	if name, _ := GetString(dec.Operation, "job-name"); strings.ContainsAny(name, "\x00\u202E") {
		t.Errorf("control/bidi chars not stripped from job-name: %q", name)
	}

	// 2. Collection nesting depth > 4 rejected with ErrCollectionTooDeep.
	var deep bytes.Buffer
	deep.Write([]byte{0x02, 0x00, 0x00, 0x0B, 0x00, 0x00, 0x00, 0x01}) // v2.0, op, id=1
	deep.WriteByte(byte(goipp.TagOperationGroup))
	writeRawAttr(&deep, goipp.TagCharset, "attributes-charset", []byte("utf-8"))
	writeRawAttr(&deep, goipp.TagLanguage, "attributes-natural-language", []byte("en"))
	for i := 0; i < 5; i++ {
		name := ""
		if i == 0 {
			name = "nested"
		}
		writeRawAttr(&deep, goipp.TagBeginCollection, name, nil)
	}
	for i := 0; i < 5; i++ {
		writeRawAttr(&deep, goipp.TagEndCollection, "", nil)
	}
	deep.WriteByte(byte(goipp.TagEnd))

	if _, err := DecodeMessageBounded(&deep); !errors.Is(err, ErrCollectionTooDeep) {
		t.Errorf("depth 5 err = %v, want ErrCollectionTooDeep", err)
	}

	// 3. > 1024 attributes rejected with ErrTooManyAttributes.
	var many bytes.Buffer
	many.Write([]byte{0x02, 0x00, 0x00, 0x0B, 0x00, 0x00, 0x00, 0x01})
	many.WriteByte(byte(goipp.TagOperationGroup))
	writeRawAttr(&many, goipp.TagCharset, "attributes-charset", []byte("utf-8"))
	writeRawAttr(&many, goipp.TagLanguage, "attributes-natural-language", []byte("en"))
	for i := 0; i < MaxIPPAttributes+5; i++ {
		writeRawAttr(&many, goipp.TagKeyword, "a", []byte("x"))
	}
	many.WriteByte(byte(goipp.TagEnd))

	if _, err := DecodeMessageBounded(&many); !errors.Is(err, ErrTooManyAttributes) {
		t.Errorf(">1024 attrs err = %v, want ErrTooManyAttributes", err)
	}

	// 4. First group != Operation rejected with ErrInvalidGroupOrder.
	var badGroup bytes.Buffer
	badGroup.Write([]byte{0x02, 0x00, 0x00, 0x0B, 0x00, 0x00, 0x00, 0x01})
	badGroup.WriteByte(byte(goipp.TagPrinterGroup))
	badGroup.WriteByte(byte(goipp.TagEnd))
	if _, err := DecodeMessageBounded(&badGroup); !errors.Is(err, ErrInvalidGroupOrder) {
		t.Errorf("wrong first group err = %v, want ErrInvalidGroupOrder", err)
	}

	// 5. > 1 MiB header rejected with ErrIPPHeaderTooLarge.
	huge := bytes.Repeat([]byte{0x02, 0x00}, (MaxIPPHeaderBytes/2)+100)
	huge[8] = byte(goipp.TagOperationGroup)
	// Single huge attribute repeating past 1 MiB.
	var oversized bytes.Buffer
	oversized.Write([]byte{0x02, 0x00, 0x00, 0x0B, 0x00, 0x00, 0x00, 0x01})
	oversized.WriteByte(byte(goipp.TagOperationGroup))
	writeRawAttr(&oversized, goipp.TagCharset, "attributes-charset", []byte("utf-8"))
	writeRawAttr(&oversized, goipp.TagLanguage, "attributes-natural-language", []byte("en"))
	chunk := bytes.Repeat([]byte("A"), 30000)
	for oversized.Len() <= MaxIPPHeaderBytes+100 {
		writeRawAttr(&oversized, goipp.TagText, "blob", chunk)
	}
	oversized.WriteByte(byte(goipp.TagEnd))
	if _, err := DecodeMessageBounded(&oversized); !errors.Is(err, ErrIPPHeaderTooLarge) {
		t.Errorf(">1MiB header err = %v, want ErrIPPHeaderTooLarge", err)
	}
}

func writeRawAttr(dst *bytes.Buffer, tag goipp.Tag, name string, val []byte) {
	dst.WriteByte(byte(tag))
	_ = binary.Write(dst, binary.BigEndian, uint16(len(name)))
	dst.WriteString(name)
	_ = binary.Write(dst, binary.BigEndian, uint16(len(val)))
	dst.Write(val)
}

// ============================================================================
// 2. Loopback IPP Everywhere Server <-> Client Round-Trip + Security Guards
// ============================================================================

type memQueueProvider struct {
	mu     sync.RWMutex
	queues map[string]*QueueInfo
}

func (m *memQueueProvider) GetQueue(slug string) (*QueueInfo, bool) {
	m.mu.RLock()
	defer m.mu.RUnlock()
	q, ok := m.queues[slug]
	return q, ok
}

type memJobRecord struct {
	incoming IncomingJob
	status   LocalJobStatus
	docData  []byte
	docFmt   string
}

type memJobSink struct {
	mu     sync.Mutex
	nextID int
	jobs   map[int]*memJobRecord
}

func newMemJobSink() *memJobSink {
	return &memJobSink{nextID: 1, jobs: make(map[int]*memJobRecord)}
}

func (s *memJobSink) CreateLocalJob(_ context.Context, job IncomingJob) (int, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	id := s.nextID
	s.nextID++
	s.jobs[id] = &memJobRecord{
		incoming: job,
		status: LocalJobStatus{
			JobID:        id,
			PrinterSlug:  job.PrinterSlug,
			JobName:      job.JobName,
			StateCode:    4,
			StateReasons: []string{"job-incoming"},
			CreatedAt:    time.Now(),
		},
	}
	return id, nil
}

func (s *memJobSink) SubmitJobDocument(_ context.Context, slug string, jobID int, docFormat string, body io.Reader) error {
	data, err := io.ReadAll(body)
	if err != nil {
		return err
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	rec, ok := s.jobs[jobID]
	if !ok || rec.incoming.PrinterSlug != slug {
		return errors.New("job not found")
	}
	rec.docData = data
	rec.docFmt = docFormat
	rec.status.StateCode = 5 // processing
	rec.status.StateReasons = []string{"job-printing"}
	rec.status.ImpressionsCompleted = 2
	return nil
}

func (s *memJobSink) GetLocalJob(_ context.Context, slug string, jobID int) (*LocalJobStatus, bool) {
	s.mu.Lock()
	defer s.mu.Unlock()
	rec, ok := s.jobs[jobID]
	if !ok || rec.incoming.PrinterSlug != slug {
		return nil, false
	}
	cp := rec.status
	return &cp, true
}

func (s *memJobSink) ListLocalJobs(_ context.Context, slug string, _ string) ([]LocalJobStatus, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	var out []LocalJobStatus
	for _, rec := range s.jobs {
		if rec.incoming.PrinterSlug == slug {
			out = append(out, rec.status)
		}
	}
	return out, nil
}

func (s *memJobSink) CancelLocalJob(_ context.Context, slug string, jobID int) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	rec, ok := s.jobs[jobID]
	if !ok || rec.incoming.PrinterSlug != slug {
		return errors.New("job not found")
	}
	rec.status.StateCode = 7 // canceled
	rec.status.StateReasons = []string{"job-canceled-by-user"}
	return nil
}

func endpointFromTestServer(t *testing.T, ts *httptest.Server, rp string) identity.Endpoint {
	t.Helper()
	u, err := url.Parse(ts.URL)
	if err != nil {
		t.Fatalf("url.Parse: %v", err)
	}
	host, portStr, err := net.SplitHostPort(u.Host)
	if err != nil {
		t.Fatalf("SplitHostPort: %v", err)
	}
	port, _ := strconv.Atoi(portStr)
	tr := identity.TransportIPP
	if u.Scheme == "https" {
		tr = identity.TransportIPPS
	}
	return identity.Endpoint{
		Transport:    tr,
		Host:         host,
		Port:         uint16(port),
		ResourcePath: rp,
	}
}

func TestLoopbackServerClientRoundTripAndGuards(t *testing.T) {
	qp := &memQueueProvider{
		queues: map[string]*QueueInfo{
			"hp-smart-tank-670": {
				Slug:            "hp-smart-tank-670",
				DisplayName:     "HP Smart Tank 670",
				UUID:            "1c852a4d-b800-1f08-abcd-308d99fafac2",
				MakeAndModel:    "HP Smart Tank 670 series",
				State:           3,
				StateReasons:    []string{"none"},
				AcceptingJobs:   true,
				ColorSupported:  true,
				DuplexSupported: true,
				ResolutionsDPI:  []int{300, 600},
				MediaReady:      []string{"na_letter_8.5x11in", "iso_a4_210x297mm"},
				MediaDefault:    "na_letter_8.5x11in",
			},
		},
	}
	sink := newMemJobSink()
	subs := NewSubscriptionStore()

	// Bind with real listener so we know the exact port for HostAllowlistMiddleware!
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen: %v", err)
	}
	port := ln.Addr().(*net.TCPAddr).Port
	srv := NewServer(qp, sink, subs, port)
	ts := &httptest.Server{
		Listener: ln,
		Config:   &http.Server{Handler: srv.Handler()},
	}
	ts.Start()
	defer ts.Close()

	ep := endpointFromTestServer(t, ts, "ipp/printers/hp-smart-tank-670")
	client := NewClient(ClientOptions{AllowLoopbackForTests: true})
	ctx := context.Background()

	// 1. Get-Printer-Attributes verification.
	st, err := client.GetPrinterAttributes(ctx, ep, identity.QuirkProfile{}, "", nil)
	if err != nil {
		t.Fatalf("GetPrinterAttributes failed: %v", err)
	}
	if st.State != 3 || !st.AcceptingJobs || st.PrinterUUID != "1c852a4d-b800-1f08-abcd-308d99fafac2" {
		t.Fatalf("unexpected PrinterStatus: %+v", st)
	}
	if !st.Capabilities.NativeDuplex || st.Capabilities.MaxCopies != 99 {
		t.Errorf("unexpected capabilities: %+v", st.Capabilities)
	}
	if len(st.Capabilities.PWGRasterSpaces) != 3 {
		t.Errorf("pwg-raster-document-type-supported = %v, want 3 spaces", st.Capabilities.PWGRasterSpaces)
	}

	// 2. Create-Job -> Send-Document -> Get-Job-Attributes -> Cancel-Job.
	jobID, err := client.CreateJob(ctx, ep, identity.QuirkProfile{}, "", JobRequest{
		JobName:      "Invoice 42",
		ColorMode:    "monochrome",
		Sides:        "two-sided-long-edge",
		NumberUp:     4,
		Copies:       2,
		Media:        "iso_a4_210x297mm",
		PrintQuality: 5,
	})
	if err != nil || jobID != 1 {
		t.Fatalf("CreateJob = (%d, %v), want (1, nil)", jobID, err)
	}

	docBytes := []byte("RaS2-fake-pwg-raster-body")
	if err := client.SendDocument(ctx, ep, identity.QuirkProfile{}, "", jobID, "image/pwg-raster", bytes.NewReader(docBytes), int64(len(docBytes))); err != nil {
		t.Fatalf("SendDocument failed: %v", err)
	}

	sink.mu.Lock()
	gotRec := sink.jobs[jobID]
	sink.mu.Unlock()
	if !bytes.Equal(gotRec.docData, docBytes) || gotRec.incoming.NumberUp != 4 || gotRec.incoming.ColorMode != "monochrome" {
		t.Fatalf("sink job mismatch: data=%q incoming=%+v", gotRec.docData, gotRec.incoming)
	}

	jst, err := client.GetJobAttributes(ctx, ep, identity.QuirkProfile{}, "", jobID)
	if err != nil {
		t.Fatalf("GetJobAttributes failed: %v", err)
	}
	if jst.State != "processing" || jst.ImpressionsCompleted != 2 {
		t.Errorf("JobStatus = %+v, want processing/2", jst)
	}

	if err := client.CancelJob(ctx, ep, identity.QuirkProfile{}, "", jobID); err != nil {
		t.Fatalf("CancelJob failed: %v", err)
	}
	jstAfter, _ := client.GetJobAttributes(ctx, ep, identity.QuirkProfile{}, "", jobID)
	if jstAfter.State != "canceled" {
		t.Errorf("state after cancel = %q, want canceled", jstAfter.State)
	}

	// 3. Browser header rejection (403), non-IPP media type (415), DNS rebinding Host (421).
	rawClient := ts.Client()
	req403, _ := http.NewRequest(http.MethodPost, ts.URL+"/ipp/printers/hp-smart-tank-670", bytes.NewReader(nil))
	req403.Header.Set("Content-Type", goipp.ContentType)
	req403.Header.Set("Origin", "https://evil.example")
	resp403, err := rawClient.Do(req403)
	if err != nil {
		t.Fatalf("req403: %v", err)
	}
	resp403.Body.Close()
	if resp403.StatusCode != http.StatusForbidden {
		t.Errorf("browser Origin status = %d, want 403", resp403.StatusCode)
	}

	req415, _ := http.NewRequest(http.MethodPost, ts.URL+"/ipp/printers/hp-smart-tank-670", strings.NewReader("{}"))
	req415.Header.Set("Content-Type", "application/json")
	resp415, err := rawClient.Do(req415)
	if err != nil {
		t.Fatalf("req415: %v", err)
	}
	resp415.Body.Close()
	if resp415.StatusCode != http.StatusUnsupportedMediaType {
		t.Errorf("non-IPP content-type status = %d, want 415", resp415.StatusCode)
	}

	req421, _ := http.NewRequest(http.MethodPost, ts.URL+"/ipp/printers/hp-smart-tank-670", bytes.NewReader(nil))
	req421.Host = "evil.com:" + strconv.Itoa(port)
	req421.Header.Set("Content-Type", goipp.ContentType)
	resp421, err := rawClient.Do(req421)
	if err != nil {
		t.Fatalf("req421: %v", err)
	}
	resp421.Body.Close()
	if resp421.StatusCode != http.StatusMisdirectedRequest {
		t.Errorf("DNS rebinding Host status = %d, want 421", resp421.StatusCode)
	}

	// 4. RFC 3995/3996 Pull Subscriptions via IPP wire operations.
	subReq := NewRequest(goipp.DefaultVersion, goipp.OpCreatePrinterSubscriptions, 99, ep.URI())
	subReq.Subscription.Add(goipp.MakeAttribute("notify-pull-method", goipp.TagKeyword, goipp.String("ippget")))
	subReq.Subscription.Add(goipp.MakeAttribute("notify-events", goipp.TagKeyword, goipp.String("printer-state-changed")))
	subReq.Subscription.Add(goipp.MakeAttribute("notify-lease-duration", goipp.TagInteger, goipp.Integer(600)))
	subResp, err := client.doIPP(ctx, ep, identity.QuirkProfile{}, "", nil, subReq, nil, 0)
	if err != nil || goipp.Status(subResp.Code) != goipp.StatusOk {
		t.Fatalf("Create-Printer-Subscriptions failed: resp=%v err=%v", subResp, err)
	}
	subID, ok := GetInt(subResp.Subscription, "notify-subscription-id")
	if !ok || subID <= 0 {
		t.Fatalf("missing notify-subscription-id")
	}

	srv.Subscriptions().Publish("hp-smart-tank-670", Event{
		EventName:           "printer-state-changed",
		PrinterURI:          ep.URI(),
		PrinterState:        5,
		PrinterStateReasons: []string{"media-empty-error"},
	})

	getNotif := NewRequest(goipp.DefaultVersion, goipp.OpGetNotifications, 100, ep.URI())
	getNotif.Operation.Add(goipp.MakeAttribute("notify-subscription-ids", goipp.TagInteger, goipp.Integer(subID)))
	notifResp, err := client.doIPP(ctx, ep, identity.QuirkProfile{}, "", nil, getNotif, nil, 0)
	if err != nil || goipp.Status(notifResp.Code) != goipp.StatusOk {
		t.Fatalf("Get-Notifications failed: resp=%v err=%v", notifResp, err)
	}
	if len(notifResp.EventNotification) == 0 {
		t.Fatalf("expected at least 1 event notification group")
	}
	if evName, _ := GetString(notifResp.EventNotification, "notify-subscribed-event"); evName != "printer-state-changed" {
		t.Errorf("event name = %q, want printer-state-changed", evName)
	}
}

// ============================================================================
// 3. Quirk Tests: IPP 2.0->1.1, Create-Job 0x0501, HP Content-Length, TOFU
// ============================================================================

func TestClientQuirksVersionDowngradeHPNonChunkedAndTOFUHardFail(t *testing.T) {
	var (
		mu             sync.Mutex
		seenVersions   []goipp.Version
		sawChunked     bool
		sawExpect100   bool
		sawConnClose   bool
		printJobBytes  []byte
	)

	ts := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		mu.Lock()
		if len(r.TransferEncoding) > 0 && r.TransferEncoding[0] == "chunked" {
			sawChunked = true
		}
		if r.Header.Get("Expect") != "" {
			sawExpect100 = true
		}
		if strings.EqualFold(r.Header.Get("Connection"), "close") || r.Close {
			sawConnClose = true
		}
		mu.Unlock()

		req, err := DecodeMessageBounded(r.Body)
		if err != nil {
			http.Error(w, err.Error(), http.StatusBadRequest)
			return
		}
		mu.Lock()
		seenVersions = append(seenVersions, req.Version)
		mu.Unlock()

		// Simulate legacy IPP 1.1 printer rejecting 2.0 with 0x0503.
		if req.Version == goipp.MakeVersion(2, 0) && goipp.Op(req.Code) == goipp.OpGetPrinterAttributes {
			writeIPPError(w, goipp.MakeVersion(1, 1), req.RequestID, goipp.StatusErrorVersionNotSupported, "IPP 1.1 only")
			return
		}
		switch goipp.Op(req.Code) {
		case goipp.OpGetPrinterAttributes:
			resp := NewResponse(req.Version, goipp.StatusOk, req.RequestID)
			resp.Printer.Add(goipp.MakeAttribute("printer-state", goipp.TagEnum, goipp.Integer(3)))
			resp.Printer.Add(goipp.MakeAttribute("printer-state-reasons", goipp.TagKeyword, goipp.String("none")))
			resp.Printer.Add(goipp.MakeAttribute("marker-names", goipp.TagName, goipp.String("Black Ink")))
			resp.Printer.Add(goipp.MakeAttribute("marker-levels", goipp.TagInteger, goipp.Integer(75)))
			resp.Printer.Add(goipp.MakeAttribute("marker-high-levels", goipp.TagInteger, goipp.Integer(100)))
			writeIPPResponse(w, resp)
		case goipp.OpCreateJob:
			writeIPPError(w, req.Version, req.RequestID, goipp.StatusErrorOperationNotSupported, "Create-Job unsupported")
		case goipp.OpPrintJob:
			b, _ := io.ReadAll(r.Body)
			mu.Lock()
			printJobBytes = b
			mu.Unlock()
			resp := NewResponse(req.Version, goipp.StatusOk, req.RequestID)
			resp.Job.Add(goipp.MakeAttribute("job-id", goipp.TagInteger, goipp.Integer(7)))
			writeIPPResponse(w, resp)
		}
	}))
	defer ts.Close()

	ep := endpointFromTestServer(t, ts, "ipp/print")
	client := NewClient(ClientOptions{AllowLoopbackForTests: true})
	quirks := identity.QuirkProfile{
		DisableExpect100Continue:   true,
		ForceBufferedContentLength: true,
		ForceConnectionClose:       true,
	}

	// 1. Automatic IPP 2.0 -> 1.1 downgrade + marker supply parsing.
	st, err := client.GetPrinterAttributes(context.Background(), ep, quirks, "", nil)
	if err != nil {
		t.Fatalf("GetPrinterAttributes with 2.0->1.1 fallback failed: %v", err)
	}
	if st.IPPVersion != goipp.MakeVersion(1, 1) {
		t.Errorf("effective IPPVersion = %x, want 0x0101", uint16(st.IPPVersion))
	}
	if len(st.Supplies) != 1 || st.Supplies[0].Name != "Black Ink" || st.Supplies[0].Level != 75 {
		t.Errorf("supplies = %+v, want Black Ink 75", st.Supplies)
	}

	// 2. Create-Job returning 0x0501 -> ErrCreateJobUnsupported -> Print-Job fallback with buffered Content-Length (-1 len).
	_, err = client.CreateJob(context.Background(), ep, quirks, "", JobRequest{JobName: "Doc"})
	if !errors.Is(err, ErrCreateJobUnsupported) {
		t.Fatalf("CreateJob err = %v, want ErrCreateJobUnsupported", err)
	}
	payload := []byte("HP-SMART-TANK-RASTER-PAYLOAD")
	jid, err := client.PrintJob(context.Background(), ep, quirks, "", JobRequest{JobName: "Doc"}, "image/pwg-raster", bytes.NewReader(payload), -1)
	if err != nil || jid != 7 {
		t.Fatalf("PrintJob = (%d, %v), want (7, nil)", jid, err)
	}

	mu.Lock()
	if sawChunked {
		t.Errorf("sent chunked transfer despite ForceBufferedContentLength")
	}
	if sawExpect100 {
		t.Errorf("sent Expect: 100-continue header")
	}
	if !sawConnClose {
		t.Errorf("expected Connection: close when ForceConnectionClose is set")
	}
	if !bytes.Equal(printJobBytes, payload) {
		t.Errorf("Print-Job payload = %q, want %q", printJobBytes, payload)
	}
	mu.Unlock()

	// 3. IPPS TOFU SPKI pin mismatch MUST hard-fail with security.ErrCertPinMismatch (zero silent downgrade!).
	tlsServer := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		req, _ := DecodeMessageBounded(r.Body)
		resp := NewResponse(req.Version, goipp.StatusOk, req.RequestID)
		resp.Printer.Add(goipp.MakeAttribute("printer-state", goipp.TagEnum, goipp.Integer(3)))
		writeIPPResponse(w, resp)
	}))
	defer tlsServer.Close()

	tlsEP := endpointFromTestServer(t, tlsServer, "ipp/print")
	var firstSeenSPKI string
	if _, err := client.GetPrinterAttributes(context.Background(), tlsEP, identity.QuirkProfile{}, "", func(spki string) {
		firstSeenSPKI = spki
	}); err != nil {
		t.Fatalf("initial IPPS TOFU pairing failed: %v", err)
	}
	if firstSeenSPKI == "" {
		t.Fatalf("expected non-empty firstSeenSPKI")
	}
	// Matching pin succeeds.
	if _, err := client.GetPrinterAttributes(context.Background(), tlsEP, identity.QuirkProfile{}, firstSeenSPKI, nil); err != nil {
		t.Fatalf("matching IPPS TOFU pin failed: %v", err)
	}
	// Mismatched pin MUST fail with security.ErrCertPinMismatch.
	wrongPin := strings.Repeat("0", 64)
	if _, err := client.GetPrinterAttributes(context.Background(), tlsEP, identity.QuirkProfile{}, wrongPin, nil); !errors.Is(err, security.ErrCertPinMismatch) {
		t.Fatalf("mismatched TOFU pin err = %v, want security.ErrCertPinMismatch", err)
	}
}

func TestSubscriptionStoreCapAndLeaseExpiryGC(t *testing.T) {
	store := NewSubscriptionStore()
	now := time.Date(2026, 12, 17, 10, 0, 0, 0, time.UTC)
	store.now = func() time.Time { return now }

	for i := 0; i < MaxSubscriptionsPerPrinter; i++ {
		if _, err := store.Create("p1", []string{"printer-state-changed"}, 60); err != nil {
			t.Fatalf("Create #%d failed: %v", i, err)
		}
	}
	if _, err := store.Create("p1", []string{"printer-state-changed"}, 60); !errors.Is(err, ErrTooManySubscriptions) {
		t.Fatalf("65th subscription err = %v, want ErrTooManySubscriptions", err)
	}

	// Advance clock past lease expiry -> automatic GC frees all 64 slots!
	now = now.Add(61 * time.Second)
	if store.Count("p1") != 0 {
		t.Fatalf("expected 0 active subscriptions after expiry, got %d", store.Count("p1"))
	}
	if _, err := store.Create("p1", []string{"job-state-changed"}, 60); err != nil {
		t.Fatalf("Create after expiry GC failed: %v", err)
	}
}

// ============================================================================
// 4. Security Remediation Regression Tests (CSO-04, CSO-06, CSO-02, DiD #5)
// ============================================================================

func TestDecodeSanitizesBinaryAsText(t *testing.T) {
	// Malicious LAN printer returns TagOctetString (goipp.Binary) carrying raw ANSI
	// escapes, NUL, CRLF, and Unicode BiDi overrides in text-like attributes.
	ansiPayload := "\x1b[31mFAKE-ERROR\x1b[0m\r\n\x00\u202Eevil.exe\u2066"
	oversized := strings.Repeat("A", maxSanitizedTextLen+500)

	var wire bytes.Buffer
	wire.Write([]byte{0x02, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x07}) // v2.0, StatusOk, id=7
	wire.WriteByte(byte(goipp.TagOperationGroup))
	writeRawAttr(&wire, goipp.TagCharset, "attributes-charset", []byte("utf-8"))
	writeRawAttr(&wire, goipp.TagLanguage, "attributes-natural-language", []byte("en"))
	wire.WriteByte(byte(goipp.TagPrinterGroup))
	writeRawAttr(&wire, goipp.TagString, "printer-state-message", []byte(ansiPayload))
	writeRawAttr(&wire, goipp.TagString, "printer-make-and-model", []byte(oversized))
	writeRawAttr(&wire, goipp.TagString, "marker-names", []byte("\x1b[2JBlack\u202E"))
	writeRawAttr(&wire, goipp.TagString, "", []byte("Cyan\x00\r\nInk"))
	wire.WriteByte(byte(goipp.TagEnd))

	dec, err := DecodeMessageBounded(&wire)
	if err != nil {
		t.Fatalf("DecodeMessageBounded failed: %v", err)
	}

	msg, ok := GetString(dec.Printer, "printer-state-message")
	if !ok {
		t.Fatalf("missing printer-state-message")
	}
	if strings.ContainsAny(msg, "\x1b\x00\r\n\u202E\u2066") {
		t.Fatalf("CSO-04 regression: control/ANSI/bidi leaked from TagOctetString: %q", msg)
	}
	if !strings.Contains(msg, "FAKE-ERROR") || !strings.Contains(msg, "evil.exe") {
		t.Errorf("expected sanitized visible text preserved, got %q", msg)
	}

	model, ok := GetString(dec.Printer, "printer-make-and-model")
	if !ok {
		t.Fatalf("missing printer-make-and-model")
	}
	if len(model) > maxSanitizedTextLen {
		t.Errorf("oversized binary text not truncated: len=%d, want <=%d", len(model), maxSanitizedTextLen)
	}

	markers := GetStrings(dec.Printer, "marker-names")
	if len(markers) != 2 {
		t.Fatalf("marker-names len = %d, want 2 (%v)", len(markers), markers)
	}
	for i, m := range markers {
		if strings.ContainsAny(m, "\x1b\x00\r\n\u202E") {
			t.Errorf("marker-names[%d] leaked control/bidi: %q", i, m)
		}
	}
}

type sizeEnforcingJobSink struct {
	*memJobSink
	maxBytes int64
	errLarge error
}

func (s *sizeEnforcingJobSink) SubmitJobDocument(ctx context.Context, slug string, jobID int, docFormat string, body io.Reader) error {
	data, err := io.ReadAll(body)
	if err != nil {
		return err
	}
	if int64(len(data)) > s.maxBytes {
		return s.errLarge
	}
	return s.memJobSink.SubmitJobDocument(ctx, slug, jobID, docFormat, bytes.NewReader(data))
}

func TestServerDocumentLimitTriggersTooLargeNotSilentTruncation(t *testing.T) {
	const limit int64 = 1024
	errJobTooLarge := errors.New("job exceeds max document bytes")

	qp := &memQueueProvider{
		queues: map[string]*QueueInfo{
			"hp-limit": {
				Slug:          "hp-limit",
				DisplayName:   "HP Limit Test",
				State:         3,
				AcceptingJobs: true,
			},
		},
	}
	sink := &sizeEnforcingJobSink{
		memJobSink: newMemJobSink(),
		maxBytes:   limit,
		errLarge:   errJobTooLarge,
	}
	srv := NewServer(qp, sink, NewSubscriptionStore())
	srv.maxDocBytes = limit

	ts := httptest.NewServer(srv.Handler())
	defer ts.Close()

	ep := endpointFromTestServer(t, ts, "ipp/printers/hp-limit")
	client := NewClient(ClientOptions{AllowLoopbackForTests: true})
	ctx := context.Background()

	// 1. Exact limit succeeds on both Print-Job and Send-Document.
	exact := bytes.Repeat([]byte("A"), int(limit))
	if _, err := client.PrintJob(ctx, ep, identity.QuirkProfile{}, "", JobRequest{JobName: "Exact"}, "image/pwg-raster", bytes.NewReader(exact), limit); err != nil {
		t.Fatalf("Print-Job at exact limit failed: %v", err)
	}
	jid, err := client.CreateJob(ctx, ep, identity.QuirkProfile{}, "", JobRequest{JobName: "ExactSend"})
	if err != nil {
		t.Fatalf("Create-Job failed: %v", err)
	}
	if err := client.SendDocument(ctx, ep, identity.QuirkProfile{}, "", jid, "image/pwg-raster", bytes.NewReader(exact), limit); err != nil {
		t.Fatalf("Send-Document at exact limit failed: %v", err)
	}

	// 2. limit+1 (and limit+512) MUST NOT silently truncate; sink MUST observe > limit and fail!
	for _, size := range []int64{limit + 1, limit + 512} {
		over := bytes.Repeat([]byte("B"), int(size))
		if _, err := client.PrintJob(ctx, ep, identity.QuirkProfile{}, "", JobRequest{JobName: "OverPrint"}, "image/pwg-raster", bytes.NewReader(over), size); err == nil {
			t.Fatalf("CSO-06 regression: Print-Job of %d bytes (limit %d) silently truncated instead of failing!", size, limit)
		}

		jid2, err := client.CreateJob(ctx, ep, identity.QuirkProfile{}, "", JobRequest{JobName: "OverSend"})
		if err != nil {
			t.Fatalf("Create-Job for oversized Send-Document failed: %v", err)
		}
		if err := client.SendDocument(ctx, ep, identity.QuirkProfile{}, "", jid2, "image/pwg-raster", bytes.NewReader(over), size); err == nil {
			t.Fatalf("CSO-06 regression: Send-Document of %d bytes (limit %d) silently truncated instead of failing!", size, limit)
		}
	}
}

func TestServerRejectsInvalidCopies(t *testing.T) {
	qp := &memQueueProvider{
		queues: map[string]*QueueInfo{
			"hp-copies": {
				Slug:          "hp-copies",
				DisplayName:   "HP Copies Test",
				State:         3,
				AcceptingJobs: true,
			},
		},
	}
	sink := newMemJobSink()
	srv := NewServer(qp, sink, NewSubscriptionStore())
	ts := httptest.NewServer(srv.Handler())
	defer ts.Close()

	ep := endpointFromTestServer(t, ts, "ipp/printers/hp-copies")
	client := NewClient(ClientOptions{AllowLoopbackForTests: true})
	ctx := context.Background()

	sendWithCopies := func(op goipp.Op, attr *goipp.Attribute) goipp.Status {
		req := NewRequest(goipp.DefaultVersion, op, 77, ep.URI())
		req.Operation.Add(goipp.MakeAttribute("document-format", goipp.TagMimeType, goipp.String("image/pwg-raster")))
		if attr != nil {
			req.Job.Add(*attr)
		}
		var doc io.Reader
		var docLen int64
		if op == goipp.OpPrintJob {
			b := []byte("tiny")
			doc = bytes.NewReader(b)
			docLen = int64(len(b))
		}
		resp, err := client.doIPP(ctx, ep, identity.QuirkProfile{}, "", nil, req, doc, docLen)
		if err != nil {
			t.Fatalf("doIPP(%s) transport error: %v", op, err)
		}
		return goipp.Status(resp.Code)
	}

	badAttrs := []struct {
		name string
		attr goipp.Attribute
	}{
		{"zero", goipp.MakeAttribute("copies", goipp.TagInteger, goipp.Integer(0))},
		{"negative", goipp.MakeAttribute("copies", goipp.TagInteger, goipp.Integer(-5))},
		{"above_999", goipp.MakeAttribute("copies", goipp.TagInteger, goipp.Integer(MaxIPPCopies+1))},
		{"huge_int", goipp.MakeAttribute("copies", goipp.TagInteger, goipp.Integer(1<<30))},
		{"non_integer_tag", goipp.MakeAttribute("copies", goipp.TagText, goipp.String("2"))},
	}

	for _, op := range []goipp.Op{goipp.OpCreateJob, goipp.OpPrintJob, goipp.OpValidateJob} {
		for _, tc := range badAttrs {
			a := tc.attr
			if got := sendWithCopies(op, &a); got != goipp.StatusErrorAttributesOrValues {
				t.Errorf("CSO-02 regression: op=%s copies=%s status=%s, want %s", op, tc.name, got, goipp.StatusErrorAttributesOrValues)
			}
		}
		// Valid boundary values: omitted (default 1), 1, and 999.
		if got := sendWithCopies(op, nil); got != goipp.StatusOk {
			t.Errorf("op=%s omitted copies status=%s, want StatusOk", op, got)
		}
		a1 := goipp.MakeAttribute("copies", goipp.TagInteger, goipp.Integer(1))
		if got := sendWithCopies(op, &a1); got != goipp.StatusOk {
			t.Errorf("op=%s copies=1 status=%s, want StatusOk", op, got)
		}
		a999 := goipp.MakeAttribute("copies", goipp.TagInteger, goipp.Integer(MaxIPPCopies))
		if got := sendWithCopies(op, &a999); got != goipp.StatusOk {
			t.Errorf("op=%s copies=%d status=%s, want StatusOk", op, MaxIPPCopies, got)
		}
	}
}

func TestGetNotificationsDeduplicatesSubIDs(t *testing.T) {
	store := NewSubscriptionStore()
	sub1, err := store.Create("p1", []string{"printer-state-changed"}, 600)
	if err != nil {
		t.Fatalf("Create sub1: %v", err)
	}
	sub2, err := store.Create("p1", []string{"printer-state-changed"}, 600)
	if err != nil {
		t.Fatalf("Create sub2: %v", err)
	}
	for i := 0; i < 5; i++ {
		store.Publish("p1", Event{EventName: "printer-state-changed", PrinterState: 3})
	}

	// Repeat sub1.ID 1000 times — MUST return only 5 events, NOT 5000!
	repeated := make([]int, 1000)
	for i := range repeated {
		repeated[i] = sub1.ID
	}
	evs, err := store.GetNotifications("p1", repeated, nil)
	if err != nil {
		t.Fatalf("GetNotifications failed: %v", err)
	}
	if len(evs) != 5 {
		t.Fatalf("DiD #5 regression: got %d events for 1000 duplicate subIDs, want 5", len(evs))
	}

	// Interleaved duplicates across two distinct subscriptions: 5 + 5 = 10 events.
	mixed := []int{sub1.ID, sub2.ID, sub1.ID, 999999, sub2.ID, sub1.ID}
	evs2, err := store.GetNotifications("p1", mixed, nil)
	if err != nil {
		t.Fatalf("GetNotifications mixed failed: %v", err)
	}
	if len(evs2) != 10 {
		t.Fatalf("mixed dedup got %d events, want 10", len(evs2))
	}
}
