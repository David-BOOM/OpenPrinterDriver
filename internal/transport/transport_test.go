package transport

import (
	"bufio"
	"bytes"
	"context"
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

	"github.com/David-BOOM/OpenPrinterDriver/internal/identity"
	"github.com/David-BOOM/OpenPrinterDriver/internal/ipp"
	"github.com/David-BOOM/OpenPrinterDriver/internal/raster"
	"github.com/OpenPrinting/goipp"
)

func TestNegotiateFormatPriorityAndTier5GDIRejection(t *testing.T) {
	tests := []struct {
		name            string
		caps            identity.Capabilities
		quirks          identity.QuirkProfile
		inputFormat     string
		wantFormat      string
		wantPassthrough bool
		wantErr         error
	}{
		{
			name: "HP Smart Tank (PWG+URF+PCLm, no PDF) -> PWG Raster",
			caps: identity.Capabilities{
				DocumentFormats: []string{"image/pwg-raster", "image/urf", "application/PCLm", "image/jpeg"},
				NativePDF:       false,
			},
			inputFormat: "application/pdf",
			wantFormat:  raster.FormatPWGRaster,
		},
		{
			name: "AirPrint URF-only (Canon PIXMA 2014) -> URF",
			caps: identity.Capabilities{
				DocumentFormats: []string{"image/urf", "image/jpeg"},
				URFSupported:    []string{"V1.4", "SRGB24", "W8", "RS300"},
			},
			inputFormat: "image/pwg-raster",
			wantFormat:  raster.FormatURF,
		},
		{
			name: "Mopria PCLm-only (HP LaserJet M15w) -> PCLm",
			caps: identity.Capabilities{
				DocumentFormats: []string{"application/PCLm"},
			},
			inputFormat: "image/pwg-raster",
			wantFormat:  raster.FormatPCLm,
		},
		{
			name: "Native PDF printer with PDF input -> PDF passthrough",
			caps: identity.Capabilities{
				DocumentFormats: []string{"application/pdf", "image/pwg-raster"},
				NativePDF:       true,
			},
			inputFormat:     "application/pdf",
			wantFormat:      raster.FormatPDF,
			wantPassthrough: true,
		},
		{
			name: "Explicit quirk PreferredFormat overrides default",
			caps: identity.Capabilities{
				DocumentFormats: []string{"image/pwg-raster", "image/urf"},
			},
			quirks:      identity.QuirkProfile{PreferredFormat: "image/urf"},
			inputFormat: "image/pwg-raster",
			wantFormat:  raster.FormatURF,
		},
		{
			name: "Legacy RAW 9100 PCL 5e/6 -> PCL 5e",
			caps: identity.Capabilities{
				DocumentFormats: []string{"PCL6", "PCL5E"},
			},
			inputFormat: "image/pwg-raster",
			wantFormat:  raster.FormatPCL5e,
		},
		{
			name: "Tier 5 proprietary GDI / PCL3GUI-only -> ErrUnsupportedProprietaryPrinter",
			caps: identity.Capabilities{
				DocumentFormats: []string{"PCL3GUI", "CAPT", "SPL", "application/octet-stream"},
			},
			inputFormat: "image/pwg-raster",
			wantErr:     ErrUnsupportedProprietaryPrinter,
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			gotFmt, gotPass, err := NegotiateFormat(tc.caps, tc.quirks, tc.inputFormat)
			if tc.wantErr != nil {
				if !errors.Is(err, tc.wantErr) {
					t.Fatalf("err = %v, want %v", err, tc.wantErr)
				}
				return
			}
			if err != nil {
				t.Fatalf("unexpected err: %v", err)
			}
			if gotFmt != tc.wantFormat || gotPass != tc.wantPassthrough {
				t.Fatalf("got (%q, passthrough=%v), want (%q, passthrough=%v)", gotFmt, gotPass, tc.wantFormat, tc.wantPassthrough)
			}
		})
	}
}

func TestSenderPreflightUUIDCollisionAbortAndPrintJobFallback(t *testing.T) {
	var (
		mu          sync.Mutex
		servedUUID  = "aaaaaaaa-aaaa-aaaa-aaaa-aaaaaaaaaaaa"
		receivedDoc []byte
	)

	ts := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		req, err := ipp.DecodeMessageBounded(r.Body)
		if err != nil {
			http.Error(w, err.Error(), http.StatusBadRequest)
			return
		}
		mu.Lock()
		u := servedUUID
		mu.Unlock()

		switch goipp.Op(req.Code) {
		case goipp.OpGetPrinterAttributes:
			resp := ipp.NewResponse(req.Version, goipp.StatusOk, req.RequestID)
			resp.Printer.Add(goipp.MakeAttribute("printer-state", goipp.TagEnum, goipp.Integer(3)))
			resp.Printer.Add(goipp.MakeAttribute("printer-uuid", goipp.TagURI, goipp.String("urn:uuid:"+u)))
			b, _ := resp.EncodeBytes()
			w.Header().Set("Content-Type", goipp.ContentType)
			_, _ = w.Write(b)
		case goipp.OpCreateJob:
			resp := ipp.NewResponse(req.Version, goipp.StatusErrorOperationNotSupported, req.RequestID)
			b, _ := resp.EncodeBytes()
			w.Header().Set("Content-Type", goipp.ContentType)
			_, _ = w.Write(b)
		case goipp.OpPrintJob:
			body, _ := io.ReadAll(r.Body)
			mu.Lock()
			receivedDoc = body
			mu.Unlock()
			resp := ipp.NewResponse(req.Version, goipp.StatusOk, req.RequestID)
			resp.Job.Add(goipp.MakeAttribute("job-id", goipp.TagInteger, goipp.Integer(12)))
			b, _ := resp.EncodeBytes()
			w.Header().Set("Content-Type", goipp.ContentType)
			_, _ = w.Write(b)
		}
	}))
	defer ts.Close()

	parsed, _ := url.Parse(ts.URL)
	host, portStr, _ := net.SplitHostPort(parsed.Host)
	port, _ := strconv.Atoi(portStr)
	ep := identity.Endpoint{Transport: identity.TransportIPP, Host: host, Port: uint16(port), ResourcePath: "ipp/print"}

	sender := NewSender(nil, true)

	// Case 1: DHCP IP collision — printer answers with DIFFERENT UUID -> MUST abort before streaming!
	printerWrong := identity.PrinterRecord{
		Identity: identity.PrinterIdentity{UUID: "bbbbbbbb-bbbb-bbbb-bbbb-bbbbbbbbbbbb"},
	}
	payload := []byte("CONFIDENTIAL-PAYROLL")
	_, err := sender.Send(context.Background(), SendRequest{
		Printer:        printerWrong,
		Endpoint:       ep,
		DocumentFormat: raster.FormatPWGRaster,
		Body:           bytes.NewReader(payload),
		ContentLength:  int64(len(payload)),
	})
	if !errors.Is(err, ErrPrinterUUIDMismatch) {
		t.Fatalf("IP collision err = %v, want ErrPrinterUUIDMismatch", err)
	}
	mu.Lock()
	if len(receivedDoc) != 0 {
		t.Fatalf("leaked %d confidential bytes during IP collision!", len(receivedDoc))
	}
	mu.Unlock()

	// Case 2: Matching UUID + Create-Job 0x0501 -> transparent Print-Job fallback!
	printerOK := identity.PrinterRecord{
		Identity: identity.PrinterIdentity{UUID: "aaaaaaaa-aaaa-aaaa-aaaa-aaaaaaaaaaaa"},
	}
	res, err := sender.Send(context.Background(), SendRequest{
		Printer:        printerOK,
		Endpoint:       ep,
		Job:            ipp.JobRequest{JobName: "Safe Doc"},
		DocumentFormat: raster.FormatPWGRaster,
		Body:           bytes.NewReader(payload),
		ContentLength:  int64(len(payload)),
	})
	if err != nil {
		t.Fatalf("Send with matching UUID failed: %v", err)
	}
	if !res.UsedPrintJob || res.RemoteJobID != 12 {
		t.Errorf("SendResult = %+v, want UsedPrintJob=true RemoteJobID=12", res)
	}
	mu.Lock()
	if !bytes.Equal(receivedDoc, payload) {
		t.Errorf("receivedDoc = %q, want %q", receivedDoc, payload)
	}
	mu.Unlock()
}

func TestSendRAW9100LoopbackWithPJLAndHalfClose(t *testing.T) {
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen: %v", err)
	}
	defer ln.Close()
	port := uint16(ln.Addr().(*net.TCPAddr).Port)

	receivedCh := make(chan []byte, 1)
	go func() {
		conn, err := ln.Accept()
		if err != nil {
			return
		}
		defer conn.Close()
		data, _ := io.ReadAll(conn)
		_, _ = conn.Write([]byte("@PJL INFO STATUS\r\nCODE=10001\r\n"))
		receivedCh <- data
	}()

	payload := []byte("\x1bEhello-pcl5e-bytes\x0c")
	n, err := SendRAW9100(context.Background(), "127.0.0.1", port, bytes.NewReader(payload), RAW9100Options{
		WrapPJL:               true,
		JobName:               "Laser\"Test\nJob",
		AllowLoopbackForTests: true,
	})
	if err != nil {
		t.Fatalf("SendRAW9100 failed: %v", err)
	}
	if n <= int64(len(payload)) {
		t.Errorf("expected PJL-wrapped bytes > %d, got %d", len(payload), n)
	}
	got := string(<-receivedCh)
	if !strings.HasPrefix(got, raster.PJLUniversalExit+`@PJL JOB NAME="LaserTestJob"`) {
		t.Errorf("unexpected PJL header: %q", got[:min(len(got), 64)])
	}
	if !strings.Contains(got, string(payload)) || !strings.HasSuffix(got, "@PJL EOJ\r\n"+raster.PJLUniversalExit) {
		t.Errorf("missing payload or PJL EOJ trailer")
	}
}

func TestSendLPR515RFC1179ACKSequenceAndRejection(t *testing.T) {
	// Test 1: Happy-path full RFC 1179 handshake.
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen: %v", err)
	}
	defer ln.Close()
	port := uint16(ln.Addr().(*net.TCPAddr).Port)

	type lprCapture struct {
		queueCmd string
		cfHdr    string
		cfBody   string
		dfHdr    string
		dfBody   []byte
		err      error
	}
	capCh := make(chan lprCapture, 1)

	go func() {
		conn, err := ln.Accept()
		if err != nil {
			return
		}
		defer conn.Close()
		br := bufio.NewReader(conn)
		var c lprCapture

		readLine := func() (string, error) {
			return br.ReadString('\n')
		}
		sendACK := func() { _, _ = conn.Write([]byte{0x00}) }

		if c.queueCmd, c.err = readLine(); c.err != nil {
			capCh <- c
			return
		}
		sendACK()

		if c.cfHdr, c.err = readLine(); c.err != nil {
			capCh <- c
			return
		}
		sendACK()

		cfFields := strings.Fields(c.cfHdr[1:])
		cfLen, _ := strconv.Atoi(cfFields[0])
		cfBuf := make([]byte, cfLen+1)
		if _, c.err = io.ReadFull(br, cfBuf); c.err != nil {
			capCh <- c
			return
		}
		c.cfBody = string(cfBuf[:cfLen])
		sendACK()

		if c.dfHdr, c.err = readLine(); c.err != nil {
			capCh <- c
			return
		}
		sendACK()

		dfFields := strings.Fields(c.dfHdr[1:])
		dfLen, _ := strconv.Atoi(dfFields[0])
		dfBuf := make([]byte, dfLen+1)
		if _, c.err = io.ReadFull(br, dfBuf); c.err != nil {
			capCh <- c
			return
		}
		c.dfBody = dfBuf[:dfLen]
		sendACK()
		capCh <- c
	}()

	payload := []byte("PCL5E-LPR-DATA-0123456789")
	written, err := SendLPR515(context.Background(), "127.0.0.1", port, bytes.NewReader(payload), int64(len(payload)), LPR515Options{
		Queue:                 "BINARY_P1",
		JobName:               "Quarterly Report",
		UserName:              "david",
		HostName:              "workstation",
		JobNumber:             42,
		AllowLoopbackForTests: true,
	})
	if err != nil {
		t.Fatalf("SendLPR515 failed: %v", err)
	}
	if written != int64(len(payload)) {
		t.Errorf("written = %d, want %d", written, len(payload))
	}

	c := <-capCh
	if c.err != nil {
		t.Fatalf("mock LPD read error: %v", c.err)
	}
	if c.queueCmd != "\x02BINARY_P1\n" {
		t.Errorf("queueCmd = %q, want \\x02BINARY_P1\\n", c.queueCmd)
	}
	if !strings.HasPrefix(c.cfHdr, "\x02") || !strings.Contains(c.cfHdr, "cfA042workstation") {
		t.Errorf("unexpected cfHdr: %q", c.cfHdr)
	}
	if !strings.Contains(c.cfBody, "ldfA042workstation\n") || !strings.Contains(c.cfBody, "NQuarterly Report\n") {
		t.Errorf("unexpected cfBody: %q", c.cfBody)
	}
	if !strings.HasPrefix(c.dfHdr, "\x0325 dfA042workstation\n") {
		t.Errorf("unexpected dfHdr: %q", c.dfHdr)
	}
	if !bytes.Equal(c.dfBody, payload) {
		t.Errorf("dfBody = %q, want %q", c.dfBody, payload)
	}

	// Test 2: Non-zero ACK byte returns ErrLPRRejected.
	ln2, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen2: %v", err)
	}
	defer ln2.Close()
	port2 := uint16(ln2.Addr().(*net.TCPAddr).Port)
	go func() {
		conn, err := ln2.Accept()
		if err != nil {
			return
		}
		defer conn.Close()
		br := bufio.NewReader(conn)
		_, _ = br.ReadString('\n')
		_, _ = conn.Write([]byte{0x01}) // Reject queue!
	}()

	_, err = SendLPR515(context.Background(), "127.0.0.1", port2, bytes.NewReader(payload), int64(len(payload)), LPR515Options{
		AllowLoopbackForTests: true,
	})
	if !errors.Is(err, ErrLPRRejected) {
		t.Fatalf("non-zero LPR ACK err = %v, want ErrLPRRejected", err)
	}
}

func TestSenderPreflightOmittedUUIDFailsClosed(t *testing.T) {
	var (
		mu          sync.Mutex
		forceIPP11  bool
		receivedDoc []byte
	)

	ts := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		req, err := ipp.DecodeMessageBounded(r.Body)
		if err != nil {
			http.Error(w, err.Error(), http.StatusBadRequest)
			return
		}
		mu.Lock()
		legacy := forceIPP11
		mu.Unlock()

		if legacy && req.Version == goipp.MakeVersion(2, 0) {
			resp := ipp.NewResponse(goipp.MakeVersion(1, 1), goipp.StatusErrorVersionNotSupported, req.RequestID)
			b, _ := resp.EncodeBytes()
			w.Header().Set("Content-Type", goipp.ContentType)
			_, _ = w.Write(b)
			return
		}

		switch goipp.Op(req.Code) {
		case goipp.OpGetPrinterAttributes:
			// Deliberately OMIT printer-uuid!
			resp := ipp.NewResponse(req.Version, goipp.StatusOk, req.RequestID)
			resp.Printer.Add(goipp.MakeAttribute("printer-state", goipp.TagEnum, goipp.Integer(3)))
			b, _ := resp.EncodeBytes()
			w.Header().Set("Content-Type", goipp.ContentType)
			_, _ = w.Write(b)
		case goipp.OpCreateJob:
			resp := ipp.NewResponse(req.Version, goipp.StatusErrorOperationNotSupported, req.RequestID)
			b, _ := resp.EncodeBytes()
			w.Header().Set("Content-Type", goipp.ContentType)
			_, _ = w.Write(b)
		case goipp.OpPrintJob:
			body, _ := io.ReadAll(r.Body)
			mu.Lock()
			receivedDoc = body
			mu.Unlock()
			resp := ipp.NewResponse(req.Version, goipp.StatusOk, req.RequestID)
			resp.Job.Add(goipp.MakeAttribute("job-id", goipp.TagInteger, goipp.Integer(21)))
			b, _ := resp.EncodeBytes()
			w.Header().Set("Content-Type", goipp.ContentType)
			_, _ = w.Write(b)
		}
	}))
	defer ts.Close()

	parsed, _ := url.Parse(ts.URL)
	host, portStr, _ := net.SplitHostPort(parsed.Host)
	port, _ := strconv.Atoi(portStr)
	ep := identity.Endpoint{Transport: identity.TransportIPP, Host: host, Port: uint16(port), ResourcePath: "ipp/print"}
	sender := NewSender(nil, true)
	payload := []byte("CONFIDENTIAL-TAX-RETURN")

	// 1. Paired printer has known UUID; remote IPP 2.0 omits printer-uuid -> MUST fail closed!
	rec := identity.PrinterRecord{
		Identity: identity.PrinterIdentity{UUID: "aaaaaaaa-aaaa-aaaa-aaaa-aaaaaaaaaaaa"},
	}
	if _, err := sender.Send(context.Background(), SendRequest{
		Printer:        rec,
		Endpoint:       ep,
		DocumentFormat: raster.FormatPWGRaster,
		Body:           bytes.NewReader(payload),
		ContentLength:  int64(len(payload)),
	}); !errors.Is(err, ErrPrinterUUIDMismatch) {
		t.Fatalf("DiD #9 regression (IPP 2.0 omitted UUID): err = %v, want ErrPrinterUUIDMismatch", err)
	}
	mu.Lock()
	if len(receivedDoc) != 0 {
		t.Fatalf("leaked %d bytes when IPP 2.0 endpoint omitted printer-uuid!", len(receivedDoc))
	}
	// 2. Spoofed IPP 1.1 downgrade + omitted printer-uuid on non-legacy printer -> MUST ALSO fail closed!
	forceIPP11 = true
	mu.Unlock()

	if _, err := sender.Send(context.Background(), SendRequest{
		Printer:        rec,
		Endpoint:       ep,
		DocumentFormat: raster.FormatPWGRaster,
		Body:           bytes.NewReader(payload),
		ContentLength:  int64(len(payload)),
	}); !errors.Is(err, ErrPrinterUUIDMismatch) {
		t.Fatalf("DiD #9 regression (downgraded IPP 1.1 omitted UUID): err = %v, want ErrPrinterUUIDMismatch", err)
	}
	mu.Lock()
	if len(receivedDoc) != 0 {
		t.Fatalf("leaked %d bytes on spoofed IPP 1.1 downgrade omitting printer-uuid!", len(receivedDoc))
	}
	mu.Unlock()

	// 3. Explicit legacy IPP 1.1 quirk (ForceIPP11=true) remains compatible when printer omits printer-uuid.
	recLegacy := identity.PrinterRecord{
		Identity: identity.PrinterIdentity{UUID: "aaaaaaaa-aaaa-aaaa-aaaa-aaaaaaaaaaaa"},
		Quirks:   identity.QuirkProfile{ForceIPP11: true},
	}
	res, err := sender.Send(context.Background(), SendRequest{
		Printer:        recLegacy,
		Endpoint:       ep,
		DocumentFormat: raster.FormatPWGRaster,
		Body:           bytes.NewReader(payload),
		ContentLength:  int64(len(payload)),
	})
	if err != nil {
		t.Fatalf("explicit ForceIPP11 legacy printer failed: %v", err)
	}
	if res.RemoteJobID != 21 || res.UsedIPPVersion != "1.1" {
		t.Errorf("legacy SendResult = %+v, want RemoteJobID=21 UsedIPPVersion=1.1", res)
	}
}
