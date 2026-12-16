package mockprinter

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"image"
	"image/color"
	"io"
	"net"
	"net/http"
	"runtime"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/OpenPrinting/goipp"

	"github.com/David-BOOM/OpenPrinterDriver/internal/identity"
	"github.com/David-BOOM/OpenPrinterDriver/internal/raster"
	"github.com/David-BOOM/OpenPrinterDriver/internal/security"
)

// --- Test Helpers ---

func makeSyntheticPage(w, h int, seed byte) raster.PageCanvas {
	img := image.NewNRGBA(image.Rect(0, 0, w, h))
	for y := 0; y < h; y++ {
		for x := 0; x < w; x++ {
			c := color.NRGBA{
				R: uint8((x*7 + int(seed)*31) % 256),
				G: uint8((y*11 + int(seed)*17) % 256),
				B: uint8(((x + y) * 5) % 256),
				A: 0xFF,
			}
			img.SetNRGBA(x, y, c)
		}
	}
	return raster.PageCanvas{
		Image:     img,
		DPI:       300,
		MediaName: "na_letter_8.5x11in",
	}
}

func assertImagesEqual(t *testing.T, got, want *image.NRGBA) {
	t.Helper()
	if got == nil || want == nil {
		t.Fatalf("nil image: got=%v want=%v", got != nil, want != nil)
	}
	if got.Bounds() != want.Bounds() {
		t.Fatalf("bounds mismatch: got %v, want %v", got.Bounds(), want.Bounds())
	}
	if !bytes.Equal(got.Pix, want.Pix) {
		for y := 0; y < want.Bounds().Dy(); y++ {
			for x := 0; x < want.Bounds().Dx(); x++ {
				gc := got.NRGBAAt(x, y)
				wc := want.NRGBAAt(x, y)
				if gc != wc {
					t.Fatalf("first pixel mismatch at (%d,%d): got=%+v want=%+v", x, y, gc, wc)
				}
			}
		}
	}
}

func doIPPRequest(t *testing.T, client *http.Client, endpointURL string, req *goipp.Message, docPayload []byte) (*goipp.Message, int, error) {
	t.Helper()
	hdr, err := req.EncodeBytes()
	if err != nil {
		t.Fatalf("encode IPP request: %v", err)
	}
	full := append(hdr, docPayload...)
	httpReq, err := http.NewRequest(http.MethodPost, endpointURL, bytes.NewReader(full))
	if err != nil {
		t.Fatalf("new HTTP request: %v", err)
	}
	httpReq.Header.Set("Content-Type", goipp.ContentType)
	httpReq.Header.Set("Accept", goipp.ContentType)

	resp, err := client.Do(httpReq)
	if err != nil {
		return nil, 0, err
	}
	defer resp.Body.Close()

	body, err := io.ReadAll(resp.Body)
	if err != nil {
		return nil, resp.StatusCode, err
	}
	if resp.StatusCode != http.StatusOK {
		return nil, resp.StatusCode, nil
	}
	var ippResp goipp.Message
	if err := ippResp.DecodeBytes(body); err != nil {
		t.Fatalf("decode IPP response (status %d): %v", resp.StatusCode, err)
	}
	return &ippResp, resp.StatusCode, nil
}

func newBaseIPPReq(ver goipp.Version, op goipp.Op, reqID uint32, printerURI string) *goipp.Message {
	m := goipp.NewRequest(ver, op, reqID)
	m.Operation.Add(goipp.MakeAttribute("attributes-charset", goipp.TagCharset, goipp.String("utf-8")))
	m.Operation.Add(goipp.MakeAttribute("attributes-natural-language", goipp.TagLanguage, goipp.String("en-us")))
	m.Operation.Add(goipp.MakeAttribute("printer-uri", goipp.TagURI, goipp.String(printerURI)))
	return m
}

func findAttr(attrs goipp.Attributes, name string) (goipp.Attribute, bool) {
	for _, a := range attrs {
		if a.Name == name {
			return a, true
		}
	}
	return goipp.Attribute{}, false
}

func attrStrings(attrs goipp.Attributes, name string) []string {
	a, ok := findAttr(attrs, name)
	if !ok {
		return nil
	}
	out := make([]string, 0, len(a.Values))
	for _, v := range a.Values {
		out = append(out, v.V.String())
	}
	return out
}

func attrInt(t *testing.T, attrs goipp.Attributes, name string) int {
	t.Helper()
	a, ok := findAttr(attrs, name)
	if !ok || len(a.Values) == 0 {
		t.Fatalf("missing integer attribute %q", name)
	}
	iv, ok := a.Values[0].V.(goipp.Integer)
	if !ok {
		t.Fatalf("attribute %q has non-integer value %T", name, a.Values[0].V)
	}
	return int(iv)
}

func assertPortClosed(t *testing.T, port uint16) {
	t.Helper()
	if port == 0 {
		return
	}
	conn, err := net.DialTimeout("tcp", fmt.Sprintf("127.0.0.1:%d", port), 300*time.Millisecond)
	if err == nil {
		_ = conn.Close()
		t.Fatalf("expected loopback port %d to be closed, but TCP dial succeeded", port)
	}
}

// --- Tests ---

func TestAllPresetsBootAndObservation(t *testing.T) {
	presets := []struct {
		name        string
		profile     Profile
		wantIPP     bool
		wantIPPS    bool
		wantRAW     bool
		wantLPR     bool
		wantSNMP    bool
		wantPrimary identity.TransportKind
	}{
		{"HPSmartTank", ProfileHPSmartTank(), true, true, false, false, true, identity.TransportIPPS},
		{"AirPrintURF", ProfileAirPrintURF(), true, true, false, false, true, identity.TransportIPPS},
		{"PDFEverywhere", ProfilePDFEverywhere(), true, true, false, false, true, identity.TransportIPPS},
		{"LegacyRAW9100", ProfileLegacyRAW9100(), false, false, true, false, true, identity.TransportRAW9100},
		{"LegacyLPR515", ProfileLegacyLPR515(), false, false, false, true, true, identity.TransportLPR515},
		{"ProprietaryGDI", ProfileProprietaryGDI(), true, false, false, false, true, identity.TransportIPP},
	}

	graph := identity.NewGraph()

	for _, tc := range presets {
		t.Run(tc.name, func(t *testing.T) {
			mp, err := Start(tc.profile)
			if err != nil {
				t.Fatalf("Start(%s): %v", tc.name, err)
			}

			if (mp.IPPPort() > 0) != tc.wantIPP {
				t.Fatalf("IPPPort=%d, want enabled=%v", mp.IPPPort(), tc.wantIPP)
			}
			if (mp.IPPSPort() > 0) != tc.wantIPPS {
				t.Fatalf("IPPSPort=%d, want enabled=%v", mp.IPPSPort(), tc.wantIPPS)
			}
			if (mp.RAWPort() > 0) != tc.wantRAW {
				t.Fatalf("RAWPort=%d, want enabled=%v", mp.RAWPort(), tc.wantRAW)
			}
			if (mp.LPRPort() > 0) != tc.wantLPR {
				t.Fatalf("LPRPort=%d, want enabled=%v", mp.LPRPort(), tc.wantLPR)
			}
			if (mp.SNMPPort() > 0) != tc.wantSNMP {
				t.Fatalf("SNMPPort=%d, want enabled=%v", mp.SNMPPort(), tc.wantSNMP)
			}

			obs := mp.Observation()
			if obs.Endpoint.Transport != tc.wantPrimary {
				t.Fatalf("primary transport=%s, want %s", obs.Endpoint.Transport, tc.wantPrimary)
			}
			if obs.Endpoint.Host != "127.0.0.1" || obs.Endpoint.Port == 0 {
				t.Fatalf("invalid observation endpoint: %+v", obs.Endpoint)
			}
			if obs.Identity.UUID == "" || obs.Identity.Serial == "" {
				t.Fatalf("missing UUID/Serial in observation: %+v", obs.Identity)
			}
			if tc.wantIPPS && obs.Identity.TLSSPKISHA256 == "" {
				t.Fatalf("expected non-empty TLSSPKISHA256 for IPPS preset %s", tc.name)
			}

			// Verify Observation integrates cleanly with internal/identity Graph.
			rec, _, _, amb := graph.MergeObservation(obs)
			if amb || rec == nil {
				t.Fatalf("MergeObservation failed: rec=%v amb=%v", rec, amb)
			}

			ippPort, ippsPort, rawPort, lprPort := mp.IPPPort(), mp.IPPSPort(), mp.RAWPort(), mp.LPRPort()
			if err := mp.Close(); err != nil {
				t.Fatalf("Close: %v", err)
			}
			// Idempotent second Close.
			if err := mp.Close(); err != nil {
				t.Fatalf("second Close: %v", err)
			}
			assertPortClosed(t, ippPort)
			assertPortClosed(t, ippsPort)
			assertPortClosed(t, rawPort)
			assertPortClosed(t, lprPort)
		})
	}

	// Verify key HP Smart Tank preset invariants explicitly.
	hp := ProfileHPSmartTank()
	if hp.Capabilities.NativePDF || slices.Contains(hp.Capabilities.DocumentFormats, "application/pdf") {
		t.Fatalf("HP Smart Tank preset must NOT advertise application/pdf")
	}
	if !hp.InitialChaos.RejectChunked || !hp.InitialChaos.FailExpect100 {
		t.Fatalf("HP Smart Tank preset must default RejectChunked=true and FailExpect100=true")
	}
	if len(hp.Markers) != 4 {
		t.Fatalf("HP Smart Tank preset expected 4 CMYK ink markers, got %d", len(hp.Markers))
	}
	if !slices.Contains(hp.Capabilities.SidesSupported, "two-sided-long-edge") ||
		!slices.Contains(hp.Capabilities.SidesSupported, "two-sided-short-edge") {
		t.Fatalf("HP Smart Tank preset must support long & short duplex: %v", hp.Capabilities.SidesSupported)
	}
}

func TestIPPLifecycleAndPWGRasterDecode(t *testing.T) {
	mp, err := Start(ProfileHPSmartTank())
	if err != nil {
		t.Fatalf("Start: %v", err)
	}
	defer mp.Close()

	var seenSPKI string
	client := security.SafeHTTPClient(5*time.Second, security.TOFUTLSConfig("", func(spki string) {
		seenSPKI = spki
	}), true)

	// 1. Get-Printer-Attributes over IPPS
	gpaReq := newBaseIPPReq(goipp.DefaultVersion, goipp.OpGetPrinterAttributes, 1, mp.IPPSURI())
	gpaResp, status, err := doIPPRequest(t, client, mp.IPPSURL(), gpaReq, nil)
	if err != nil || status != http.StatusOK || goipp.Status(gpaResp.Code) != goipp.StatusOk {
		t.Fatalf("Get-Printer-Attributes failed: status=%d ipp=%v err=%v", status, goipp.Status(gpaResp.Code), err)
	}
	if seenSPKI == "" || seenSPKI != mp.SPKI() {
		t.Fatalf("TOFU SPKI mismatch: got %q, want %q", seenSPKI, mp.SPKI())
	}
	if uuids := attrStrings(gpaResp.Printer, "printer-uuid"); len(uuids) != 1 || uuids[0] != "urn:uuid:"+mp.Profile().UUID {
		t.Fatalf("unexpected printer-uuid: %v", uuids)
	}
	if levels, ok := findAttr(gpaResp.Printer, "marker-levels"); !ok || len(levels.Values) != 4 {
		t.Fatalf("expected 4 marker-levels, got ok=%v len=%d", ok, len(levels.Values))
	}

	// 2. Validate-Job rejects unsupported PDF on HP Smart Tank
	valPDF := newBaseIPPReq(goipp.DefaultVersion, goipp.OpValidateJob, 2, mp.IPPSURI())
	valPDF.Operation.Add(goipp.MakeAttribute("document-format", goipp.TagMimeType, goipp.String("application/pdf")))
	valResp, _, err := doIPPRequest(t, client, mp.IPPSURL(), valPDF, nil)
	if err != nil {
		t.Fatalf("Validate-Job PDF error: %v", err)
	}
	if goipp.Status(valResp.Code) != goipp.StatusErrorDocumentFormatNotSupported {
		t.Fatalf("expected StatusErrorDocumentFormatNotSupported for PDF on HP Smart Tank, got %s", goipp.Status(valResp.Code))
	}

	// 3. Create-Job + Send-Document with real 2-page PWG Raster payload
	page1 := makeSyntheticPage(32, 24, 1)
	page2 := makeSyntheticPage(32, 24, 2)
	var pwgBuf bytes.Buffer
	if err := raster.EncodePWG(&pwgBuf, []raster.PageCanvas{page1, page2}, raster.JobOptions{
		ColorMode: raster.ColorModeColor,
		TargetDPI: 300,
		MediaName: "Letter",
	}); err != nil {
		t.Fatalf("EncodePWG: %v", err)
	}

	cjReq := newBaseIPPReq(goipp.DefaultVersion, goipp.OpCreateJob, 3, mp.IPPSURI())
	cjReq.Operation.Add(goipp.MakeAttribute("job-name", goipp.TagName, goipp.String("Quarterly Report")))
	cjReq.Job.Add(goipp.MakeAttribute("sides", goipp.TagKeyword, goipp.String("two-sided-long-edge")))
	cjReq.Job.Add(goipp.MakeAttribute("number-up", goipp.TagInteger, goipp.Integer(1)))
	cjReq.Job.Add(goipp.MakeAttribute("copies", goipp.TagInteger, goipp.Integer(1)))
	cjReq.Job.Add(goipp.MakeAttribute("print-color-mode", goipp.TagKeyword, goipp.String("color")))

	cjResp, _, err := doIPPRequest(t, client, mp.IPPSURL(), cjReq, nil)
	if err != nil || goipp.Status(cjResp.Code) != goipp.StatusOk {
		t.Fatalf("Create-Job failed: err=%v code=%v", err, goipp.Status(cjResp.Code))
	}
	jobID := attrInt(t, cjResp.Job, "job-id")
	if jobID != 1 {
		t.Fatalf("expected job-id=1, got %d", jobID)
	}

	sdReq := newBaseIPPReq(goipp.DefaultVersion, goipp.OpSendDocument, 4, mp.IPPSURI())
	sdReq.Operation.Add(goipp.MakeAttribute("job-id", goipp.TagInteger, goipp.Integer(jobID)))
	sdReq.Operation.Add(goipp.MakeAttribute("document-format", goipp.TagMimeType, goipp.String(raster.FormatPWGRaster)))
	sdReq.Operation.Add(goipp.MakeAttribute("last-document", goipp.TagBoolean, goipp.Boolean(true)))

	sdResp, _, err := doIPPRequest(t, client, mp.IPPSURL(), sdReq, pwgBuf.Bytes())
	if err != nil || goipp.Status(sdResp.Code) != goipp.StatusOk {
		t.Fatalf("Send-Document failed: err=%v code=%v", err, goipp.Status(sdResp.Code))
	}

	// 4. Get-Job-Attributes verifies completed + 2 impressions
	gjaReq := newBaseIPPReq(goipp.DefaultVersion, goipp.OpGetJobAttributes, 5, mp.IPPSURI())
	gjaReq.Operation.Add(goipp.MakeAttribute("job-id", goipp.TagInteger, goipp.Integer(jobID)))
	gjaResp, _, err := doIPPRequest(t, client, mp.IPPSURL(), gjaReq, nil)
	if err != nil || goipp.Status(gjaResp.Code) != goipp.StatusOk {
		t.Fatalf("Get-Job-Attributes failed: err=%v code=%v", err, goipp.Status(gjaResp.Code))
	}
	if gotState := attrInt(t, gjaResp.Job, "job-state"); gotState != JobStateCompleted {
		t.Fatalf("job-state=%d, want %d (completed)", gotState, JobStateCompleted)
	}
	if gotImp := attrInt(t, gjaResp.Job, "job-impressions-completed"); gotImp != 2 {
		t.Fatalf("job-impressions-completed=%d, want 2", gotImp)
	}

	// 5. Golden pixel assertion on CapturedJob.DecodedPages
	jobs := mp.CapturedJobs()
	if len(jobs) != 1 {
		t.Fatalf("expected 1 captured job, got %d", len(jobs))
	}
	j := jobs[0]
	if j.JobID != jobID || j.JobName != "Quarterly Report" || j.DocumentFormat != raster.FormatPWGRaster {
		t.Fatalf("unexpected captured job metadata: id=%d name=%q fmt=%q", j.JobID, j.JobName, j.DocumentFormat)
	}
	if j.Transport != "ipps" || j.ChunkedRequest || j.HadExpect100 {
		t.Fatalf("unexpected transport flags: transport=%q chunked=%v expect100=%v", j.Transport, j.ChunkedRequest, j.HadExpect100)
	}
	if j.IPPAttrs["sides"] != "two-sided-long-edge" || j.IPPAttrs["number-up"] != 1 || j.IPPAttrs["copies"] != 1 {
		t.Fatalf("unexpected captured IPPAttrs: %#v", j.IPPAttrs)
	}
	if j.DecodeErr != nil || len(j.DecodedPages) != 2 {
		t.Fatalf("PWG decode failed: err=%v pages=%d", j.DecodeErr, len(j.DecodedPages))
	}
	assertImagesEqual(t, j.DecodedPages[0].Image, page1.Image)
	assertImagesEqual(t, j.DecodedPages[1].Image, page2.Image)

	// 6. Create-Job + Cancel-Job
	cj2 := newBaseIPPReq(goipp.DefaultVersion, goipp.OpCreateJob, 6, mp.IPPSURI())
	cj2.Operation.Add(goipp.MakeAttribute("job-name", goipp.TagName, goipp.String("To Cancel")))
	cj2Resp, _, err := doIPPRequest(t, client, mp.IPPSURL(), cj2, nil)
	if err != nil || goipp.Status(cj2Resp.Code) != goipp.StatusOk {
		t.Fatalf("second Create-Job failed: %v", err)
	}
	cancelID := attrInt(t, cj2Resp.Job, "job-id")

	cancelReq := newBaseIPPReq(goipp.DefaultVersion, goipp.OpCancelJob, 7, mp.IPPSURI())
	cancelReq.Operation.Add(goipp.MakeAttribute("job-id", goipp.TagInteger, goipp.Integer(cancelID)))
	cancelResp, _, err := doIPPRequest(t, client, mp.IPPSURL(), cancelReq, nil)
	if err != nil || goipp.Status(cancelResp.Code) != goipp.StatusOk {
		t.Fatalf("Cancel-Job failed: err=%v code=%v", err, goipp.Status(cancelResp.Code))
	}
	if gotState := attrInt(t, cancelResp.Job, "job-state"); gotState != JobStateCanceled {
		t.Fatalf("canceled job-state=%d, want %d", gotState, JobStateCanceled)
	}
	if !slices.Contains(mp.CanceledJobIDs(), cancelID) {
		t.Fatalf("expected CanceledJobIDs to contain %d, got %v", cancelID, mp.CanceledJobIDs())
	}

	// 7. Get-Jobs (completed returns both completed + canceled terminal jobs)
	gjReq := newBaseIPPReq(goipp.DefaultVersion, goipp.OpGetJobs, 8, mp.IPPSURI())
	gjReq.Operation.Add(goipp.MakeAttribute("which-jobs", goipp.TagKeyword, goipp.String("all")))
	gjResp, _, err := doIPPRequest(t, client, mp.IPPSURL(), gjReq, nil)
	if err != nil || goipp.Status(gjResp.Code) != goipp.StatusOk {
		t.Fatalf("Get-Jobs failed: err=%v code=%v", err, goipp.Status(gjResp.Code))
	}
	jobGroupCount := 0
	for _, g := range gjResp.Groups {
		if g.Tag == goipp.TagJobGroup {
			jobGroupCount++
		}
	}
	if jobGroupCount != 2 {
		t.Fatalf("Get-Jobs(all) expected 2 job groups, got %d", jobGroupCount)
	}

	// 8. ResetJobs clears state cleanly.
	mp.ResetJobs()
	if len(mp.CapturedJobs()) != 0 {
		t.Fatalf("expected 0 captured jobs after ResetJobs")
	}
}

func TestURFCaptureAndDecode(t *testing.T) {
	mp, err := Start(ProfileAirPrintURF())
	if err != nil {
		t.Fatalf("Start: %v", err)
	}
	defer mp.Close()

	page := makeSyntheticPage(40, 30, 7)
	var urfBuf bytes.Buffer
	if err := raster.EncodeURF(&urfBuf, []raster.PageCanvas{page}, raster.JobOptions{
		ColorMode: raster.ColorModeColor,
		TargetDPI: 300,
	}); err != nil {
		t.Fatalf("EncodeURF: %v", err)
	}

	client := security.SafeHTTPClient(5*time.Second, nil, true)
	pj := newBaseIPPReq(goipp.DefaultVersion, goipp.OpPrintJob, 1, mp.IPPURI())
	pj.Operation.Add(goipp.MakeAttribute("job-name", goipp.TagName, goipp.String("AirPrint Photo")))
	pj.Operation.Add(goipp.MakeAttribute("document-format", goipp.TagMimeType, goipp.String(raster.FormatURF)))

	resp, status, err := doIPPRequest(t, client, mp.IPPURL(), pj, urfBuf.Bytes())
	if err != nil || status != http.StatusOK || goipp.Status(resp.Code) != goipp.StatusOk {
		t.Fatalf("Print-Job URF failed: status=%d ipp=%v err=%v", status, goipp.Status(resp.Code), err)
	}

	jobs := mp.CapturedJobs()
	if len(jobs) != 1 {
		t.Fatalf("expected 1 captured job, got %d", len(jobs))
	}
	if jobs[0].DocumentFormat != raster.FormatURF || jobs[0].DecodeErr != nil || len(jobs[0].DecodedPages) != 1 {
		t.Fatalf("URF capture failed: fmt=%q err=%v pages=%d", jobs[0].DocumentFormat, jobs[0].DecodeErr, len(jobs[0].DecodedPages))
	}
	assertImagesEqual(t, jobs[0].DecodedPages[0].Image, page.Image)
}

func TestChaosScenarios(t *testing.T) {
	t.Run("RejectChunked_And_FailExpect100", func(t *testing.T) {
		mp, err := Start(ProfileHPSmartTank())
		if err != nil {
			t.Fatalf("Start: %v", err)
		}
		defer mp.Close()

		rawClient := &http.Client{Timeout: 5 * time.Second}
		payload, _ := newBaseIPPReq(goipp.DefaultVersion, goipp.OpGetPrinterAttributes, 1, mp.IPPURI()).EncodeBytes()

		// 1. Chunked request (unknown length io.Reader wrapper) -> HTTP 411
		reqChunked, _ := http.NewRequest(http.MethodPost, mp.IPPURL(), struct{ io.Reader }{bytes.NewReader(payload)})
		reqChunked.ContentLength = -1
		reqChunked.Header.Set("Content-Type", goipp.ContentType)
		resp, err := rawClient.Do(reqChunked)
		if err != nil {
			t.Fatalf("chunked request error: %v", err)
		}
		_ = resp.Body.Close()
		if resp.StatusCode != http.StatusLengthRequired {
			t.Fatalf("expected HTTP 411 for chunked request, got %d", resp.StatusCode)
		}

		// 2. Expect: 100-continue -> HTTP 417
		reqExp, _ := http.NewRequest(http.MethodPost, mp.IPPURL(), bytes.NewReader(payload))
		reqExp.Header.Set("Content-Type", goipp.ContentType)
		reqExp.Header.Set("Expect", "100-continue")
		resp, err = rawClient.Do(reqExp)
		if err != nil {
			t.Fatalf("expect-100 request error: %v", err)
		}
		_ = resp.Body.Close()
		if resp.StatusCode != http.StatusExpectationFailed {
			t.Fatalf("expected HTTP 417 for Expect: 100-continue, got %d", resp.StatusCode)
		}

		// 3. Disable both chaos flags and confirm capture tracks ChunkedRequest & HadExpect100
		mp.SetRejectChunked(false)
		mp.SetFailExpect100(false)

		pj := newBaseIPPReq(goipp.DefaultVersion, goipp.OpPrintJob, 2, mp.IPPURI())
		pj.Operation.Add(goipp.MakeAttribute("document-format", goipp.TagMimeType, goipp.String("application/octet-stream")))
		pjHdr, _ := pj.EncodeBytes()
		full := append(pjHdr, []byte("hello-chunked")...)

		reqBoth, _ := http.NewRequest(http.MethodPost, mp.IPPURL(), struct{ io.Reader }{bytes.NewReader(full)})
		reqBoth.ContentLength = -1
		reqBoth.Header.Set("Content-Type", goipp.ContentType)
		reqBoth.Header.Set("Expect", "100-continue")
		resp, err = rawClient.Do(reqBoth)
		if err != nil {
			t.Fatalf("relaxed request error: %v", err)
		}
		_ = resp.Body.Close()
		if resp.StatusCode != http.StatusOK {
			t.Fatalf("expected HTTP 200 after disabling chaos, got %d", resp.StatusCode)
		}
		jobs := mp.CapturedJobs()
		if len(jobs) != 1 || !jobs[0].ChunkedRequest || !jobs[0].HadExpect100 {
			t.Fatalf("expected ChunkedRequest=true and HadExpect100=true, got %+v", jobs)
		}
	})

	t.Run("RequireIPP11", func(t *testing.T) {
		mp, err := Start(ProfilePDFEverywhere())
		if err != nil {
			t.Fatalf("Start: %v", err)
		}
		defer mp.Close()

		mp.SetRequireIPP11(true)
		client := security.SafeHTTPClient(5*time.Second, nil, true)

		// IPP 2.0 returns 0x0503
		req20 := newBaseIPPReq(goipp.MakeVersion(2, 0), goipp.OpGetPrinterAttributes, 1, mp.IPPURI())
		resp20, _, err := doIPPRequest(t, client, mp.IPPURL(), req20, nil)
		if err != nil {
			t.Fatalf("IPP 2.0 request error: %v", err)
		}
		if goipp.Status(resp20.Code) != goipp.StatusErrorVersionNotSupported {
			t.Fatalf("expected 0x0503 version-not-supported, got %s", goipp.Status(resp20.Code))
		}

		// IPP 1.1 succeeds cleanly
		req11 := newBaseIPPReq(goipp.MakeVersion(1, 1), goipp.OpGetPrinterAttributes, 2, mp.IPPURI())
		resp11, _, err := doIPPRequest(t, client, mp.IPPURL(), req11, nil)
		if err != nil || goipp.Status(resp11.Code) != goipp.StatusOk {
			t.Fatalf("IPP 1.1 fallback failed: err=%v code=%v", err, goipp.Status(resp11.Code))
		}
	})

	t.Run("DisableCreateJob_FallbackPrintJob", func(t *testing.T) {
		mp, err := Start(ProfileHPSmartTank())
		if err != nil {
			t.Fatalf("Start: %v", err)
		}
		defer mp.Close()

		mp.SetDisableCreateJob(true)
		client := security.SafeHTTPClient(5*time.Second, nil, true)

		cj := newBaseIPPReq(goipp.DefaultVersion, goipp.OpCreateJob, 1, mp.IPPURI())
		cjResp, _, err := doIPPRequest(t, client, mp.IPPURL(), cj, nil)
		if err != nil {
			t.Fatalf("Create-Job error: %v", err)
		}
		if goipp.Status(cjResp.Code) != goipp.StatusErrorOperationNotSupported {
			t.Fatalf("expected 0x0501 operation-not-supported, got %s", goipp.Status(cjResp.Code))
		}

		pj := newBaseIPPReq(goipp.DefaultVersion, goipp.OpPrintJob, 2, mp.IPPURI())
		pj.Operation.Add(goipp.MakeAttribute("job-name", goipp.TagName, goipp.String("Fallback Job")))
		pj.Operation.Add(goipp.MakeAttribute("document-format", goipp.TagMimeType, goipp.String("application/octet-stream")))
		pjResp, _, err := doIPPRequest(t, client, mp.IPPURL(), pj, []byte("fallback-body"))
		if err != nil || goipp.Status(pjResp.Code) != goipp.StatusOk {
			t.Fatalf("Print-Job fallback failed: err=%v code=%v", err, goipp.Status(pjResp.Code))
		}
		if len(mp.CapturedJobs()) != 1 {
			t.Fatalf("expected 1 captured job from Print-Job fallback")
		}
	})

	t.Run("SleepDelay_And_ContextCancel", func(t *testing.T) {
		mp, err := Start(ProfilePDFEverywhere())
		if err != nil {
			t.Fatalf("Start: %v", err)
		}
		defer mp.Close()

		mp.SetSleepDelay(120 * time.Millisecond)
		client := security.SafeHTTPClient(5*time.Second, nil, true)

		start := time.Now()
		req := newBaseIPPReq(goipp.DefaultVersion, goipp.OpGetPrinterAttributes, 1, mp.IPPURI())
		resp, _, err := doIPPRequest(t, client, mp.IPPURL(), req, nil)
		elapsed := time.Since(start)
		if err != nil || goipp.Status(resp.Code) != goipp.StatusOk {
			t.Fatalf("sleep request failed: err=%v code=%v", err, goipp.Status(resp.Code))
		}
		if elapsed < 100*time.Millisecond {
			t.Fatalf("expected sleep delay >= 100ms, elapsed=%v", elapsed)
		}

		// Verify long sleep cancels immediately when client context cancels.
		mp.SetSleepDelay(5 * time.Second)
		ctx, cancel := context.WithTimeout(context.Background(), 60*time.Millisecond)
		defer cancel()
		hdr, _ := req.EncodeBytes()
		httpReq, _ := http.NewRequestWithContext(ctx, http.MethodPost, mp.IPPURL(), bytes.NewReader(hdr))
		httpReq.Header.Set("Content-Type", goipp.ContentType)
		t0 := time.Now()
		_, err = client.Do(httpReq)
		if err == nil {
			t.Fatalf("expected context deadline error during long sleep")
		}
		if time.Since(t0) > 1*time.Second {
			t.Fatalf("sleep did not abort promptly on context cancel: %v", time.Since(t0))
		}
	})

	t.Run("PrinterState_And_OverrideUUID", func(t *testing.T) {
		mp, err := Start(ProfileHPSmartTank())
		if err != nil {
			t.Fatalf("Start: %v", err)
		}
		defer mp.Close()

		mp.SetPrinterState(PrinterStateStopped, "media-empty-error", "door-open")
		mp.SetOverrideUUID("99999999-aaaa-4bbb-8ccc-dddddddddddd")

		client := security.SafeHTTPClient(5*time.Second, nil, true)
		req := newBaseIPPReq(goipp.DefaultVersion, goipp.OpGetPrinterAttributes, 1, mp.IPPURI())
		resp, _, err := doIPPRequest(t, client, mp.IPPURL(), req, nil)
		if err != nil || goipp.Status(resp.Code) != goipp.StatusOk {
			t.Fatalf("Get-Printer-Attributes failed: %v", err)
		}
		if st := attrInt(t, resp.Printer, "printer-state"); st != PrinterStateStopped {
			t.Fatalf("printer-state=%d, want 5", st)
		}
		reasons := attrStrings(resp.Printer, "printer-state-reasons")
		if !slices.Equal(reasons, []string{"media-empty-error", "door-open"}) {
			t.Fatalf("printer-state-reasons=%v", reasons)
		}
		if uuids := attrStrings(resp.Printer, "printer-uuid"); len(uuids) != 1 || uuids[0] != "urn:uuid:99999999-aaaa-4bbb-8ccc-dddddddddddd" {
			t.Fatalf("expected overridden printer-uuid, got %v", uuids)
		}
	})

	t.Run("MidStreamDrop_Complete_And_Abort", func(t *testing.T) {
		mp, err := Start(ProfilePDFEverywhere())
		if err != nil {
			t.Fatalf("Start: %v", err)
		}
		defer mp.Close()

		client := security.SafeHTTPClient(5*time.Second, nil, true)

		// Part A: drop_after_complete
		mp.SetMidStreamDropOnce(MidStreamDropAfterComplete)
		cj1 := newBaseIPPReq(goipp.DefaultVersion, goipp.OpCreateJob, 1, mp.IPPURI())
		cj1Resp, _, err := doIPPRequest(t, client, mp.IPPURL(), cj1, nil)
		if err != nil || goipp.Status(cj1Resp.Code) != goipp.StatusOk {
			t.Fatalf("Create-Job 1 failed: %v", err)
		}
		id1 := attrInt(t, cj1Resp.Job, "job-id")

		sd1 := newBaseIPPReq(goipp.DefaultVersion, goipp.OpSendDocument, 2, mp.IPPURI())
		sd1.Operation.Add(goipp.MakeAttribute("job-id", goipp.TagInteger, goipp.Integer(id1)))
		sd1.Operation.Add(goipp.MakeAttribute("last-document", goipp.TagBoolean, goipp.Boolean(true)))
		_, _, err = doIPPRequest(t, client, mp.IPPURL(), sd1, []byte("complete-payload"))
		if err == nil {
			t.Fatalf("expected TCP drop error on Send-Document (drop_after_complete)")
		}

		// Reconcile via Get-Job-Attributes -> completed, impressions=1
		gja1 := newBaseIPPReq(goipp.DefaultVersion, goipp.OpGetJobAttributes, 3, mp.IPPURI())
		gja1.Operation.Add(goipp.MakeAttribute("job-id", goipp.TagInteger, goipp.Integer(id1)))
		gja1Resp, _, err := doIPPRequest(t, client, mp.IPPURL(), gja1, nil)
		if err != nil || goipp.Status(gja1Resp.Code) != goipp.StatusOk {
			t.Fatalf("reconcile Get-Job-Attributes 1 failed: %v", err)
		}
		if st := attrInt(t, gja1Resp.Job, "job-state"); st != JobStateCompleted {
			t.Fatalf("reconciled job-state=%d, want completed (9)", st)
		}
		if imp := attrInt(t, gja1Resp.Job, "job-impressions-completed"); imp != 1 {
			t.Fatalf("reconciled impressions=%d, want 1", imp)
		}
		if len(mp.CapturedJobs()) != 1 {
			t.Fatalf("expected 1 captured job after drop_after_complete, got %d", len(mp.CapturedJobs()))
		}

		// Part B: drop_after_abort (one-shot, so retry succeeds!)
		mp.ResetJobs()
		mp.SetMidStreamDropOnce(MidStreamDropAfterAbort)

		cj2 := newBaseIPPReq(goipp.DefaultVersion, goipp.OpCreateJob, 4, mp.IPPURI())
		cj2Resp, _, err := doIPPRequest(t, client, mp.IPPURL(), cj2, nil)
		if err != nil || goipp.Status(cj2Resp.Code) != goipp.StatusOk {
			t.Fatalf("Create-Job 2 failed: %v", err)
		}
		id2 := attrInt(t, cj2Resp.Job, "job-id")

		sd2 := newBaseIPPReq(goipp.DefaultVersion, goipp.OpSendDocument, 5, mp.IPPURI())
		sd2.Operation.Add(goipp.MakeAttribute("job-id", goipp.TagInteger, goipp.Integer(id2)))
		sd2.Operation.Add(goipp.MakeAttribute("last-document", goipp.TagBoolean, goipp.Boolean(true)))
		_, _, err = doIPPRequest(t, client, mp.IPPURL(), sd2, bytes.Repeat([]byte("A"), 4096))
		if err == nil {
			t.Fatalf("expected TCP drop error on Send-Document (drop_after_abort)")
		}

		gja2 := newBaseIPPReq(goipp.DefaultVersion, goipp.OpGetJobAttributes, 6, mp.IPPURI())
		gja2.Operation.Add(goipp.MakeAttribute("job-id", goipp.TagInteger, goipp.Integer(id2)))
		gja2Resp, _, err := doIPPRequest(t, client, mp.IPPURL(), gja2, nil)
		if err != nil || goipp.Status(gja2Resp.Code) != goipp.StatusOk {
			t.Fatalf("reconcile Get-Job-Attributes 2 failed: %v", err)
		}
		if st := attrInt(t, gja2Resp.Job, "job-state"); st != JobStateAborted {
			t.Fatalf("reconciled job-state=%d, want aborted (8)", st)
		}
		if imp := attrInt(t, gja2Resp.Job, "job-impressions-completed"); imp != 0 {
			t.Fatalf("reconciled impressions=%d, want 0", imp)
		}
		if len(mp.CapturedJobs()) != 0 {
			t.Fatalf("expected 0 captured jobs after drop_after_abort, got %d", len(mp.CapturedJobs()))
		}

		// Clean retry succeeds because SetMidStreamDropOnce cleared automatically.
		cj3 := newBaseIPPReq(goipp.DefaultVersion, goipp.OpCreateJob, 7, mp.IPPURI())
		cj3Resp, _, err := doIPPRequest(t, client, mp.IPPURL(), cj3, nil)
		if err != nil {
			t.Fatalf("retry Create-Job failed: %v", err)
		}
		id3 := attrInt(t, cj3Resp.Job, "job-id")
		sd3 := newBaseIPPReq(goipp.DefaultVersion, goipp.OpSendDocument, 8, mp.IPPURI())
		sd3.Operation.Add(goipp.MakeAttribute("job-id", goipp.TagInteger, goipp.Integer(id3)))
		sd3.Operation.Add(goipp.MakeAttribute("last-document", goipp.TagBoolean, goipp.Boolean(true)))
		sd3Resp, _, err := doIPPRequest(t, client, mp.IPPURL(), sd3, []byte("retry-ok"))
		if err != nil || goipp.Status(sd3Resp.Code) != goipp.StatusOk {
			t.Fatalf("retry Send-Document failed: err=%v code=%v", err, goipp.Status(sd3Resp.Code))
		}
		if len(mp.CapturedJobs()) != 1 {
			t.Fatalf("expected 1 captured job after clean retry, got %d", len(mp.CapturedJobs()))
		}
	})

	t.Run("RedirectURL_SSRF_Blocked", func(t *testing.T) {
		mp, err := Start(ProfilePDFEverywhere())
		if err != nil {
			t.Fatalf("Start: %v", err)
		}
		defer mp.Close()

		mp.SetRedirectURL("http://169.254.169.254/latest/meta-data/")
		client := security.SafeHTTPClient(5*time.Second, nil, true)

		req := newBaseIPPReq(goipp.DefaultVersion, goipp.OpGetPrinterAttributes, 1, mp.IPPURI())
		_, _, err = doIPPRequest(t, client, mp.IPPURL(), req, nil)
		if !errors.Is(err, security.ErrRedirectBlocked) {
			t.Fatalf("expected ErrRedirectBlocked, got %v", err)
		}
	})

	t.Run("Offline_And_RestartOnNewPort", func(t *testing.T) {
		mp, err := Start(ProfileHPSmartTank())
		if err != nil {
			t.Fatalf("Start: %v", err)
		}
		defer mp.Close()

		oldIPP := mp.IPPPort()
		oldIPPS := mp.IPPSPort()
		oldSPKI := mp.SPKI()
		oldUUID := mp.Observation().Identity.UUID

		if err := mp.SetOffline(true); err != nil {
			t.Fatalf("SetOffline(true): %v", err)
		}
		if mp.IsOnline() {
			t.Fatalf("expected IsOnline=false when Offline")
		}
		if obs := mp.Observations(); len(obs) != 0 {
			t.Fatalf("expected 0 online Observations while offline, got %d", len(obs))
		}
		assertPortClosed(t, oldIPP)
		assertPortClosed(t, oldIPPS)

		newPrimary, err := mp.RestartOnNewPort()
		if err != nil {
			t.Fatalf("RestartOnNewPort: %v", err)
		}
		if !mp.IsOnline() || newPrimary == 0 {
			t.Fatalf("expected online printer on new port, got online=%v port=%d", mp.IsOnline(), newPrimary)
		}
		if mp.IPPPort() == oldIPP || mp.IPPSPort() == oldIPPS {
			t.Fatalf("expected new ports after restart: old=(%d,%d) new=(%d,%d)", oldIPP, oldIPPS, mp.IPPPort(), mp.IPPSPort())
		}
		if mp.SPKI() != oldSPKI || mp.Observation().Identity.UUID != oldUUID {
			t.Fatalf("identity/cert changed across RestartOnNewPort")
		}

		client := security.SafeHTTPClient(5*time.Second, security.TOFUTLSConfig(oldSPKI, nil), true)
		req := newBaseIPPReq(goipp.DefaultVersion, goipp.OpGetPrinterAttributes, 1, mp.IPPSURI())
		resp, _, err := doIPPRequest(t, client, mp.IPPSURL(), req, nil)
		if err != nil || goipp.Status(resp.Code) != goipp.StatusOk {
			t.Fatalf("request after RestartOnNewPort failed: err=%v", err)
		}
	})
}

func TestMoveToNewPortAndRotateCert(t *testing.T) {
	mp, err := Start(ProfileHPSmartTank())
	if err != nil {
		t.Fatalf("Start: %v", err)
	}
	defer mp.Close()

	origIPP := mp.IPPPort()
	origIPPS := mp.IPPSPort()
	origSPKI := mp.SPKI()
	origUUID := mp.Observation().Identity.UUID
	origSerial := mp.Observation().Identity.Serial

	pinnedClient := security.SafeHTTPClient(5*time.Second, security.TOFUTLSConfig(origSPKI, nil), true)

	// Baseline IPPS request works with pinned SPKI.
	req := newBaseIPPReq(goipp.DefaultVersion, goipp.OpGetPrinterAttributes, 1, mp.IPPSURI())
	resp, _, err := doIPPRequest(t, pinnedClient, mp.IPPSURL(), req, nil)
	if err != nil || goipp.Status(resp.Code) != goipp.StatusOk {
		t.Fatalf("baseline IPPS request failed: %v", err)
	}

	// MoveToNewPort keeps UUID, Serial, and TLS cert intact while changing ports.
	newPort, err := mp.MoveToNewPort()
	if err != nil {
		t.Fatalf("MoveToNewPort: %v", err)
	}
	if newPort != mp.IPPSPort() {
		t.Fatalf("MoveToNewPort returned %d, want IPPSPort %d", newPort, mp.IPPSPort())
	}
	if mp.IPPPort() == origIPP || mp.IPPSPort() == origIPPS {
		t.Fatalf("ports did not change: old=(%d,%d) new=(%d,%d)", origIPP, origIPPS, mp.IPPPort(), mp.IPPSPort())
	}
	assertPortClosed(t, origIPP)
	assertPortClosed(t, origIPPS)

	obs := mp.Observation()
	if obs.Identity.UUID != origUUID || obs.Identity.Serial != origSerial || obs.Identity.TLSSPKISHA256 != origSPKI {
		t.Fatalf("MoveToNewPort unexpectedly mutated printer identity or cert")
	}

	// Same pinned TOFU client succeeds on the new IPPS port!
	req2 := newBaseIPPReq(goipp.DefaultVersion, goipp.OpGetPrinterAttributes, 2, mp.IPPSURI())
	resp2, _, err := doIPPRequest(t, pinnedClient, mp.IPPSURL(), req2, nil)
	if err != nil || goipp.Status(resp2.Code) != goipp.StatusOk {
		t.Fatalf("IPPS request after MoveToNewPort failed: %v", err)
	}

	// RotateCert swaps keypair -> existing pinned client MUST hard-fail with ErrCertPinMismatch!
	newSPKI, err := mp.RotateCert()
	if err != nil {
		t.Fatalf("RotateCert: %v", err)
	}
	if newSPKI == "" || newSPKI == origSPKI {
		t.Fatalf("RotateCert did not produce a distinct SPKI: old=%q new=%q", origSPKI, newSPKI)
	}
	if mp.Observation().Identity.TLSSPKISHA256 != newSPKI {
		t.Fatalf("Observation did not reflect rotated SPKI")
	}

	_, _, err = doIPPRequest(t, pinnedClient, mp.IPPSURL(), req2, nil)
	if !errors.Is(err, security.ErrCertPinMismatch) {
		t.Fatalf("expected ErrCertPinMismatch after RotateCert, got %v", err)
	}

	// Client explicitly re-pinned to newSPKI succeeds cleanly.
	newClient := security.SafeHTTPClient(5*time.Second, security.TOFUTLSConfig(newSPKI, nil), true)
	resp3, _, err := doIPPRequest(t, newClient, mp.IPPSURL(), req2, nil)
	if err != nil || goipp.Status(resp3.Code) != goipp.StatusOk {
		t.Fatalf("re-pinned IPPS request failed: %v", err)
	}
}

func TestLegacyRAW9100(t *testing.T) {
	mp, err := Start(ProfileLegacyRAW9100())
	if err != nil {
		t.Fatalf("Start: %v", err)
	}
	defer mp.Close()

	page := makeSyntheticPage(32, 24, 3)
	var pclBuf bytes.Buffer
	if err := raster.EncodePCL5e(&pclBuf, []raster.PageCanvas{page}, raster.JobOptions{
		TargetDPI: 300,
		MediaName: "Letter",
	}); err != nil {
		t.Fatalf("EncodePCL5e: %v", err)
	}

	// Wrap with explicit @PJL JOB NAME header to verify PJL metadata extraction.
	payload := append([]byte("\x1b%-12345X@PJL JOB NAME=\"Laser Invoice\"\r\n"), pclBuf.Bytes()...)

	conn, err := net.DialTimeout("tcp", fmt.Sprintf("127.0.0.1:%d", mp.RAWPort()), 2*time.Second)
	if err != nil {
		t.Fatalf("dial RAW 9100: %v", err)
	}
	if _, err := conn.Write(payload); err != nil {
		t.Fatalf("write RAW 9100: %v", err)
	}
	if tc, ok := conn.(*net.TCPConn); ok {
		_ = tc.CloseWrite()
	}
	// Wait for server close confirming full receipt.
	_, _ = io.ReadAll(conn)
	_ = conn.Close()

	// Brief poll for capture goroutine completion.
	deadline := time.Now().Add(2 * time.Second)
	for len(mp.CapturedJobs()) == 0 && time.Now().Before(deadline) {
		time.Sleep(10 * time.Millisecond)
	}

	jobs := mp.CapturedJobs()
	if len(jobs) != 1 {
		t.Fatalf("expected 1 RAW 9100 captured job, got %d", len(jobs))
	}
	j := jobs[0]
	if j.Transport != "raw9100" || j.DocumentFormat != raster.FormatPCL5e {
		t.Fatalf("unexpected RAW capture metadata: transport=%q fmt=%q", j.Transport, j.DocumentFormat)
	}
	if j.JobName != "Laser Invoice" {
		t.Fatalf("JobName=%q, want %q", j.JobName, "Laser Invoice")
	}
	if len(j.PJLCommands) == 0 {
		t.Fatalf("expected parsed PJLCommands, got none")
	}
	if !bytes.Equal(j.RawBytes, payload) {
		t.Fatalf("RAW payload bytes mismatch: got %d bytes, want %d", len(j.RawBytes), len(payload))
	}
}

func TestLegacyLPR515(t *testing.T) {
	mp, err := Start(ProfileLegacyLPR515())
	if err != nil {
		t.Fatalf("Start: %v", err)
	}
	defer mp.Close()

	page := makeSyntheticPage(24, 16, 5)
	var pwgBuf bytes.Buffer
	if err := raster.EncodePWG(&pwgBuf, []raster.PageCanvas{page}, raster.JobOptions{
		ColorMode: raster.ColorModeColor,
		TargetDPI: 300,
	}); err != nil {
		t.Fatalf("EncodePWG: %v", err)
	}

	sendLPR := func(controlFirst bool, jobName string) {
		t.Helper()
		conn, err := net.DialTimeout("tcp", fmt.Sprintf("127.0.0.1:%d", mp.LPRPort()), 2*time.Second)
		if err != nil {
			t.Fatalf("dial LPR 515: %v", err)
		}
		defer conn.Close()
		_ = conn.SetDeadline(time.Now().Add(5 * time.Second))

		readACK := func(step string) {
			t.Helper()
			var ack [1]byte
			if _, err := io.ReadFull(conn, ack[:]); err != nil {
				t.Fatalf("LPR %s ACK read failed: %v", step, err)
			}
			if ack[0] != 0x00 {
				t.Fatalf("LPR %s expected 0x00 ACK, got 0x%02x", step, ack[0])
			}
		}

		// Receive job command
		if _, err := fmt.Fprintf(conn, "\x02lp\n"); err != nil {
			t.Fatalf("send queue cmd: %v", err)
		}
		readACK("queue")

		cf := fmt.Sprintf("Hlocalhost\nPtestuser\nJ%s\nldfA001localhost\n", jobName)
		df := pwgBuf.Bytes()

		sendCF := func() {
			_, _ = fmt.Fprintf(conn, "\x02%d cfA001localhost\n", len(cf))
			readACK("cf-header")
			_, _ = conn.Write([]byte(cf))
			_, _ = conn.Write([]byte{0x00})
			readACK("cf-body")
		}
		sendDF := func() {
			_, _ = fmt.Fprintf(conn, "\x03%d dfA001localhost\n", len(df))
			readACK("df-header")
			_, _ = conn.Write(df)
			_, _ = conn.Write([]byte{0x00})
			readACK("df-body")
		}

		if controlFirst {
			sendCF()
			sendDF()
		} else {
			sendDF()
			sendCF()
		}
	}

	sendLPR(true, "RFC1179 CF First")
	sendLPR(false, "RFC1179 DF First")

	deadline := time.Now().Add(2 * time.Second)
	for len(mp.CapturedJobs()) < 2 && time.Now().Before(deadline) {
		time.Sleep(10 * time.Millisecond)
	}

	jobs := mp.CapturedJobs()
	if len(jobs) != 2 {
		t.Fatalf("expected 2 LPR 515 captured jobs, got %d", len(jobs))
	}
	for idx, wantName := range []string{"RFC1179 CF First", "RFC1179 DF First"} {
		j := jobs[idx]
		if j.Transport != "lpr515" || j.QueueName != "lp" || j.JobName != wantName {
			t.Fatalf("job[%d] metadata mismatch: transport=%q queue=%q name=%q", idx, j.Transport, j.QueueName, j.JobName)
		}
		if j.DecodeErr != nil || len(j.DecodedPages) != 1 {
			t.Fatalf("job[%d] PWG auto-decode over LPR failed: err=%v pages=%d", idx, j.DecodeErr, len(j.DecodedPages))
		}
		assertImagesEqual(t, j.DecodedPages[0].Image, page.Image)
	}
}

func TestSNMPResponder(t *testing.T) {
	mp, err := Start(ProfileHPSmartTank())
	if err != nil {
		t.Fatalf("Start: %v", err)
	}
	defer mp.Close()

	// Exercise live status bitmask + negative Printer-MIB supply sentinel values (-2, -3).
	mp.SetPrinterState(PrinterStateStopped, "media-empty-error", "door-open")
	mp.SetMarkers([]MarkerSupply{
		{Name: "Black Ink", Type: "ink", Color: "#000000", Level: 78, HighLevel: 100, LowLevel: 10},
		{Name: "Cyan Ink", Type: "ink", Color: "#00FFFF", Level: -2, HighLevel: 100, LowLevel: 10},
		{Name: "Magenta Ink", Type: "ink", Color: "#FF00FF", Level: -3, HighLevel: 100, LowLevel: 10},
	})

	conn, err := net.DialTimeout("udp4", fmt.Sprintf("127.0.0.1:%d", mp.SNMPPort()), 2*time.Second)
	if err != nil {
		t.Fatalf("dial SNMP UDP: %v", err)
	}
	defer conn.Close()
	_ = conn.SetDeadline(time.Now().Add(2 * time.Second))

	buildSNMPReq := func(version int, pduTag byte, reqID int, oids ...[]int) []byte {
		var vbBuf []byte
		for _, oid := range oids {
			vb := append(berEncodeTLV(0x06, berEncodeOID(oid)), berEncodeTLV(0x05, nil)...)
			vbBuf = append(vbBuf, berEncodeTLV(0x30, vb)...)
		}
		var pdu []byte
		pdu = append(pdu, berEncodeTLV(0x02, berEncodeInt(reqID))...)
		pdu = append(pdu, berEncodeTLV(0x02, berEncodeInt(0))...)
		pdu = append(pdu, berEncodeTLV(0x02, berEncodeInt(0))...)
		pdu = append(pdu, berEncodeTLV(0x30, vbBuf)...)

		var msg []byte
		msg = append(msg, berEncodeTLV(0x02, berEncodeInt(version))...)
		msg = append(msg, berEncodeTLV(0x04, []byte("public"))...)
		msg = append(msg, berEncodeTLV(pduTag, pdu)...)
		return berEncodeTLV(0x30, msg)
	}

	parseVarBinds := func(pkt []byte) map[string]struct {
		tag byte
		val []byte
	} {
		t.Helper()
		tag, body, _, ok := berReadTLV(pkt)
		if !ok || tag != 0x30 {
			t.Fatalf("invalid SNMP response sequence")
		}
		_, _, rest, _ := berReadTLV(body) // version
		_, _, rest, _ = berReadTLV(rest)  // community
		pduTag, pduBody, _, ok := berReadTLV(rest)
		if !ok || pduTag != 0xA2 {
			t.Fatalf("expected GetResponse-PDU 0xA2, got 0x%02x", pduTag)
		}
		_, _, pduRest, _ := berReadTLV(pduBody) // reqID
		_, _, pduRest, _ = berReadTLV(pduRest)  // errStatus
		_, _, pduRest, _ = berReadTLV(pduRest)  // errIndex
		_, vbList, _, ok := berReadTLV(pduRest)
		if !ok {
			t.Fatalf("invalid varbind list")
		}
		out := make(map[string]struct {
			tag byte
			val []byte
		})
		for len(vbList) > 0 {
			var vb []byte
			_, vb, vbList, ok = berReadTLV(vbList)
			if !ok {
				t.Fatalf("corrupt varbind")
			}
			_, oidRaw, valRest, ok := berReadTLV(vb)
			if !ok {
				t.Fatalf("corrupt OID")
			}
			oid, ok := berDecodeOID(oidRaw)
			if !ok {
				t.Fatalf("failed decoding OID")
			}
			vTag, vBytes, _, ok := berReadTLV(valRest)
			if !ok {
				t.Fatalf("corrupt value")
			}
			out[formatOID(oid)] = struct {
				tag byte
				val []byte
			}{tag: vTag, val: vBytes}
		}
		return out
	}

	// 1. SNMPv2c multi-OID GetRequest
	reqPkt := buildSNMPReq(1, 0xA0, 42,
		[]int{1, 3, 6, 1, 2, 1, 1, 1, 0},             // sysDescr
		[]int{1, 3, 6, 1, 2, 1, 2, 2, 1, 6, 1},       // ifPhysAddress
		[]int{1, 3, 6, 1, 2, 1, 25, 3, 5, 1, 2, 1},   // hrPrinterDetectedErrorState
		[]int{1, 3, 6, 1, 2, 1, 43, 5, 1, 1, 17, 1},  // prtGeneralSerialNumber
		[]int{1, 3, 6, 1, 2, 1, 43, 11, 1, 1, 9, 1, 1}, // marker 1 level (78)
		[]int{1, 3, 6, 1, 2, 1, 43, 11, 1, 1, 9, 1, 2}, // marker 2 level (-2)
		[]int{1, 3, 6, 1, 2, 1, 43, 11, 1, 1, 9, 1, 3}, // marker 3 level (-3)
	)
	if _, err := conn.Write(reqPkt); err != nil {
		t.Fatalf("SNMP write: %v", err)
	}
	buf := make([]byte, 4096)
	n, err := conn.Read(buf)
	if err != nil {
		t.Fatalf("SNMP read: %v", err)
	}
	vbs := parseVarBinds(buf[:n])

	if got := string(vbs["1.3.6.1.2.1.1.1.0"].val); !strings.Contains(got, "HP Smart Tank") {
		t.Fatalf("sysDescr=%q", got)
	}
	if mac := vbs["1.3.6.1.2.1.2.2.1.6.1"].val; len(mac) != 6 || mac[0] != 0xa4 || mac[5] != 0x02 {
		t.Fatalf("unexpected MAC bytes: %x", mac)
	}
	if bits := vbs["1.3.6.1.2.1.25.3.5.1.2.1"].val; len(bits) != 2 || bits[0] != 0x48 {
		t.Fatalf("expected error bitmask 0x4800 (noPaper|doorOpen), got %x", bits)
	}
	if serial := string(vbs["1.3.6.1.2.1.43.5.1.1.17.1"].val); serial != "TH28A4G091" {
		t.Fatalf("serial=%q", serial)
	}
	for oidStr, want := range map[string]int{
		"1.3.6.1.2.1.43.11.1.1.9.1.1": 78,
		"1.3.6.1.2.1.43.11.1.1.9.1.2": -2,
		"1.3.6.1.2.1.43.11.1.1.9.1.3": -3,
	} {
		got, ok := berDecodeInt(vbs[oidStr].val)
		if !ok || got != want {
			t.Fatalf("OID %s: got %d (ok=%v), want %d", oidStr, got, ok, want)
		}
	}

	// 2. SNMPv2c GetNextRequest walk step
	nextReq := buildSNMPReq(1, 0xA1, 43, []int{1, 3, 6, 1, 2, 1, 43, 11, 1, 1, 6, 1})
	if _, err := conn.Write(nextReq); err != nil {
		t.Fatalf("SNMP GetNext write: %v", err)
	}
	n, err = conn.Read(buf)
	if err != nil {
		t.Fatalf("SNMP GetNext read: %v", err)
	}
	nextVBs := parseVarBinds(buf[:n])
	if got := string(nextVBs["1.3.6.1.2.1.43.11.1.1.6.1.1"].val); got != "Black Ink" {
		t.Fatalf("GetNext expected Black Ink at .1, got %#v", nextVBs)
	}
}

func TestNoGoroutineOrPortLeaks(t *testing.T) {
	// Warm up runtime and record baseline goroutines.
	runtime.GC()
	time.Sleep(25 * time.Millisecond)
	baseGoroutines := runtime.NumGoroutine()

	prof := ProfileHPSmartTank()
	prof.EnableRAW9100 = true
	prof.EnableLPR515 = true
	prof.EnableSNMP = true

	mp, err := Start(prof)
	if err != nil {
		t.Fatalf("Start: %v", err)
	}

	client := security.SafeHTTPClient(5*time.Second, security.TOFUTLSConfig(mp.SPKI(), nil), true)
	req := newBaseIPPReq(goipp.DefaultVersion, goipp.OpGetPrinterAttributes, 1, mp.IPPSURI())
	if _, _, err := doIPPRequest(t, client, mp.IPPSURL(), req, nil); err != nil {
		t.Fatalf("initial request failed: %v", err)
	}

	if _, err := mp.MoveToNewPort(); err != nil {
		t.Fatalf("MoveToNewPort: %v", err)
	}
	if _, err := mp.RotateCert(); err != nil {
		t.Fatalf("RotateCert: %v", err)
	}
	if err := mp.SetOffline(true); err != nil {
		t.Fatalf("SetOffline(true): %v", err)
	}
	if _, err := mp.RestartOnNewPort(); err != nil {
		t.Fatalf("RestartOnNewPort: %v", err)
	}

	// Close client idle transport connections before checking goroutine count.
	client.CloseIdleConnections()

	ippPort, ippsPort, rawPort, lprPort := mp.IPPPort(), mp.IPPSPort(), mp.RAWPort(), mp.LPRPort()
	if err := mp.Close(); err != nil {
		t.Fatalf("Close: %v", err)
	}

	assertPortClosed(t, ippPort)
	assertPortClosed(t, ippsPort)
	assertPortClosed(t, rawPort)
	assertPortClosed(t, lprPort)

	// Allow HTTP transport goroutines a brief moment to settle.
	deadline := time.Now().Add(2 * time.Second)
	for time.Now().Before(deadline) {
		runtime.GC()
		if runtime.NumGoroutine() <= baseGoroutines+2 {
			break
		}
		time.Sleep(25 * time.Millisecond)
	}

	afterGoroutines := runtime.NumGoroutine()
	if afterGoroutines > baseGoroutines+2 {
		t.Fatalf("possible goroutine leak: before=%d after=%d", baseGoroutines, afterGoroutines)
	}
}

func TestConcurrentRequestsAndChaosMutations(t *testing.T) {
	mp, err := Start(ProfilePDFEverywhere())
	if err != nil {
		t.Fatalf("Start: %v", err)
	}
	defer mp.Close()

	client := security.SafeHTTPClient(5*time.Second, nil, true)
	var wg sync.WaitGroup

	// 4 concurrent IPP readers/submitters
	for w := range 4 {
		wg.Add(1)
		go func(workerID int) {
			defer wg.Done()
			for i := range 10 {
				url := mp.IPPURL()
				uri := mp.IPPURI()
				req := newBaseIPPReq(goipp.DefaultVersion, goipp.OpPrintJob, uint32(workerID*100+i+1), uri)
				req.Operation.Add(goipp.MakeAttribute("job-name", goipp.TagName, goipp.String(fmt.Sprintf("w%d-j%d", workerID, i))))
				req.Operation.Add(goipp.MakeAttribute("document-format", goipp.TagMimeType, goipp.String("application/octet-stream")))
				_, _, _ = doIPPRequest(t, client, url, req, []byte("concurrent-payload"))
				_ = mp.Observation()
				_ = mp.Observations()
				_ = mp.CapturedJobs()
			}
		}(w)
	}

	// Concurrent chaos mutator
	wg.Add(1)
	go func() {
		defer wg.Done()
		for i := range 20 {
			if i%2 == 0 {
				mp.SetPrinterState(PrinterStateProcessing, "none")
			} else {
				mp.SetPrinterState(PrinterStateIdle, "marker-supply-low-warning")
			}
			_ = mp.UpdateChaos(func(c *ChaosConfig) {
				c.CloseKeepAliveEarly = (i%3 == 0)
			})
		}
		mp.SetPrinterState(PrinterStateIdle, "none")
	}()

	wg.Wait()
	if got := len(mp.CapturedJobs()); got != 40 {
		t.Fatalf("expected 40 concurrently captured jobs, got %d", got)
	}
}
