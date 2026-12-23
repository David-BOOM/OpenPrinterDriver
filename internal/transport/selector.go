package transport

import (
	"context"
	"errors"
	"fmt"
	"io"
	"strings"
	"time"

	"github.com/David-BOOM/OpenPrinterDriver/internal/identity"
	"github.com/David-BOOM/OpenPrinterDriver/internal/ipp"
	"github.com/David-BOOM/OpenPrinterDriver/internal/raster"
	"github.com/OpenPrinting/goipp"
)

// Transport and PDL negotiation sentinel errors.
var (
	// ErrUnsupportedProprietaryPrinter indicates a Tier 5 host-based printer
	// (GDI / CAPT / SPL / PCL3GUI-only) lacking IPP raster, PDF, or PCL 5e/6 support.
	ErrUnsupportedProprietaryPrinter = errors.New("transport: proprietary host-based printer without IPP/PWG/URF/PCLm/PCL5e support")
	// ErrPrinterUUIDMismatch indicates pre-flight printer-uuid did not match the
	// paired printer record (DHCP IP collision — aborted before streaming bytes).
	ErrPrinterUUIDMismatch = errors.New("transport: pre-flight printer-uuid mismatch (possible DHCP IP collision)")
	// ErrUnsupportedTransport indicates an unknown endpoint transport kind.
	ErrUnsupportedTransport = errors.New("transport: unsupported printer transport kind")
)

// NegotiateFormat selects the optimal target PDL format for a physical printer
// based on its negotiated Capabilities, QuirkProfile, and incoming document MIME type.
//
// Priority order:
//  1. Explicit quirks.PreferredFormat override
//  2. Direct application/pdf pass-through when input is PDF and caps.NativePDF is true
//  3. image/pwg-raster (Tier 1 Gold)
//  4. image/urf (Apple AirPrint — essential for 2013-2016 Canon/Epson/Samsung)
//  5. application/PCLm (Mopria — essential for budget HP lasers)
//  6. application/vnd.hp-PCL (Tier 3/4 legacy PCL 5e/5c/6 over RAW 9100 / LPR 515)
//  7. Reject Tier 5 proprietary host-based GDI printers with ErrUnsupportedProprietaryPrinter
func NegotiateFormat(caps identity.Capabilities, quirks identity.QuirkProfile, inputFormat string) (targetFormat string, passthrough bool, err error) {
	normInput := normalizePDL(inputFormat)

	if pref := normalizePDL(quirks.PreferredFormat); pref != "" {
		return pref, normInput == raster.FormatPDF && pref == raster.FormatPDF, nil
	}

	if normInput == raster.FormatPDF && caps.NativePDF {
		return raster.FormatPDF, true, nil
	}

	var hasPWG, hasURF, hasPCLm, hasPCL bool
	for _, raw := range caps.DocumentFormats {
		switch normalizePDL(raw) {
		case raster.FormatPWGRaster:
			hasPWG = true
		case raster.FormatURF:
			hasURF = true
		case raster.FormatPCLm:
			hasPCLm = true
		case raster.FormatPCL5e:
			hasPCL = true
		}
	}
	if len(caps.URFSupported) > 0 {
		hasURF = true
	}

	switch {
	case hasPWG:
		return raster.FormatPWGRaster, false, nil
	case hasURF:
		return raster.FormatURF, false, nil
	case hasPCLm:
		return raster.FormatPCLm, false, nil
	case hasPCL:
		return raster.FormatPCL5e, false, nil
	default:
		return "", false, ErrUnsupportedProprietaryPrinter
	}
}

func normalizePDL(s string) string {
	if idx := strings.IndexByte(s, ';'); idx >= 0 {
		s = s[:idx]
	}
	switch strings.ToLower(strings.TrimSpace(s)) {
	case "image/pwg-raster", "pwg", "pwg-raster":
		return raster.FormatPWGRaster
	case "image/urf", "urf", "unirast":
		return raster.FormatURF
	case "application/pclm", "pclm":
		return raster.FormatPCLm
	case "application/pdf", "pdf":
		return raster.FormatPDF
	case "application/vnd.hp-pcl", "application/vnd.hp-pclxl", "pcl", "pcl5", "pcl5e", "pcl5c", "pcl6", "pclxl":
		return raster.FormatPCL5e
	default:
		return ""
	}
}

// SendRequest bundles the target printer record, chosen endpoint, job options,
// and encoded document stream for unified dispatch across IPPS/IPP/RAW9100/LPR515.
type SendRequest struct {
	Printer           identity.PrinterRecord
	Endpoint          identity.Endpoint
	Job               ipp.JobRequest
	DocumentFormat    string
	Body              io.Reader
	ContentLength     int64 // >= 0 for exact fixed Content-Length; -1 if unknown
	WrapPJL           bool  // Optional PJL wrap for RAW 9100 when stream lacks PJL envelope
	LPRQueue          string
	LPRJobNumber      int
	SkipPreflightUUID bool
	OnFirstSeenSPKI   func(spki string)
}

// SendResult summarizes the completed transport transmission.
type SendResult struct {
	RemoteJobID    int
	UsedPrintJob   bool
	UsedIPPVersion string
	BytesSent      int64
	Transport      identity.TransportKind
}

// Sender dispatches print jobs across IPPS, IPP, RAW TCP 9100, and LPR/LPD 515
// with SSRF egress validation and IPP pre-flight UUID pinning.
type Sender struct {
	ippClient             *ipp.Client
	allowLoopbackForTests bool
	extraAllowedPorts     []uint16
	dialTimeout           time.Duration
}

// NewSender constructs a unified multi-tier transport dispatcher.
func NewSender(ippClient *ipp.Client, allowLoopbackForTests bool, extraAllowedPorts ...uint16) *Sender {
	if ippClient == nil {
		ippClient = ipp.NewClient(ipp.ClientOptions{
			AllowLoopbackForTests: allowLoopbackForTests,
			ExtraAllowedPorts:     extraAllowedPorts,
		})
	}
	return &Sender{
		ippClient:             ippClient,
		allowLoopbackForTests: allowLoopbackForTests,
		extraAllowedPorts:     append([]uint16(nil), extraAllowedPorts...),
		dialTimeout:           6 * time.Second,
	}
}

// Send transmits a print job over req.Endpoint. For IPP/IPPS endpoints, it runs a
// lightweight pre-flight printer-uuid verification before streaming a single page
// byte to guarantee confidential jobs never leak on DHCP IP collisions.
func (s *Sender) Send(ctx context.Context, req SendRequest) (*SendResult, error) {
	ep := req.Endpoint
	switch ep.Transport {
	case identity.TransportIPPS, identity.TransportIPP:
		return s.sendIPP(ctx, req)
	case identity.TransportRAW9100:
		port := ep.Port
		if port == 0 {
			port = ep.Transport.DefaultPort()
		}
		n, err := SendRAW9100(ctx, ep.Host, port, req.Body, RAW9100Options{
			WrapPJL:               req.WrapPJL,
			JobName:               req.Job.JobName,
			DialTimeout:           s.dialTimeout,
			AllowLoopbackForTests: s.allowLoopbackForTests,
			ExtraAllowedPorts:     s.extraAllowedPorts,
		})
		if err != nil {
			return nil, err
		}
		return &SendResult{BytesSent: n, Transport: identity.TransportRAW9100}, nil
	case identity.TransportLPR515:
		port := ep.Port
		if port == 0 {
			port = ep.Transport.DefaultPort()
		}
		queue := req.LPRQueue
		if queue == "" {
			queue = ep.ResourcePath
		}
		n, err := SendLPR515(ctx, ep.Host, port, req.Body, req.ContentLength, LPR515Options{
			Queue:                 queue,
			JobName:               req.Job.JobName,
			UserName:              req.Job.RequestingUserName,
			JobNumber:             req.LPRJobNumber,
			DialTimeout:           s.dialTimeout,
			AllowLoopbackForTests: s.allowLoopbackForTests,
			ExtraAllowedPorts:     s.extraAllowedPorts,
		})
		if err != nil {
			return nil, err
		}
		return &SendResult{BytesSent: n, Transport: identity.TransportLPR515}, nil
	default:
		return nil, fmt.Errorf("%w: %q", ErrUnsupportedTransport, ep.Transport)
	}
}

func (s *Sender) sendIPP(ctx context.Context, req SendRequest) (*SendResult, error) {
	quirks := req.Printer.Quirks
	usedVer := "2.0"
	if quirks.ForceIPP11 {
		usedVer = "1.1"
	}

	// Pre-flight UUID verification before streaming confidential document bytes.
	if !req.SkipPreflightUUID && req.Printer.Identity.UUID != "" {
		st, err := s.ippClient.GetPrinterAttributes(ctx, req.Endpoint, quirks, req.Printer.PinnedSPKI, req.OnFirstSeenSPKI)
		if err != nil {
			return nil, err
		}
		expectedUUID := identity.NormalizeUUID(req.Printer.Identity.UUID)
		gotUUID := identity.NormalizeUUID(st.PrinterUUID)
		if expectedUUID != "" {
			if gotUUID == "" {
				// Paired printer has a known UUID: fail closed if the endpoint
				// suddenly omits printer-uuid (unless explicit legacy IPP 1.1 quirk is set).
				if !(quirks.ForceIPP11 && st.IPPVersion == goipp.MakeVersion(1, 1)) {
					return nil, fmt.Errorf("%w: expected %s, endpoint omitted printer-uuid", ErrPrinterUUIDMismatch, expectedUUID)
				}
			} else if gotUUID != expectedUUID {
				return nil, fmt.Errorf("%w: expected %s, endpoint answered with %s", ErrPrinterUUIDMismatch, expectedUUID, gotUUID)
			}
		}
		if st.IPPVersion == goipp.MakeVersion(1, 1) {
			quirks.ForceIPP11 = true
			usedVer = "1.1"
		}
	}

	counter := &byteCountReader{r: req.Body}
	docFormat := req.DocumentFormat
	if docFormat == "" {
		docFormat = req.Job.DocumentFormat
	}

	canCreateJob := !quirks.DisableCreateJob &&
		(req.Printer.Capabilities.SupportsCreateJob == nil || *req.Printer.Capabilities.SupportsCreateJob)

	if canCreateJob {
		remoteJobID, err := s.ippClient.CreateJob(ctx, req.Endpoint, quirks, req.Printer.PinnedSPKI, req.Job)
		if err == nil {
			if err := s.ippClient.SendDocument(ctx, req.Endpoint, quirks, req.Printer.PinnedSPKI, remoteJobID, docFormat, counter, req.ContentLength); err != nil {
				return &SendResult{
					RemoteJobID:    remoteJobID,
					UsedIPPVersion: usedVer,
					BytesSent:      counter.n,
					Transport:      req.Endpoint.Transport,
				}, err
			}
			return &SendResult{
				RemoteJobID:    remoteJobID,
				UsedIPPVersion: usedVer,
				BytesSent:      counter.n,
				Transport:      req.Endpoint.Transport,
			}, nil
		}
		if !errors.Is(err, ipp.ErrCreateJobUnsupported) {
			return nil, err
		}
		// 0x0501 -> transparent fallback to single-request Print-Job.
	}

	remoteJobID, err := s.ippClient.PrintJob(ctx, req.Endpoint, quirks, req.Printer.PinnedSPKI, req.Job, docFormat, counter, req.ContentLength)
	if err != nil {
		return nil, err
	}
	return &SendResult{
		RemoteJobID:    remoteJobID,
		UsedPrintJob:   true,
		UsedIPPVersion: usedVer,
		BytesSent:      counter.n,
		Transport:      req.Endpoint.Transport,
	}, nil
}

type byteCountReader struct {
	r io.Reader
	n int64
}

func (b *byteCountReader) Read(p []byte) (int, error) {
	if b.r == nil {
		return 0, io.EOF
	}
	n, err := b.r.Read(p)
	b.n += int64(n)
	return n, err
}
