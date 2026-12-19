package webui

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"mime"
	"net"
	"net/http"
	"net/netip"
	"path/filepath"
	"strconv"
	"strings"
	"time"

	"github.com/David-BOOM/OpenPrinterDriver/internal/identity"
	"github.com/David-BOOM/OpenPrinterDriver/internal/raster"
	"github.com/David-BOOM/OpenPrinterDriver/internal/security"
)

const (
	// maxTrailingFieldsFileBuffer bounds in-memory buffering ONLY if an API caller
	// sends the file part before small metadata form fields (zero plaintext disk spill).
	maxTrailingFieldsFileBuffer = 16 << 20
	maxMultipartOverhead        = 1 << 20
	maxFormFieldBytes           = 4096
)

func (s *Server) handleHealth(w http.ResponseWriter, r *http.Request) {
	status := s.backend.DaemonStatus(r.Context())
	if status.Status == "" {
		status.Status = "ok"
	}
	if status.UIPort == 0 {
		status.UIPort = s.Port()
	}
	if status.IPPPort == 0 {
		status.IPPPort = DefaultIPPPort
	}
	status.SSEClients = s.events.ClientCount()
	if status.UptimeSeconds == 0 {
		status.UptimeSeconds = int64(time.Since(s.started).Seconds())
	}
	status.CheckedAt = time.Now().UTC()
	writeJSON(w, http.StatusOK, status)
}

func (s *Server) handleIssueRedeemURL(w http.ResponseWriter, r *http.Request) {
	u, err := s.RedeemURL()
	if err != nil {
		writeAPIError(w, NewAPIError(http.StatusInternalServerError, "redeem_issue_failed",
			"Could not generate a one-time browser sign-in URL.",
			"Local cryptographic random generation failed.",
			"Retry running 'openprinterd run --open-ui'."))
		return
	}
	writeJSON(w, http.StatusOK, map[string]string{"url": u})
}

func (s *Server) handleListPrinters(w http.ResponseWriter, r *http.Request) {
	printers, err := s.backend.ListPrinters(r.Context())
	if err != nil {
		writeAPIError(w, mapBackendError(err))
		return
	}
	out := make([]PrinterView, len(printers))
	for i, p := range printers {
		out[i] = sanitizePrinterView(p)
	}
	writeJSON(w, http.StatusOK, map[string]any{"printers": out})
}

func (s *Server) handleDiscoverPrinters(w http.ResponseWriter, r *http.Request) {
	// Drain optional small empty body with strict size cap.
	if r.Body != nil {
		r.Body = http.MaxBytesReader(w, r.Body, 4096)
		_, _ = io.Copy(io.Discard, r.Body)
	}

	res, err := s.backend.DiscoverPrinters(r.Context())
	if err != nil {
		writeAPIError(w, mapBackendError(err))
		return
	}
	if res == nil {
		res = &DiscoverResponse{}
	}
	clean := make([]DiscoveredPrinter, len(res.Candidates))
	for i, c := range res.Candidates {
		clean[i] = sanitizeDiscovered(c)
	}
	res.Candidates = clean
	if res.ScannedAt.IsZero() {
		res.ScannedAt = time.Now().UTC()
	}
	writeJSON(w, http.StatusOK, res)
}

func (s *Server) handleProbePrinter(w http.ResponseWriter, r *http.Request) {
	var req ProbePrinterRequest
	if apiErr := decodeStrictJSON(w, r, &req, false); apiErr != nil {
		writeAPIError(w, apiErr)
		return
	}

	rawHost := strings.TrimSpace(req.Host)
	if rawHost == "" {
		writeAPIError(w, NewAPIError(http.StatusBadRequest, "missing_host",
			"Printer IP address is required.",
			"The host field was empty.",
			"Enter a local network IPv4 or IPv6 address (for example, 192.168.1.50)."))
		return
	}

	// Support user typing "192.168.1.50:631" when Port is omitted.
	if req.Port == 0 {
		if h, pStr, err := net.SplitHostPort(rawHost); err == nil {
			p, perr := strconv.Atoi(pStr)
			if perr != nil || p < 1 || p > 65535 {
				writeAPIError(w, NewAPIError(http.StatusBadRequest, "invalid_port",
					"Printer port number is invalid.",
					"Port must be a number between 1 and 65535.",
					"Use standard printing ports such as 631 (IPP), 443 (IPPS), or 9100 (RAW)."))
				return
			}
			rawHost = h
			req.Port = uint16(p)
		}
	}

	addr, err := netip.ParseAddr(strings.Trim(rawHost, "[]"))
	if err != nil {
		writeAPIError(w, NewAPIError(http.StatusBadRequest, "invalid_ip",
			"Enter a valid printer IP address.",
			"Manual probe accepts literal LAN IP addresses only (no hostnames or URLs).",
			"Check the printer's network settings page for its IPv4 address (e.g. 192.168.1.87)."))
		return
	}

	transport := strings.ToLower(strings.TrimSpace(req.Transport))
	if req.Port == 0 {
		switch identity.TransportKind(transport) {
		case identity.TransportIPPS:
			req.Port = 443
		case identity.TransportRAW9100:
			req.Port = 9100
		case identity.TransportLPR515:
			req.Port = 515
		default:
			req.Port = 631
		}
	}

	// Mandatory S5 SSRF validation BEFORE any network probe is attempted.
	if err := security.ValidatePrinterAddr(addr, req.Port, s.cfg.AllowLoopbackProbeForTests); err != nil {
		writeAPIError(w, mapBackendError(err))
		return
	}
	req.Host = addr.WithZone("").Unmap().String()

	if req.Transport != "" {
		switch identity.TransportKind(transport) {
		case identity.TransportIPPS, identity.TransportIPP, identity.TransportRAW9100, identity.TransportLPR515:
			req.Transport = transport
		default:
			writeAPIError(w, NewAPIError(http.StatusBadRequest, "invalid_transport",
				"Unsupported printer transport protocol.",
				"Transport must be one of ipps, ipp, raw9100, or lpr515.",
				"Leave transport empty to auto-detect IPPS/IPP/RAW."))
			return
		}
	}

	if strings.TrimSpace(req.ResourcePath) != "" {
		rp, err := security.ValidateResourcePath(req.ResourcePath)
		if err != nil {
			writeAPIError(w, NewAPIError(http.StatusBadRequest, "invalid_resource_path",
				"Invalid IPP resource path.",
				"Resource paths may only contain safe URL path segments without '..' or control characters.",
				"Use a standard path like /ipp/print or leave it blank."))
			return
		}
		req.ResourcePath = rp
	}

	candidate, err := s.backend.ProbePrinter(r.Context(), req)
	if err != nil {
		writeAPIError(w, mapBackendError(err))
		return
	}
	if candidate == nil {
		writeAPIError(w, NewAPIError(http.StatusNotFound, "probe_no_printer",
			fmt.Sprintf("No printer responded on %s:%d.", req.Host, req.Port),
			"The target IP did not answer IPP/IPPS or RAW 9100 probes.",
			"Verify the printer is powered on, connected to the same Wi-Fi/LAN, and reachable on port 631, 443, or 9100."))
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"candidate": sanitizeDiscovered(*candidate)})
}

func (s *Server) handlePairPrinter(w http.ResponseWriter, r *http.Request) {
	var req AddPrinterRequest
	if apiErr := decodeStrictJSON(w, r, &req, false); apiErr != nil {
		writeAPIError(w, apiErr)
		return
	}

	req.DisplayName = strings.TrimSpace(security.StripControlAndBidi(req.DisplayName, 120))
	if req.DisplayName == "" {
		req.DisplayName = strings.TrimSpace(security.StripControlAndBidi(req.Identity.MakeAndModel, 120))
	}
	if req.DisplayName == "" {
		writeAPIError(w, NewAPIError(http.StatusBadRequest, "missing_display_name",
			"A printer name is required to pair this device.",
			"Both display_name and make_and_model were empty.",
			"Provide a human-readable printer name and try again."))
		return
	}

	if len(req.Endpoints) == 0 {
		writeAPIError(w, NewAPIError(http.StatusBadRequest, "missing_endpoints",
			"At least one printer network endpoint is required.",
			"No IPP, IPPS, RAW 9100, or LPR endpoint was supplied.",
			"Scan for the printer or probe its IP address first."))
		return
	}

	if req.Slug != "" {
		if err := security.ValidatePrinterSlug(req.Slug); err != nil {
			writeAPIError(w, NewAPIError(http.StatusBadRequest, "invalid_slug",
				"Invalid printer identifier slug.",
				"Slugs must be 1..48 lowercase letters, digits, hyphens, or underscores starting with a letter or digit.",
				"Leave the slug blank to generate a safe identifier automatically."))
			return
		}
	} else {
		slugID := req.Identity
		if strings.TrimSpace(slugID.MakeAndModel) == "" {
			slugID.MakeAndModel = req.DisplayName
		}
		req.Slug = identity.GenerateSlug(slugID, req.Endpoints[0])
		if err := security.ValidatePrinterSlug(req.Slug); err != nil {
			writeAPIError(w, NewAPIError(http.StatusBadRequest, "invalid_slug",
				"Could not derive a safe printer identifier slug.",
				"The printer name did not produce a valid identifier.",
				"Enter an alphanumeric display name and retry."))
			return
		}
	}

	validatedEndpoints := make([]identity.Endpoint, 0, len(req.Endpoints))
	for _, ep := range req.Endpoints {
		ep.Host = strings.TrimSpace(strings.Trim(ep.Host, "[]"))
		if ep.Host == "" {
			writeAPIError(w, NewAPIError(http.StatusBadRequest, "invalid_endpoint",
				"Printer endpoint host is empty.",
				"Every endpoint must specify a valid LAN IP address.",
				"Rescan or probe the printer before pairing."))
			return
		}
		if ep.Port == 0 {
			ep.Port = ep.Transport.DefaultPort()
		}
		addr, err := netip.ParseAddr(ep.Host)
		if err != nil {
			writeAPIError(w, NewAPIError(http.StatusBadRequest, "invalid_endpoint_host",
				"Printer endpoint must use a valid LAN IP address.",
				"Literal IPv4 or IPv6 LAN addresses are required for SSRF-safe pairing.",
				"Use the discovered IP address or manual IP probe."))
			return
		}
		if err := security.ValidatePrinterAddr(addr, ep.Port, s.cfg.AllowLoopbackProbeForTests); err != nil {
			writeAPIError(w, mapBackendError(err))
			return
		}
		ep.Host = addr.WithZone("").Unmap().String()
		if strings.TrimSpace(ep.ResourcePath) != "" {
			rp, err := security.ValidateResourcePath(ep.ResourcePath)
			if err != nil {
				writeAPIError(w, NewAPIError(http.StatusBadRequest, "invalid_resource_path",
					"Printer endpoint contains an invalid IPP resource path.",
					"Disallowed path characters or traversal sequence detected.",
					"Rescan the printer or use /ipp/print."))
				return
			}
			ep.ResourcePath = rp
		}
		validatedEndpoints = append(validatedEndpoints, ep)
	}
	req.Endpoints = validatedEndpoints

	if req.AcceptSPKI != "" {
		norm := security.NormalizeSPKIPin(req.AcceptSPKI)
		if !isValidSHA256Hex(norm) {
			writeAPIError(w, NewAPIError(http.StatusBadRequest, "invalid_spki",
				"Invalid TLS certificate SPKI fingerprint format.",
				"Expected a 64-character SHA-256 hexadecimal digest.",
				"Rescan the printer to obtain its current certificate fingerprint."))
			return
		}
		req.AcceptSPKI = norm
	}

	if req.OSQueueName != "" {
		if err := security.ValidateQueueName(req.OSQueueName); err != nil {
			writeAPIError(w, NewAPIError(http.StatusBadRequest, "invalid_queue_name",
				"Invalid OS print queue name.",
				"Queue names must be 1..64 ASCII letters, digits, spaces, underscores, dots, or hyphens without leading '-' or '..'.",
				"Choose a simpler display name for the OS print queue."))
			return
		}
	}

	printer, err := s.backend.PairPrinter(r.Context(), req)
	if err != nil {
		writeAPIError(w, mapBackendError(err))
		return
	}
	clean := sanitizePrinterView(*printer)
	s.events.Publish(Event{Type: EventPrinter, Timestamp: time.Now().UTC(), Data: clean})
	s.events.PublishToast("success", "Printer paired", fmt.Sprintf("%s is ready to print.", clean.DisplayName))
	writeJSON(w, http.StatusCreated, map[string]any{"printer": clean})
}

func (s *Server) handleUnpairPrinter(w http.ResponseWriter, r *http.Request) {
	id, apiErr := extractPrinterSlug(r)
	if apiErr != nil {
		writeAPIError(w, apiErr)
		return
	}
	if err := s.backend.UnpairPrinter(r.Context(), id); err != nil {
		writeAPIError(w, mapBackendError(err))
		return
	}
	s.events.Publish(Event{
		Type:      EventPrinter,
		Timestamp: time.Now().UTC(),
		Data:      map[string]any{"id": id, "deleted": true},
	})
	s.events.PublishToast("info", "Printer unpaired", fmt.Sprintf("Removed %s from OpenPrinterDriver.", id))
	writeJSON(w, http.StatusOK, map[string]any{"deleted": true, "id": id})
}

func (s *Server) handleUpdateQuirks(w http.ResponseWriter, r *http.Request) {
	id, apiErr := extractPrinterSlug(r)
	if apiErr != nil {
		writeAPIError(w, apiErr)
		return
	}
	var req UpdateQuirksRequest
	if apiErr := decodeStrictJSON(w, r, &req, false); apiErr != nil {
		writeAPIError(w, apiErr)
		return
	}

	if req.WakeRetryDelayMS != nil && (*req.WakeRetryDelayMS < 0 || *req.WakeRetryDelayMS > 30000) {
		writeAPIError(w, NewAPIError(http.StatusBadRequest, "invalid_wake_delay",
			"Wake retry delay is out of range.",
			"wake_retry_delay_ms must be between 0 and 30000 milliseconds.",
			"Set a delay such as 2000 ms (or 0 to use defaults)."))
		return
	}

	if req.SheetBackOverride != nil {
		v := strings.ToLower(strings.TrimSpace(*req.SheetBackOverride))
		switch v {
		case "", "normal", "flipped", "rotated", "manual-tumble":
			req.SheetBackOverride = &v
		default:
			writeAPIError(w, NewAPIError(http.StatusBadRequest, "invalid_sheet_back",
				"Invalid duplex sheet-back override.",
				"Allowed values are empty (auto), normal, flipped, rotated, or manual-tumble.",
				"Select one of the standard duplex orientation modes."))
			return
		}
	}

	if req.PreferredFormat != nil {
		v := strings.TrimSpace(*req.PreferredFormat)
		switch v {
		case "", raster.FormatPWGRaster, raster.FormatURF, raster.FormatPCLm, raster.FormatPDF, raster.FormatPCL5e:
			req.PreferredFormat = &v
		default:
			writeAPIError(w, NewAPIError(http.StatusBadRequest, "invalid_preferred_format",
				"Unsupported preferred print format override.",
				"Allowed values are empty (auto), image/pwg-raster, image/urf, application/PCLm, application/pdf, or application/vnd.hp-PCL.",
				"Choose Auto or a supported driverless print format."))
			return
		}
	}

	printer, err := s.backend.UpdateQuirks(r.Context(), id, req)
	if err != nil {
		writeAPIError(w, mapBackendError(err))
		return
	}
	clean := sanitizePrinterView(*printer)
	s.events.Publish(Event{Type: EventPrinter, Timestamp: time.Now().UTC(), Data: clean})
	s.events.PublishToast("success", "Calibration saved", fmt.Sprintf("Updated firmware quirks for %s.", clean.DisplayName))
	writeJSON(w, http.StatusOK, map[string]any{"printer": clean})
}

func (s *Server) handleRetrustPrinter(w http.ResponseWriter, r *http.Request) {
	id, apiErr := extractPrinterSlug(r)
	if apiErr != nil {
		writeAPIError(w, apiErr)
		return
	}
	var req RetrustRequest
	if apiErr := decodeStrictJSON(w, r, &req, false); apiErr != nil {
		writeAPIError(w, apiErr)
		return
	}
	if !req.Confirm {
		writeAPIError(w, NewAPIError(http.StatusBadRequest, "retrust_not_confirmed",
			"Explicit confirmation is required to trust a new IPPS certificate.",
			"confirm must be set to true after verifying the new SPKI fingerprint.",
			"Inspect the new fingerprint in the security dialog and click Re-Trust & Resume."))
		return
	}
	req.NewSPKI = security.NormalizeSPKIPin(req.NewSPKI)
	if !isValidSHA256Hex(req.NewSPKI) {
		writeAPIError(w, NewAPIError(http.StatusBadRequest, "invalid_spki",
			"Invalid new SPKI SHA-256 fingerprint.",
			"Expected a 64-character hexadecimal SHA-256 digest.",
			"Refresh the certificate dialog to load the printer's presented fingerprint."))
		return
	}
	if req.ExpectedOldSPKI != "" {
		req.ExpectedOldSPKI = security.NormalizeSPKIPin(req.ExpectedOldSPKI)
		if !isValidSHA256Hex(req.ExpectedOldSPKI) {
			writeAPIError(w, NewAPIError(http.StatusBadRequest, "invalid_old_spki",
				"Invalid expected previous SPKI SHA-256 fingerprint.",
				"Expected a 64-character hexadecimal SHA-256 digest.",
				"Refresh the page and retry re-trust."))
			return
		}
	}

	printer, err := s.backend.RetrustPrinter(r.Context(), id, req)
	if err != nil {
		writeAPIError(w, mapBackendError(err))
		return
	}
	clean := sanitizePrinterView(*printer)
	s.events.Publish(Event{Type: EventPrinter, Timestamp: time.Now().UTC(), Data: clean})
	s.events.Publish(Event{
		Type:      EventHealth,
		Timestamp: time.Now().UTC(),
		Data:      map[string]any{"printer_id": clean.ID, "health": clean.Health},
	})
	s.events.PublishToast("success", "Certificate trusted", fmt.Sprintf("Updated IPPS pin for %s and resumed printing.", clean.DisplayName))
	writeJSON(w, http.StatusOK, map[string]any{"printer": clean})
}

func (s *Server) handlePrintTestPage(w http.ResponseWriter, r *http.Request) {
	id, apiErr := extractPrinterSlug(r)
	if apiErr != nil {
		writeAPIError(w, apiErr)
		return
	}
	if r.Body != nil {
		r.Body = http.MaxBytesReader(w, r.Body, 4096)
		_, _ = io.Copy(io.Discard, r.Body)
	}

	job, err := s.backend.PrintTestPage(r.Context(), id)
	if err != nil {
		writeAPIError(w, mapBackendError(err))
		return
	}
	clean := sanitizeJobView(*job)
	s.events.Publish(Event{Type: EventJob, Timestamp: time.Now().UTC(), Data: clean})
	s.events.PublishToast("info", "Test page queued", fmt.Sprintf("Diagnostic test page queued for %s.", clean.PrinterName))
	writeJSON(w, http.StatusAccepted, map[string]any{"job": clean})
}

func (s *Server) handleInstallOSQueue(w http.ResponseWriter, r *http.Request) {
	id, apiErr := extractPrinterSlug(r)
	if apiErr != nil {
		writeAPIError(w, apiErr)
		return
	}
	var req InstallQueueRequest
	if apiErr := decodeStrictJSON(w, r, &req, true); apiErr != nil {
		writeAPIError(w, apiErr)
		return
	}
	if req.QueueName != "" {
		if err := security.ValidateQueueName(req.QueueName); err != nil {
			writeAPIError(w, NewAPIError(http.StatusBadRequest, "invalid_queue_name",
				"Invalid OS print queue name.",
				"Queue names must use safe ASCII characters (1..64 chars) without leading '-' or '..'.",
				"Use letters, numbers, spaces, dots, or hyphens only."))
			return
		}
	}

	printer, result, err := s.backend.InstallOSQueue(r.Context(), id, req.QueueName)
	if err != nil {
		writeAPIError(w, mapBackendError(err))
		return
	}
	clean := sanitizePrinterView(*printer)
	s.events.Publish(Event{Type: EventPrinter, Timestamp: time.Now().UTC(), Data: clean})
	s.events.PublishToast("success", "OS print queue ready", fmt.Sprintf("You can now print to %s from any app (Ctrl+P / Cmd+P).", clean.OSQueueName))
	writeJSON(w, http.StatusOK, map[string]any{"printer": clean, "result": result})
}

func (s *Server) handleUninstallOSQueue(w http.ResponseWriter, r *http.Request) {
	id, apiErr := extractPrinterSlug(r)
	if apiErr != nil {
		writeAPIError(w, apiErr)
		return
	}
	printer, result, err := s.backend.UninstallOSQueue(r.Context(), id)
	if err != nil {
		writeAPIError(w, mapBackendError(err))
		return
	}
	clean := sanitizePrinterView(*printer)
	s.events.Publish(Event{Type: EventPrinter, Timestamp: time.Now().UTC(), Data: clean})
	s.events.PublishToast("info", "OS print queue removed", fmt.Sprintf("Removed OpenPrinterDriver queue for %s.", clean.DisplayName))
	writeJSON(w, http.StatusOK, map[string]any{"printer": clean, "result": result})
}

func (s *Server) handleListJobs(w http.ResponseWriter, r *http.Request) {
	jobs, err := s.backend.ListJobs(r.Context())
	if err != nil {
		writeAPIError(w, mapBackendError(err))
		return
	}
	out := make([]JobView, len(jobs))
	for i, j := range jobs {
		out[i] = sanitizeJobView(j)
	}
	writeJSON(w, http.StatusOK, map[string]any{"jobs": out})
}

func (s *Server) handleSubmitJob(w http.ResponseWriter, r *http.Request) {
	mt, _, err := mime.ParseMediaType(r.Header.Get("Content-Type"))
	if err != nil || mt != "multipart/form-data" {
		writeAPIError(w, NewAPIError(http.StatusUnsupportedMediaType, "invalid_content_type",
			"Direct Print uploads must use multipart/form-data.",
			"The request Content-Type was not multipart/form-data.",
			"Submit the file using the Direct Print form or curl -F."))
		return
	}

	// Enforce S7 hard 256 MiB cap (+ small multipart framing allowance).
	r.Body = http.MaxBytesReader(w, r.Body, MaxUploadBytes+maxMultipartOverhead)
	mr, err := r.MultipartReader()
	if err != nil {
		writeAPIError(w, NewAPIError(http.StatusBadRequest, "malformed_multipart",
			"Could not parse the multipart print upload.",
			"The multipart boundary or headers were invalid.",
			"Reselect the file and retry printing."))
		return
	}

	fields := make(map[string]string, 16)
	var (
		fileSeen     bool
		fileFilename string
		fileCT       string
		bufferedFile []byte
		submittedJob *JobView
	)

	for {
		part, err := mr.NextPart()
		if errors.Is(err, io.EOF) {
			break
		}
		if err != nil {
			var maxErr *http.MaxBytesError
			if errors.As(err, &maxErr) {
				writeAPIError(w, uploadTooLargeError())
				return
			}
			writeAPIError(w, NewAPIError(http.StatusBadRequest, "multipart_read_error",
				"Upload interrupted or malformed.",
				"Could not read the next form field from the upload.",
				"Retry uploading your file."))
			return
		}

		name := part.FormName()
		if name == "file" {
			if fileSeen {
				_ = part.Close()
				writeAPIError(w, NewAPIError(http.StatusBadRequest, "multiple_files",
					"Only one file may be uploaded per print job.",
					"Multiple 'file' parts were present in the request.",
					"Upload one file at a time."))
				return
			}
			fileSeen = true
			fileFilename = part.FileName()
			fileCT = part.Header.Get("Content-Type")

			// Fast streaming path (zero plaintext temp files, zero RAM buffering for up to 256 MiB):
			// When printer_id was sent BEFORE file (the UI always sends all metadata fields first),
			// stream directly into SubmitPrintJob.
			if fields["printer_id"] != "" {
				req, apiErr := buildSubmitPrintRequest(fields, fileFilename, fileCT, -1)
				if apiErr != nil {
					_ = part.Close()
					writeAPIError(w, apiErr)
					return
				}
				limited := &sizeCappedReader{r: part, max: MaxUploadBytes}
				job, submitErr := s.backend.SubmitPrintJob(r.Context(), req, limited)
				_ = part.Close()
				if limited.exceeded {
					writeAPIError(w, uploadTooLargeError())
					return
				}
				if submitErr != nil {
					var maxErr *http.MaxBytesError
					if errors.As(submitErr, &maxErr) {
						writeAPIError(w, uploadTooLargeError())
						return
					}
					writeAPIError(w, mapBackendError(submitErr))
					return
				}
				submittedJob = job
				break
			}

			// Fallback path when a caller places 'file' before form fields:
			// Buffer strictly in memory up to 16 MiB (NEVER write plaintext to /tmp per S6!).
			buf, rerr := io.ReadAll(io.LimitReader(part, maxTrailingFieldsFileBuffer+1))
			_ = part.Close()
			if rerr != nil {
				var maxErr *http.MaxBytesError
				if errors.As(rerr, &maxErr) {
					writeAPIError(w, uploadTooLargeError())
					return
				}
				writeAPIError(w, NewAPIError(http.StatusBadRequest, "file_read_failed",
					"Could not read the uploaded file.",
					"The upload stream ended unexpectedly.",
					"Retry uploading the file."))
				return
			}
			if int64(len(buf)) > maxTrailingFieldsFileBuffer {
				writeAPIError(w, NewAPIError(http.StatusBadRequest, "field_order_required",
					"Large uploads must include print options before the file field.",
					"Uploads over 16 MiB are streamed directly into the encrypted spool without buffering.",
					"Send 'printer_id' and print option fields before the 'file' part."))
				return
			}
			bufferedFile = buf
			continue
		}

		// Small metadata form field.
		valBytes, rerr := io.ReadAll(io.LimitReader(part, maxFormFieldBytes+1))
		_ = part.Close()
		if rerr != nil {
			writeAPIError(w, NewAPIError(http.StatusBadRequest, "field_read_failed",
				"Could not read print option field.",
				"The form upload ended unexpectedly.",
				"Retry submitting the print job."))
			return
		}
		if len(valBytes) > maxFormFieldBytes {
			writeAPIError(w, NewAPIError(http.StatusBadRequest, "field_too_large",
				"A print option field exceeded the maximum allowed length.",
				fmt.Sprintf("Field %q exceeds %d bytes.", security.StripControlAndBidi(name, 32), maxFormFieldBytes),
				"Shorten the field value and retry."))
			return
		}
		fields[name] = string(valBytes)
	}

	if !fileSeen {
		writeAPIError(w, NewAPIError(http.StatusBadRequest, "missing_file",
			"No file was attached to the print job.",
			"The multipart form did not contain a 'file' field.",
			"Select a PNG, JPEG, PWG, TXT, or PDF file and click Print."))
		return
	}

	if submittedJob == nil {
		if len(bufferedFile) == 0 {
			writeAPIError(w, NewAPIError(http.StatusBadRequest, "empty_file",
				"The selected file is empty (0 bytes).",
				"Empty files cannot be printed.",
				"Choose a non-empty document or image and try again."))
			return
		}
		req, apiErr := buildSubmitPrintRequest(fields, fileFilename, fileCT, int64(len(bufferedFile)))
		if apiErr != nil {
			writeAPIError(w, apiErr)
			return
		}
		job, err := s.backend.SubmitPrintJob(r.Context(), req, bytes.NewReader(bufferedFile))
		security.Zeroize(bufferedFile)
		if err != nil {
			writeAPIError(w, mapBackendError(err))
			return
		}
		submittedJob = job
	}

	clean := sanitizeJobView(*submittedJob)
	s.events.Publish(Event{Type: EventJob, Timestamp: time.Now().UTC(), Data: clean})
	s.events.PublishToast("success", "Print job queued", fmt.Sprintf("Queued %s on %s.", clean.DocumentName, clean.PrinterName))
	writeJSON(w, http.StatusAccepted, map[string]any{"job": clean})
}

func (s *Server) handleCancelJob(w http.ResponseWriter, r *http.Request) {
	id, apiErr := extractJobID(r)
	if apiErr != nil {
		writeAPIError(w, apiErr)
		return
	}
	job, err := s.backend.CancelJob(r.Context(), id)
	if err != nil {
		writeAPIError(w, mapBackendError(err))
		return
	}
	clean := sanitizeJobView(*job)
	s.events.Publish(Event{Type: EventJob, Timestamp: time.Now().UTC(), Data: clean})
	s.events.PublishToast("info", "Job canceled", fmt.Sprintf("Canceled %s and cryptographically erased spool data.", clean.DocumentName))
	writeJSON(w, http.StatusOK, map[string]any{"job": clean})
}

func (s *Server) handleRetryJob(w http.ResponseWriter, r *http.Request) {
	id, apiErr := extractJobID(r)
	if apiErr != nil {
		writeAPIError(w, apiErr)
		return
	}
	job, err := s.backend.RetryJob(r.Context(), id)
	if err != nil {
		writeAPIError(w, mapBackendError(err))
		return
	}
	clean := sanitizeJobView(*job)
	s.events.Publish(Event{Type: EventJob, Timestamp: time.Now().UTC(), Data: clean})
	writeJSON(w, http.StatusAccepted, map[string]any{"job": clean})
}

func (s *Server) handleResumeManualDuplex(w http.ResponseWriter, r *http.Request) {
	id, apiErr := extractJobID(r)
	if apiErr != nil {
		writeAPIError(w, apiErr)
		return
	}
	job, err := s.backend.ResumeManualDuplex(r.Context(), id)
	if err != nil {
		writeAPIError(w, mapBackendError(err))
		return
	}
	clean := sanitizeJobView(*job)
	s.events.Publish(Event{Type: EventJob, Timestamp: time.Now().UTC(), Data: clean})
	s.events.PublishToast("info", "Manual duplex Pass 2 started", fmt.Sprintf("Printing even pages for %s.", clean.DocumentName))
	writeJSON(w, http.StatusAccepted, map[string]any{"job": clean})
}

func (s *Server) handleConfirmRetryJob(w http.ResponseWriter, r *http.Request) {
	id, apiErr := extractJobID(r)
	if apiErr != nil {
		writeAPIError(w, apiErr)
		return
	}
	job, err := s.backend.ConfirmRetryJob(r.Context(), id)
	if err != nil {
		writeAPIError(w, mapBackendError(err))
		return
	}
	clean := sanitizeJobView(*job)
	s.events.Publish(Event{Type: EventJob, Timestamp: time.Now().UTC(), Data: clean})
	s.events.PublishToast("info", "Retry confirmed", fmt.Sprintf("Re-sending %s.", clean.DocumentName))
	writeJSON(w, http.StatusAccepted, map[string]any{"job": clean})
}

func (s *Server) handleDiagnostics(w http.ResponseWriter, r *http.Request) {
	report, err := s.backend.DiagnoseOS(r.Context())
	if err != nil {
		writeAPIError(w, mapBackendError(err))
		return
	}
	printers, _ := s.backend.ListPrinters(r.Context())
	cleanPrinters := make([]PrinterView, len(printers))
	for i, p := range printers {
		cleanPrinters[i] = sanitizePrinterView(p)
	}
	writeJSON(w, http.StatusOK, DiagnosticsResponse{
		Report:         report,
		PairedPrinters: cleanPrinters,
	})
}

// --- Validation, parsing, and JSON response helpers ---

type sizeCappedReader struct {
	r        io.Reader
	n        int64
	max      int64
	exceeded bool
}

func (s *sizeCappedReader) Read(p []byte) (int, error) {
	if s.n >= s.max {
		// Peek 1 extra byte to distinguish exact MaxUploadBytes from overflow.
		var probe [1]byte
		n, err := s.r.Read(probe[:])
		if n > 0 {
			s.exceeded = true
			return 0, errors.New("webui: upload exceeds 256 MiB limit")
		}
		if err == nil {
			return 0, io.EOF
		}
		return 0, err
	}
	rem := s.max - s.n
	if int64(len(p)) > rem {
		p = p[:rem]
	}
	n, err := s.r.Read(p)
	s.n += int64(n)
	return n, err
}

func uploadTooLargeError() *APIError {
	return NewAPIError(http.StatusRequestEntityTooLarge, "upload_too_large",
		"Uploaded file exceeds the 256 MB safety limit.",
		"OpenPrinterDriver enforces a 256 MiB per-job cap to prevent memory exhaustion.",
		"Reduce image resolution or split large documents into smaller page ranges.")
}

func buildSubmitPrintRequest(fields map[string]string, filename, partCT string, size int64) (SubmitPrintRequest, *APIError) {
	printerID := strings.TrimSpace(fields["printer_id"])
	if err := security.ValidatePrinterSlug(printerID); err != nil {
		return SubmitPrintRequest{}, NewAPIError(http.StatusBadRequest, "invalid_printer_id",
			"A valid target printer must be selected.",
			"printer_id is missing or does not match a valid printer slug.",
			"Select one of your paired printers before printing.")
	}

	docName := strings.TrimSpace(fields["document_name"])
	if docName == "" {
		docName = filepath.Base(filename)
	}
	docName = security.StripControlAndBidi(docName, 128)
	if docName == "" || docName == "." || docName == "/" || docName == "\\" {
		docName = "Direct Print Document"
	}

	contentType := resolveDirectPrintMIME(fields["content_type"], partCT, filename)
	if contentType == "" {
		return SubmitPrintRequest{}, NewAPIError(http.StatusUnsupportedMediaType, "unsupported_format",
			"Unsupported file type for Direct Print.",
			"Direct Print accepts PNG, JPEG, PWG Raster (.pwg), URF (.urf), Plain Text (.txt), and PDF (.pdf).",
			"Choose a supported file or print from your application via the OpenPrinterDriver OS print queue.")
	}

	opts, apiErr := parsePrintOptions(fields)
	if apiErr != nil {
		return SubmitPrintRequest{}, apiErr
	}

	return SubmitPrintRequest{
		PrinterID:    printerID,
		DocumentName: docName,
		ContentType:  contentType,
		Size:         size,
		Options:      opts,
	}, nil
}

func resolveDirectPrintMIME(explicitCT, partCT, filename string) string {
	for _, raw := range []string{explicitCT, partCT} {
		if raw == "" {
			continue
		}
		mt, _, err := mime.ParseMediaType(raw)
		if err != nil {
			continue
		}
		if canonical := normalizeDirectPrintMIME(mt); canonical != "" {
			return canonical
		}
	}
	switch strings.ToLower(filepath.Ext(filename)) {
	case ".png":
		return raster.FormatPNG
	case ".jpg", ".jpeg":
		return raster.FormatJPEG
	case ".pwg":
		return raster.FormatPWGRaster
	case ".urf":
		return raster.FormatURF
	case ".txt", ".log", ".md":
		return raster.FormatTextPlain
	case ".pdf":
		return raster.FormatPDF
	default:
		return ""
	}
}

func normalizeDirectPrintMIME(mt string) string {
	switch strings.ToLower(strings.TrimSpace(mt)) {
	case "image/png":
		return raster.FormatPNG
	case "image/jpeg", "image/jpg":
		return raster.FormatJPEG
	case "image/pwg-raster":
		return raster.FormatPWGRaster
	case "image/urf":
		return raster.FormatURF
	case "text/plain":
		return raster.FormatTextPlain
	case "application/pdf":
		return raster.FormatPDF
	default:
		return ""
	}
}

func parsePrintOptions(fields map[string]string) (PrintOptions, *APIError) {
	opts := PrintOptions{
		ColorMode:   raster.ColorModeAuto,
		DitherMode:  raster.DitherFloydSteinberg,
		Duplex:      raster.DuplexSimplex,
		NUp:         1,
		NUpOrder:    raster.OrderLRTD,
		ScaleMode:   raster.ScaleFit,
		Orientation: raster.OrientationAuto,
		Copies:      1,
		Collate:     true,
		Media:       "Letter",
		Quality:     4,
	}

	// Color mode (also handles UI presets bw-text and bw-photo).
	if raw := strings.ToLower(strings.TrimSpace(fields["color_mode"])); raw != "" {
		switch raw {
		case "auto":
			opts.ColorMode = raster.ColorModeAuto
		case "color", "rgb", "srgb":
			opts.ColorMode = raster.ColorModeColor
		case "grayscale", "gray", "grey", "monochrome", "mono":
			opts.ColorMode = raster.ColorModeGrayscale
		case "bw-text", "bw_text", "threshold":
			opts.ColorMode = raster.ColorModeBiLevel
			opts.DitherMode = raster.DitherThreshold
		case "bw-photo", "bw_photo":
			opts.ColorMode = raster.ColorModeBiLevel
			opts.DitherMode = raster.DitherFloydSteinberg
		case "bi-level", "bilevel", "bw", "b&w", "black1", "black_1", "1bit":
			opts.ColorMode = raster.ColorModeBiLevel
		default:
			return PrintOptions{}, NewAPIError(http.StatusBadRequest, "invalid_color_mode",
				"Invalid color mode.",
				"Allowed values are auto, color, grayscale, bw-text, bw-photo, or bi-level.",
				"Select a valid color mode option.")
		}
	}

	if raw := strings.ToLower(strings.TrimSpace(fields["dither_mode"])); raw != "" {
		switch raw {
		case "floyd-steinberg", "floyd_steinberg", "fs":
			opts.DitherMode = raster.DitherFloydSteinberg
		case "bayer", "ordered":
			opts.DitherMode = raster.DitherOrderedBayer
		case "threshold", "sharp":
			opts.DitherMode = raster.DitherThreshold
		default:
			return PrintOptions{}, NewAPIError(http.StatusBadRequest, "invalid_dither_mode",
				"Invalid B&W dithering algorithm.",
				"Allowed values are floyd-steinberg, bayer, or threshold.",
				"Choose a supported dithering mode.")
		}
	}

	if raw := strings.ToLower(strings.TrimSpace(fields["duplex"])); raw != "" {
		switch raw {
		case "off", "simplex", "one-sided", "none":
			opts.Duplex = raster.DuplexSimplex
		case "long", "two-sided-long-edge", "duplex-long":
			opts.Duplex = raster.DuplexLongEdge
		case "short", "two-sided-short-edge", "duplex-short":
			opts.Duplex = raster.DuplexShortEdge
		case "manual", "manual-long", "manual-long-edge":
			opts.Duplex = raster.DuplexManualLongEdge
		case "manual-short", "manual-short-edge":
			opts.Duplex = raster.DuplexManualShortEdge
		default:
			return PrintOptions{}, NewAPIError(http.StatusBadRequest, "invalid_duplex",
				"Invalid two-sided (duplex) mode.",
				"Allowed values are one-sided, two-sided-long-edge, two-sided-short-edge, manual-long-edge, or manual-short-edge.",
				"Choose a valid duplex option.")
		}
	}

	if raw := strings.TrimSpace(fields["nup"]); raw != "" {
		n, err := strconv.Atoi(raw)
		if err != nil || (n != 1 && n != 2 && n != 4 && n != 6 && n != 9 && n != 16) {
			return PrintOptions{}, NewAPIError(http.StatusBadRequest, "invalid_nup",
				"Invalid pages-per-sheet (N-up) value.",
				"Supported N-up values are 1, 2, 4, 6, 9, and 16.",
				"Select one of the supported N-up grid counts.")
		}
		opts.NUp = n
	}

	if raw := strings.TrimSpace(fields["nup_border"]); raw != "" {
		b, err := parseBoolField(raw)
		if err != nil {
			return PrintOptions{}, NewAPIError(http.StatusBadRequest, "invalid_nup_border",
				"Invalid N-up border flag.",
				"Expected true or false.",
				"Toggle the N-up cell border checkbox.")
		}
		opts.NUpBorder = b
	}

	if raw := strings.ToLower(strings.TrimSpace(fields["nup_order"])); raw != "" {
		switch raw {
		case "lrtb":
			opts.NUpOrder = raster.OrderLRTD
		case "rltb":
			opts.NUpOrder = raster.OrderRLTD
		case "tblr":
			opts.NUpOrder = raster.OrderTDLR
		case "tbrl":
			opts.NUpOrder = raster.OrderTDRL
		default:
			return PrintOptions{}, NewAPIError(http.StatusBadRequest, "invalid_nup_order",
				"Invalid N-up page reading order.",
				"Allowed values are lrtb, rltb, tblr, or tbrl.",
				"Choose a supported reading direction.")
		}
	}

	if raw := strings.ToLower(strings.TrimSpace(fields["scale_mode"])); raw != "" {
		switch raw {
		case "fit":
			opts.ScaleMode = raster.ScaleFit
		case "fill":
			opts.ScaleMode = raster.ScaleFill
		case "actual":
			opts.ScaleMode = raster.ScaleActual
		default:
			return PrintOptions{}, NewAPIError(http.StatusBadRequest, "invalid_scale_mode",
				"Invalid scaling mode.",
				"Allowed values are fit, fill, or actual.",
				"Select Fit to Page, Fill, or Actual Size.")
		}
	}

	if raw := strings.ToLower(strings.TrimSpace(fields["orientation"])); raw != "" {
		switch raw {
		case raster.OrientationAuto, raster.OrientationPortrait, raster.OrientationLandscape:
			opts.Orientation = raw
		default:
			return PrintOptions{}, NewAPIError(http.StatusBadRequest, "invalid_orientation",
				"Invalid page orientation.",
				"Allowed values are auto, portrait, or landscape.",
				"Choose Auto, Portrait, or Landscape.")
		}
	}

	if raw := strings.TrimSpace(fields["page_ranges"]); raw != "" {
		if _, err := raster.ParsePageRanges(raw, raster.MaxPagesPerJob); err != nil {
			return PrintOptions{}, mapBackendError(err)
		}
		opts.PageRanges = raw
	}

	if raw := strings.TrimSpace(fields["copies"]); raw != "" {
		c, err := strconv.Atoi(raw)
		if err != nil || c < 1 || c > 99 {
			return PrintOptions{}, NewAPIError(http.StatusBadRequest, "invalid_copies",
				"Invalid copy count.",
				"Copies must be an integer between 1 and 99.",
				"Enter a copy count from 1 to 99.")
		}
		opts.Copies = c
	}

	if raw := strings.TrimSpace(fields["collate"]); raw != "" {
		b, err := parseBoolField(raw)
		if err != nil {
			return PrintOptions{}, NewAPIError(http.StatusBadRequest, "invalid_collate",
				"Invalid collate flag.",
				"Expected true or false.",
				"Toggle the Collate option.")
		}
		opts.Collate = b
	}

	if raw := strings.TrimSpace(fields["media"]); raw != "" {
		opts.Media = raster.LookupMedia(raw).Name
	}

	if raw := strings.ToLower(strings.TrimSpace(fields["quality"])); raw != "" {
		switch raw {
		case "3", "draft":
			opts.Quality = 3
		case "4", "normal":
			opts.Quality = 4
		case "5", "high", "best":
			opts.Quality = 5
		default:
			return PrintOptions{}, NewAPIError(http.StatusBadRequest, "invalid_quality",
				"Invalid print quality level.",
				"Allowed values are draft (3), normal (4), or high (5).",
				"Select Draft, Normal, or High quality.")
		}
	}

	return opts, nil
}

func parseBoolField(s string) (bool, error) {
	switch strings.ToLower(strings.TrimSpace(s)) {
	case "true", "1", "yes", "on":
		return true, nil
	case "false", "0", "no", "off":
		return false, nil
	default:
		return false, errors.New("invalid bool")
	}
}

func extractPrinterSlug(r *http.Request) (string, *APIError) {
	id := r.PathValue("id")
	if err := security.ValidatePrinterSlug(id); err != nil {
		return "", NewAPIError(http.StatusBadRequest, "invalid_printer_id",
			"Invalid printer identifier.",
			"Printer IDs must be lowercase alphanumeric slugs (1..48 chars).",
			"Use the printer ID returned by GET /api/printers.")
	}
	return id, nil
}

func extractJobID(r *http.Request) (string, *APIError) {
	id := r.PathValue("id")
	if !isValidJobID(id) {
		return "", NewAPIError(http.StatusBadRequest, "invalid_job_id",
			"Invalid print job identifier.",
			"Job IDs must be 1..64 alphanumeric, hyphen, or underscore characters.",
			"Use the job ID returned by GET /api/jobs.")
	}
	return id, nil
}

func isValidJobID(id string) bool {
	if len(id) < 1 || len(id) > 64 {
		return false
	}
	c0 := id[0]
	if !((c0 >= 'a' && c0 <= 'z') || (c0 >= 'A' && c0 <= 'Z') || (c0 >= '0' && c0 <= '9')) {
		return false
	}
	for i := 1; i < len(id); i++ {
		c := id[i]
		ok := (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') || (c >= '0' && c <= '9') || c == '-' || c == '_'
		if !ok {
			return false
		}
	}
	return true
}

func isValidSHA256Hex(s string) bool {
	if len(s) != 64 {
		return false
	}
	for i := 0; i < len(s); i++ {
		c := s[i]
		if !((c >= '0' && c <= '9') || (c >= 'a' && c <= 'f')) {
			return false
		}
	}
	return true
}

func decodeStrictJSON(w http.ResponseWriter, r *http.Request, dst any, allowEmpty bool) *APIError {
	if r.Body == nil {
		if allowEmpty {
			return nil
		}
		return NewAPIError(http.StatusBadRequest, "empty_body",
			"Request JSON body is required.",
			"No request payload was provided.",
			"Send a valid JSON object with Content-Type: application/json.")
	}
	r.Body = http.MaxBytesReader(w, r.Body, MaxJSONBodyBytes)
	raw, err := io.ReadAll(r.Body)
	if err != nil {
		var maxErr *http.MaxBytesError
		if errors.As(err, &maxErr) {
			return NewAPIError(http.StatusRequestEntityTooLarge, "body_too_large",
				"JSON request body exceeds the 1 MB limit.",
				"The request payload was too large.",
				"Reduce the request size and retry.")
		}
		return NewAPIError(http.StatusBadRequest, "body_read_error",
			"Could not read request body.",
			"The HTTP request stream failed.",
			"Retry the request.")
	}
	if len(bytes.TrimSpace(raw)) == 0 {
		if allowEmpty {
			return nil
		}
		return NewAPIError(http.StatusBadRequest, "empty_body",
			"Request JSON body is required.",
			"The request body was empty.",
			"Send a valid JSON object.")
	}
	dec := json.NewDecoder(bytes.NewReader(raw))
	dec.DisallowUnknownFields()
	if err := dec.Decode(dst); err != nil {
		return NewAPIError(http.StatusBadRequest, "invalid_json",
			"Request body is not valid JSON.",
			"Check field names and value types against the OpenPrinterDriver API.",
			"Verify the request JSON format and retry.")
	}
	if err := dec.Decode(&struct{}{}); !errors.Is(err, io.EOF) {
		return NewAPIError(http.StatusBadRequest, "trailing_json",
			"Request body must contain a single JSON object.",
			"Unexpected extra data followed the JSON payload.",
			"Send exactly one JSON object per request.")
	}
	return nil
}

func writeJSON(w http.ResponseWriter, status int, payload any) {
	raw, err := json.Marshal(payload)
	if err != nil {
		writeAPIError(w, NewAPIError(http.StatusInternalServerError, "encode_error",
			"Failed to encode response.",
			"Internal JSON serialization error.",
			"Retry the request."))
		return
	}
	w.Header().Set("Content-Type", "application/json; charset=utf-8")
	w.WriteHeader(status)
	_, _ = w.Write(raw)
}

func writeAPIError(w http.ResponseWriter, apiErr *APIError) {
	if apiErr == nil {
		apiErr = NewAPIError(http.StatusInternalServerError, "internal_error",
			"An unexpected error occurred.", "", "Retry the request.")
	}
	status := apiErr.HTTPStatus
	if status < 400 || status > 599 {
		status = http.StatusInternalServerError
	}
	raw, _ := json.Marshal(ErrorEnvelope{Error: apiErr.Detail})
	w.Header().Set("Content-Type", "application/json; charset=utf-8")
	w.WriteHeader(status)
	_, _ = w.Write(raw)
}
