// Package health implements the truthful 6-state Printer Health Watchdog,
// RFC 8011 printer-state-reasons translation, dual-standard supply level
// normalization, and adaptive sleep-friendly polling cadence.
package health

import (
	"slices"
	"strings"
)

// State represents the truthful daemon-level health state of a physical printer
// (the 6-state model plus cold-start Checking).
type State string

const (
	StateChecking   State = "checking"
	StateReady      State = "ready"
	StatePrinting   State = "printing"
	StateSleeping   State = "sleeping"
	StateAttention  State = "attention"
	StateRelocating State = "relocating"
	StateOffline    State = "offline"
)

// ReasonSeverity classifies an RFC 8011 / PWG printer-state-reasons keyword.
type ReasonSeverity string

const (
	SeverityNone     ReasonSeverity = "none"
	SeverityInfo     ReasonSeverity = "info"
	SeverityWarning  ReasonSeverity = "warning"
	SeverityBlocking ReasonSeverity = "blocking"
)

type reasonSpec struct {
	defaultSeverity ReasonSeverity
	message         string
	isSleep         bool
	isOffline       bool
	isConnecting    bool
}

var knownReasonSpecs = map[string]reasonSpec{
	"none": {
		defaultSeverity: SeverityNone,
	},
	"sleep": {
		defaultSeverity: SeverityInfo,
		message:         "Printer is sleeping (will wake automatically when printing)",
		isSleep:         true,
	},
	"standby": {
		defaultSeverity: SeverityInfo,
		message:         "Printer is in standby (will wake automatically when printing)",
		isSleep:         true,
	},
	"power-save": {
		defaultSeverity: SeverityInfo,
		message:         "Printer is in power-save mode (will wake automatically when printing)",
		isSleep:         true,
	},
	"energy-save": {
		defaultSeverity: SeverityInfo,
		message:         "Printer is in energy-save mode (will wake automatically when printing)",
		isSleep:         true,
	},
	"connecting-to-device": {
		defaultSeverity: SeverityInfo,
		message:         "Reconnecting to printer",
		isConnecting:    true,
	},
	"offline": {
		defaultSeverity: SeverityBlocking,
		message:         "Printer is offline or unreachable",
		isOffline:       true,
	},
	"shutdown": {
		defaultSeverity: SeverityBlocking,
		message:         "Printer is powered off or shutting down",
		isOffline:       true,
	},
	"timed-out": {
		defaultSeverity: SeverityBlocking,
		message:         "Printer did not respond before timeout",
		isOffline:       true,
	},
	"media-empty": {
		defaultSeverity: SeverityBlocking,
		message:         "Out of paper — load paper in the tray to resume",
	},
	"media-needed": {
		defaultSeverity: SeverityBlocking,
		message:         "Paper required — load the requested paper size in the tray",
	},
	"media-low": {
		defaultSeverity: SeverityWarning,
		message:         "Paper tray is running low",
	},
	"media-jam": {
		defaultSeverity: SeverityBlocking,
		message:         "Paper jam — clear the jammed paper and close the cover to resume",
	},
	"door-open": {
		defaultSeverity: SeverityBlocking,
		message:         "Printer door is open — close the door to resume",
	},
	"cover-open": {
		defaultSeverity: SeverityBlocking,
		message:         "Printer cover is open — close the cover to resume",
	},
	"interlock-open": {
		defaultSeverity: SeverityBlocking,
		message:         "Printer access panel is open — close all panels to resume",
	},
	"marker-supply-empty": {
		defaultSeverity: SeverityBlocking,
		message:         "Ink or toner is empty — refill or replace the supply to resume",
	},
	"toner-empty": {
		defaultSeverity: SeverityBlocking,
		message:         "Toner is empty — replace the toner cartridge to resume",
	},
	"ink-empty": {
		defaultSeverity: SeverityBlocking,
		message:         "Ink is empty — refill or replace the ink supply to resume",
	},
	"developer-empty": {
		defaultSeverity: SeverityBlocking,
		message:         "Developer supply is empty — replace it to resume",
	},
	"marker-supply-low": {
		defaultSeverity: SeverityWarning,
		message:         "Ink or toner is running low",
	},
	"toner-low": {
		defaultSeverity: SeverityWarning,
		message:         "Toner is running low",
	},
	"ink-low": {
		defaultSeverity: SeverityWarning,
		message:         "Ink is running low",
	},
	"developer-low": {
		defaultSeverity: SeverityWarning,
		message:         "Developer supply is running low",
	},
	"marker-waste-full": {
		defaultSeverity: SeverityBlocking,
		message:         "Waste ink/toner container is full — empty or replace it to resume",
	},
	"waste-receptacle-full": {
		defaultSeverity: SeverityBlocking,
		message:         "Waste container is full — empty or replace it to resume",
	},
	"marker-waste-almost-full": {
		defaultSeverity: SeverityWarning,
		message:         "Waste ink/toner container is almost full",
	},
	"input-tray-missing": {
		defaultSeverity: SeverityBlocking,
		message:         "Paper tray is missing — reinsert the input tray to resume",
	},
	"output-tray-missing": {
		defaultSeverity: SeverityBlocking,
		message:         "Output tray is missing — reinsert the output tray to resume",
	},
	"output-area-full": {
		defaultSeverity: SeverityBlocking,
		message:         "Output tray is full — remove printed pages to resume",
	},
	"output-area-almost-full": {
		defaultSeverity: SeverityWarning,
		message:         "Output tray is almost full",
	},
	"marker-supply-missing": {
		defaultSeverity: SeverityBlocking,
		message:         "Ink or toner cartridge is missing — reinstall it to resume",
	},
	"paused": {
		defaultSeverity: SeverityBlocking,
		message:         "Printer is paused — resume printing on the printer panel",
	},
	"moving-to-paused": {
		defaultSeverity: SeverityWarning,
		message:         "Printer is pausing",
	},
	"spool-area-full": {
		defaultSeverity: SeverityBlocking,
		message:         "Printer memory is full — waiting for space to free up",
	},
	"fuser-over-temp": {
		defaultSeverity: SeverityBlocking,
		message:         "Printer fuser is overheated — wait for it to cool down",
	},
	"fuser-under-temp": {
		defaultSeverity: SeverityBlocking,
		message:         "Printer fuser is warming up or below operating temperature",
	},
	"opc-life-over": {
		defaultSeverity: SeverityBlocking,
		message:         "Imaging drum life has ended — replace the drum unit",
	},
	"opc-near-eol": {
		defaultSeverity: SeverityWarning,
		message:         "Imaging drum is nearing end of life",
	},
	"certificate-mismatch": {
		defaultSeverity: SeverityBlocking,
		message:         "Security certificate changed — verify the fingerprint before printing",
	},
	"stopped-partly": {
		defaultSeverity: SeverityBlocking,
		message:         "Printer requires attention",
	},
	"other": {
		defaultSeverity: SeverityInfo,
		message:         "Printer reported a status alert",
	},
}

// splitReasonSuffix separates an RFC 8011 reason keyword into its base name and
// optional severity suffix ("-error", "-warning", or "-report").
func splitReasonSuffix(keyword string) (base, suffix string) {
	kw := strings.ToLower(strings.TrimSpace(keyword))
	for _, sfx := range []string{"-error", "-warning", "-report"} {
		if strings.HasSuffix(kw, sfx) && len(kw) > len(sfx) {
			return strings.TrimSuffix(kw, sfx), sfx
		}
	}
	return kw, ""
}

// ClassifyReason maps a single RFC 8011 / PWG printer-state-reasons keyword
// into its ReasonSeverity and a truthful human-readable actionable message.
func ClassifyReason(reason string) (ReasonSeverity, string) {
	kw := strings.ToLower(strings.TrimSpace(reason))
	if kw == "" || kw == "none" {
		return SeverityNone, ""
	}
	base, suffix := splitReasonSuffix(kw)

	if spec, ok := knownReasonSpecs[base]; ok {
		if spec.isOffline {
			return SeverityBlocking, spec.message
		}
		if spec.isSleep || spec.isConnecting {
			return SeverityInfo, spec.message
		}
		sev := spec.defaultSeverity
		switch suffix {
		case "-error":
			sev = SeverityBlocking
		case "-warning":
			sev = SeverityWarning
		case "-report":
			// Non-offline -report keywords are informational unless base is inherently empty/jam/door.
			sev = SeverityInfo
		}
		return sev, spec.message
	}

	// Unknown PWG or vendor keyword: honor RFC 8011 suffix semantics faithfully.
	human := humanizeKeyword(base)
	switch suffix {
	case "-error":
		return SeverityBlocking, human + " — check the printer"
	case "-warning":
		return SeverityWarning, human
	case "-report":
		return SeverityInfo, human
	default:
		// Bare unknown keywords without suffix default to warning only if they contain
		// obvious fault terms, otherwise info so we never spuriously block healthy printers.
		if strings.Contains(base, "error") || strings.Contains(base, "jam") || strings.Contains(base, "empty") || strings.Contains(base, "open") {
			return SeverityBlocking, human + " — check the printer"
		}
		if strings.Contains(base, "low") || strings.Contains(base, "warn") || strings.Contains(base, "almost") {
			return SeverityWarning, human
		}
		return SeverityInfo, human
	}
}

func humanizeKeyword(base string) string {
	s := strings.ReplaceAll(strings.TrimSpace(base), "-", " ")
	s = strings.ReplaceAll(s, "_", " ")
	if s == "" {
		return "Printer status alert"
	}
	return strings.ToUpper(s[:1]) + s[1:]
}

// isSleepReason reports whether a keyword indicates wakeable sleep/standby.
func isSleepReason(reason string) bool {
	base, _ := splitReasonSuffix(reason)
	spec, ok := knownReasonSpecs[base]
	return ok && spec.isSleep
}

// isOfflineReason reports whether a keyword explicitly signals offline/shutdown.
func isOfflineReason(reason string) bool {
	base, _ := splitReasonSuffix(reason)
	spec, ok := knownReasonSpecs[base]
	return ok && spec.isOffline
}

// ParseStateReasons categorizes RFC 8011 / PWG printer-state-reasons into
// deduplicated blocking keywords, warning keywords, a sleep indicator, and a
// truthful human-readable actionable summary.
func ParseStateReasons(reasons []string) (blocking []string, warnings []string, isSleeping bool, summary string) {
	var (
		blockMsgs []string
		warnMsgs  []string
		sleepMsg  string
	)

	for _, raw := range reasons {
		kw := strings.ToLower(strings.TrimSpace(raw))
		if kw == "" || kw == "none" {
			continue
		}
		if isSleepReason(kw) {
			isSleeping = true
			if sleepMsg == "" {
				_, sleepMsg = ClassifyReason(kw)
			}
			continue
		}

		sev, msg := ClassifyReason(kw)
		switch sev {
		case SeverityBlocking:
			if !slices.Contains(blocking, kw) {
				blocking = append(blocking, kw)
			}
			if msg != "" && !slices.Contains(blockMsgs, msg) {
				blockMsgs = append(blockMsgs, msg)
			}
		case SeverityWarning:
			if !slices.Contains(warnings, kw) {
				warnings = append(warnings, kw)
			}
			if msg != "" && !slices.Contains(warnMsgs, msg) {
				warnMsgs = append(warnMsgs, msg)
			}
		}
	}

	switch {
	case len(blockMsgs) > 0:
		summary = strings.Join(blockMsgs, "; ")
	case len(warnMsgs) > 0:
		summary = strings.Join(warnMsgs, "; ")
	case isSleeping:
		summary = sleepMsg
	}
	return blocking, warnings, isSleeping, summary
}

// ToLoopbackIPP projects a daemon HealthSnapshot into the exact RFC 8011
// loopback IPP printer-state, printer-state-reasons, and printer-is-accepting-jobs
// values defined by the 6-state truth table.
//
// acceptingJobs is ALWAYS true so the OS spooler hands jobs to the durable WAL
// cleanly without wedging OS print queues during sleep, relocation, or outages.
func ToLoopbackIPP(snap HealthSnapshot) (ippState int, ippReasons []string, acceptingJobs bool) {
	acceptingJobs = true

	switch snap.State {
	case StateReady, StateChecking:
		return 3, []string{"none"}, acceptingJobs
	case StatePrinting:
		return 4, []string{"none"}, acceptingJobs
	case StateSleeping:
		return 3, []string{"none"}, acceptingJobs
	case StateAttention:
		if len(snap.BlockingReasons) > 0 || snap.CertMismatchSPKI != "" {
			reasons := slices.Clone(snap.BlockingReasons)
			if len(reasons) == 0 {
				reasons = []string{"other-error"}
			}
			return 5, reasons, acceptingJobs
		}
		reasons := slices.Clone(snap.WarningReasons)
		if len(reasons) == 0 {
			reasons = []string{"other-warning"}
		}
		return 3, reasons, acceptingJobs
	case StateRelocating:
		return 3, []string{"connecting-to-device"}, acceptingJobs
	case StateOffline:
		return 5, []string{"offline-report"}, acceptingJobs
	default:
		return 5, []string{"offline-report"}, acceptingJobs
	}
}
