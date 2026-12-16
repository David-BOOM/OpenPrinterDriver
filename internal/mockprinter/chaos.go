package mockprinter

import (
	"slices"
	"strings"
	"time"
)

// MidStreamDropMode constants control Chaos 5 mid-stream TCP drop simulation.
const (
	MidStreamDropNone          = ""
	MidStreamDropAfterComplete = "drop_after_complete"
	MidStreamDropAfterAbort    = "drop_after_abort"
)

// IPP printer-state enum values (RFC 8011 §5.4.11).
const (
	PrinterStateIdle       = 3
	PrinterStateProcessing = 4
	PrinterStateStopped    = 5
)

// IPP job-state enum values (RFC 8011 §5.3.7).
const (
	JobStatePending       = 3
	JobStatePendingHeld   = 4
	JobStateProcessing    = 5
	JobStateStopped       = 6
	JobStateCanceled      = 7
	JobStateAborted       = 8
	JobStateCompleted     = 9
)

// ChaosConfig controls all runtime fault-injection scenarios in MockPrinter
// (covering Chaos 1 through Chaos 8 plus CSO SSRF/TOFU regression vectors).
type ChaosConfig struct {
	// RejectChunked simulates consumer firmware (e.g., HP Smart Tank) that stalls
	// or rejects HTTP Transfer-Encoding: chunked requests with HTTP 411.
	RejectChunked bool

	// FailExpect100 simulates consumer firmware that rejects Expect: 100-continue
	// with HTTP 417 Expectation Failed instead of sending 100 Continue.
	FailExpect100 bool

	// CloseKeepAliveEarly adds Connection: close to HTTP responses and disables
	// persistent connection reuse to simulate flaky consumer HTTP stacks.
	CloseKeepAliveEarly bool

	// RequireIPP11 returns IPP 0x0503 (server-error-version-not-supported) on
	// IPP 2.0+ requests so clients verify automatic 2.0 -> 1.1 downgrade.
	RequireIPP11 bool

	// DisableCreateJob returns IPP 0x0501 (server-error-operation-not-supported)
	// on Create-Job so clients verify seamless fallback to Print-Job.
	DisableCreateJob bool

	// SleepDelay injects Wi-Fi deep-sleep wake latency before answering requests.
	SleepDelay time.Duration

	// PrinterState sets IPP printer-state (3=idle, 4=processing, 5=stopped).
	// Zero defaults to PrinterStateIdle (3).
	PrinterState int

	// StateReasons sets IPP printer-state-reasons (e.g. "media-empty-error",
	// "media-jam", "door-open", "sleep"). Empty defaults to ["none"].
	StateReasons []string

	// MidStreamDropMode abruptly closes the TCP connection during Send-Document
	// (or Print-Job) without sending an HTTP response while recording remote job
	// state as completed ("drop_after_complete") or aborted with 0 impressions
	// ("drop_after_abort") to test Get-Job-Attributes reconciliation.
	MidStreamDropMode string

	// MidStreamDropOnce, when true, automatically clears MidStreamDropMode after
	// triggering once so a subsequent client retry succeeds cleanly.
	MidStreamDropOnce bool

	// OverrideUUID replaces printer-uuid in Get-Printer-Attributes responses to
	// simulate a DHCP IP collision where a different printer answers at an old IP.
	OverrideUUID string

	// RedirectURL, when non-empty, causes HTTP/IPP endpoints to reply with
	// HTTP 302 Found -> RedirectURL to verify SSRF redirect blocking.
	RedirectURL string

	// Offline shuts down all network listeners (refusing connections) until
	// SetOffline(false) or RestartOnNewPort() is called.
	Offline bool
}

// Clone returns a deep copy of ChaosConfig with an independent StateReasons slice.
func (c ChaosConfig) Clone() ChaosConfig {
	out := c
	if c.StateReasons != nil {
		out.StateReasons = slices.Clone(c.StateReasons)
	}
	return out
}

// effectiveState returns the normalized IPP printer-state (defaulting to 3=idle).
func (c ChaosConfig) effectiveState() int {
	if c.PrinterState == PrinterStateIdle || c.PrinterState == PrinterStateProcessing || c.PrinterState == PrinterStateStopped {
		return c.PrinterState
	}
	return PrinterStateIdle
}

// effectiveReasons returns normalized non-empty printer-state-reasons.
func (c ChaosConfig) effectiveReasons() []string {
	if len(c.StateReasons) == 0 {
		return []string{"none"}
	}
	out := make([]string, 0, len(c.StateReasons))
	for _, r := range c.StateReasons {
		r = strings.TrimSpace(r)
		if r != "" {
			out = append(out, r)
		}
	}
	if len(out) == 0 {
		return []string{"none"}
	}
	return out
}

// Chaos returns a thread-safe snapshot of the current ChaosConfig.
func (m *MockPrinter) Chaos() ChaosConfig {
	m.mu.RLock()
	defer m.mu.RUnlock()
	return m.chaos.Clone()
}

// SetChaos atomically replaces the active ChaosConfig. If Offline transitions
// between false and true, network listeners are shut down or restarted cleanly.
func (m *MockPrinter) SetChaos(cfg ChaosConfig) error {
	m.lifecycleMu.Lock()
	defer m.lifecycleMu.Unlock()

	m.mu.Lock()
	if m.closed {
		m.mu.Unlock()
		return ErrClosed
	}
	wasOffline := m.chaos.Offline
	m.chaos = cfg.Clone()
	wantOffline := m.chaos.Offline
	m.mu.Unlock()

	if !wasOffline && wantOffline {
		m.stopListenersLocked()
		return nil
	}
	if wasOffline && !wantOffline {
		_, err := m.startListenersLocked(true)
		return err
	}
	return nil
}

// UpdateChaos atomically mutates the active ChaosConfig under lock.
func (m *MockPrinter) UpdateChaos(fn func(*ChaosConfig)) error {
	if fn == nil {
		return nil
	}
	m.lifecycleMu.Lock()
	defer m.lifecycleMu.Unlock()

	m.mu.Lock()
	if m.closed {
		m.mu.Unlock()
		return ErrClosed
	}
	wasOffline := m.chaos.Offline
	cfg := m.chaos.Clone()
	fn(&cfg)
	m.chaos = cfg.Clone()
	wantOffline := m.chaos.Offline
	m.mu.Unlock()

	if !wasOffline && wantOffline {
		m.stopListenersLocked()
		return nil
	}
	if wasOffline && !wantOffline {
		_, err := m.startListenersLocked(true)
		return err
	}
	return nil
}

// SetRejectChunked toggles HTTP 411 rejection of Transfer-Encoding: chunked requests.
func (m *MockPrinter) SetRejectChunked(v bool) {
	m.mu.Lock()
	m.chaos.RejectChunked = v
	m.mu.Unlock()
}

// SetFailExpect100 toggles HTTP 417 rejection of Expect: 100-continue requests.
func (m *MockPrinter) SetFailExpect100(v bool) {
	m.mu.Lock()
	m.chaos.FailExpect100 = v
	m.mu.Unlock()
}

// SetCloseKeepAliveEarly toggles early HTTP keep-alive connection closing.
func (m *MockPrinter) SetCloseKeepAliveEarly(v bool) {
	m.mu.Lock()
	m.chaos.CloseKeepAliveEarly = v
	m.mu.Unlock()
}

// SetRequireIPP11 toggles IPP 0x0503 responses on IPP 2.0+ requests.
func (m *MockPrinter) SetRequireIPP11(v bool) {
	m.mu.Lock()
	m.chaos.RequireIPP11 = v
	m.mu.Unlock()
}

// SetDisableCreateJob toggles IPP 0x0501 responses on Create-Job requests.
func (m *MockPrinter) SetDisableCreateJob(v bool) {
	m.mu.Lock()
	m.chaos.DisableCreateJob = v
	m.mu.Unlock()
}

// SetSleepDelay sets simulated Wi-Fi deep-sleep response latency.
func (m *MockPrinter) SetSleepDelay(d time.Duration) {
	m.mu.Lock()
	m.chaos.SleepDelay = d
	m.mu.Unlock()
}

// SetPrinterState sets live IPP printer-state (3=idle, 4=processing, 5=stopped)
// and printer-state-reasons (defaulting to ["none"] when empty).
func (m *MockPrinter) SetPrinterState(state int, reasons ...string) {
	m.mu.Lock()
	m.chaos.PrinterState = state
	if len(reasons) == 0 {
		m.chaos.StateReasons = []string{"none"}
	} else {
		m.chaos.StateReasons = slices.Clone(reasons)
	}
	m.mu.Unlock()
}

// SetMidStreamDrop sets persistent MidStreamDropMode ("", "drop_after_complete",
// or "drop_after_abort").
func (m *MockPrinter) SetMidStreamDrop(mode string) {
	m.mu.Lock()
	m.chaos.MidStreamDropMode = mode
	m.chaos.MidStreamDropOnce = false
	m.mu.Unlock()
}

// SetMidStreamDropOnce arms a single mid-stream TCP drop that automatically
// clears after firing once so a subsequent client retry can complete cleanly.
func (m *MockPrinter) SetMidStreamDropOnce(mode string) {
	m.mu.Lock()
	m.chaos.MidStreamDropMode = mode
	m.chaos.MidStreamDropOnce = mode != MidStreamDropNone
	m.mu.Unlock()
}

// SetOverrideUUID sets or clears the spoofed printer-uuid returned by
// Get-Printer-Attributes (simulating DHCP IP collision).
func (m *MockPrinter) SetOverrideUUID(uuid string) {
	m.mu.Lock()
	m.chaos.OverrideUUID = strings.TrimSpace(uuid)
	m.mu.Unlock()
}

// SetRedirectURL sets or clears an HTTP 302 redirect target (SSRF regression test).
func (m *MockPrinter) SetRedirectURL(targetURL string) {
	m.mu.Lock()
	m.chaos.RedirectURL = strings.TrimSpace(targetURL)
	m.mu.Unlock()
}

// SetOffline powers the mock printer down (closing all listeners so connections
// are refused) when offline=true, or brings it back up on fresh ports when offline=false.
func (m *MockPrinter) SetOffline(offline bool) error {
	m.lifecycleMu.Lock()
	defer m.lifecycleMu.Unlock()

	m.mu.Lock()
	if m.closed {
		m.mu.Unlock()
		return ErrClosed
	}
	wasOffline := m.chaos.Offline
	m.chaos.Offline = offline
	m.mu.Unlock()

	if offline {
		m.stopListenersLocked()
		return nil
	}
	if wasOffline {
		_, err := m.startListenersLocked(true)
		return err
	}
	return nil
}

// SetMarkers dynamically updates ink/toner supply levels reported via IPP and SNMP.
func (m *MockPrinter) SetMarkers(markers []MarkerSupply) {
	m.mu.Lock()
	m.markers = slices.Clone(markers)
	m.mu.Unlock()
}
