// Package identity implements the 6-tier Printer Identity Graph, deterministic
// endpoint ranking, vendor quirk calibration defaults, and atomic JSON
// persistence (schema_version=1).
//
// Logical printer identity is decoupled from transient network endpoints so
// DHCP IP rotations, port shifts (631 <-> 443), and Wi-Fi sleep cycles heal
// seamlessly without cross-contaminating printers on IP collisions.
package identity

import (
	"cmp"
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"net"
	"net/netip"
	"slices"
	"strconv"
	"strings"
	"time"
	"unicode"
)

// SchemaVersion is the persisted JSON schema version for printers.json.
const SchemaVersion = 1

// TransportKind identifies a printer transport protocol.
type TransportKind string

const (
	TransportIPPS    TransportKind = "ipps"
	TransportIPP     TransportKind = "ipp"
	TransportRAW9100 TransportKind = "raw9100"
	TransportLPR515  TransportKind = "lpr515"
)

// Rank returns the base transport preference weight (IPPS > IPP > RAW 9100 > LPR 515).
func (t TransportKind) Rank() int {
	switch normalizeTransport(t) {
	case TransportIPPS:
		return 400
	case TransportIPP:
		return 300
	case TransportRAW9100:
		return 200
	case TransportLPR515:
		return 100
	default:
		return 0
	}
}

// DefaultPort returns the standard port for the transport kind, or 0 if unknown.
func (t TransportKind) DefaultPort() uint16 {
	switch normalizeTransport(t) {
	case TransportIPPS:
		return 443
	case TransportIPP:
		return 631
	case TransportRAW9100:
		return 9100
	case TransportLPR515:
		return 515
	default:
		return 0
	}
}

// Endpoint describes a concrete network address and transport for a printer.
type Endpoint struct {
	Transport    TransportKind `json:"transport"`
	Host         string        `json:"host"`
	Port         uint16        `json:"port"`
	ResourcePath string        `json:"resource_path,omitempty"`
	LastSeen     time.Time     `json:"last_seen,omitempty"`
	LastSuccess  time.Time     `json:"last_success,omitempty"`
	FailureCount int           `json:"failure_count,omitempty"`
	Priority     int           `json:"priority,omitempty"`
}

// URI formats the canonical endpoint URI (ipps://, ipp://, socket://, or lpd://).
func (e Endpoint) URI() string {
	t := normalizeTransport(e.Transport)
	host := normalizeHost(e.Host)
	port := e.Port
	if port == 0 {
		port = t.DefaultPort()
	}
	hostPort := net.JoinHostPort(host, strconv.Itoa(int(port)))
	rp := normalizeResourcePath(e.ResourcePath)

	switch t {
	case TransportIPPS:
		if rp != "" {
			return "ipps://" + hostPort + "/" + rp
		}
		return "ipps://" + hostPort
	case TransportIPP:
		if rp != "" {
			return "ipp://" + hostPort + "/" + rp
		}
		return "ipp://" + hostPort
	case TransportRAW9100:
		return "socket://" + hostPort
	case TransportLPR515:
		if rp != "" {
			return "lpd://" + hostPort + "/" + rp
		}
		return "lpd://" + hostPort
	default:
		if rp != "" {
			return string(t) + "://" + hostPort + "/" + rp
		}
		return string(t) + "://" + hostPort
	}
}

// Capabilities captures negotiated physical printer capabilities.
type Capabilities struct {
	DocumentFormats   []string `json:"document_formats,omitempty"`
	ColorModes        []string `json:"color_modes,omitempty"`
	SidesSupported    []string `json:"sides_supported,omitempty"`
	MediaSupported    []string `json:"media_supported,omitempty"`
	MediaDefault      string   `json:"media_default,omitempty"`
	ResolutionsDPI    []int    `json:"resolutions_dpi,omitempty"`
	MaxCopies         int      `json:"max_copies,omitempty"`
	SheetBack         string   `json:"sheet_back,omitempty"` // normal | flipped | rotated | manual-tumble
	URFSupported      []string `json:"urf_supported,omitempty"`
	PWGRasterSpaces   []string `json:"pwg_raster_spaces,omitempty"`
	NativePDF         bool     `json:"native_pdf,omitempty"`
	NativeDuplex      bool     `json:"native_duplex,omitempty"`
	SupportsCreateJob *bool    `json:"supports_create_job,omitempty"`
}

// QuirkProfile stores per-printer firmware workaround calibration knobs.
type QuirkProfile struct {
	DisableExpect100Continue   bool   `json:"disable_expect_100_continue,omitempty"`
	ForceBufferedContentLength bool   `json:"force_buffered_content_length,omitempty"`
	ForceConnectionClose       bool   `json:"force_connection_close,omitempty"`
	ForceIPP11                 bool   `json:"force_ipp11,omitempty"`
	DisableCreateJob           bool   `json:"disable_create_job,omitempty"`
	WakeRetryDelayMS           int    `json:"wake_retry_delay_ms,omitempty"`
	SheetBackOverride          string `json:"sheet_back_override,omitempty"`
	PreferredFormat            string `json:"preferred_format,omitempty"`
}

// PrinterIdentity holds the 6-tier identity fingerprint signals for a printer.
type PrinterIdentity struct {
	// UUID is the normalized RFC 4122 printer-uuid observed from the printer.
	// Because UUID is only set when observed and never cleared on merge,
	// Identity.UUID != "" directly tracks whether a UUID has ever been seen
	// for this printer (used by preflight to detect sudden UUID omission).
	UUID          string   `json:"uuid,omitempty"`
	Serial        string   `json:"serial,omitempty"`
	MACs          []string `json:"macs,omitempty"`
	WSDUUID       string   `json:"wsd_uuid,omitempty"`
	TLSSPKISHA256 string   `json:"tls_spki_sha256,omitempty"`
	MakeAndModel  string   `json:"make_and_model,omitempty"`
	MDNSInstance  string   `json:"mdns_instance,omitempty"`
	Hostname      string   `json:"hostname,omitempty"`
}

// PrinterRecord is the persisted logical representation of a discovered or paired printer.
type PrinterRecord struct {
	ID           string          `json:"id"`
	DisplayName  string          `json:"display_name"`
	Paired       bool            `json:"paired"`
	OSQueueName  string          `json:"os_queue_name,omitempty"`
	Identity     PrinterIdentity `json:"identity"`
	Endpoints    []Endpoint      `json:"endpoints,omitempty"`
	Capabilities Capabilities    `json:"capabilities,omitempty"`
	Quirks       QuirkProfile    `json:"quirks,omitempty"`
	PinnedSPKI   string          `json:"pinned_spki,omitempty"`
	CreatedAt    time.Time       `json:"created_at"`
	UpdatedAt    time.Time       `json:"updated_at"`
}

// Observation is a single discovery or probe snapshot fed into the Identity Graph.
type Observation struct {
	Identity     PrinterIdentity `json:"identity"`
	Endpoint     Endpoint        `json:"endpoint"`
	Capabilities *Capabilities   `json:"capabilities,omitempty"`
	Source       string          `json:"source,omitempty"`
	ObservedAt   time.Time       `json:"observed_at,omitempty"`
}

// RankedEndpoints returns a deterministically ranked copy of the printer's endpoints.
// Ranking prefers healthy endpoints over failing ones, then IPPS > IPP > RAW 9100 > LPR 515,
// then routable IPv4 > global/ULA IPv6 > link-local IPv4 > link-local IPv6,
// then recently successful and recently seen endpoints.
func (r *PrinterRecord) RankedEndpoints() []Endpoint {
	if r == nil || len(r.Endpoints) == 0 {
		return nil
	}
	return RankEndpoints(r.Endpoints)
}

// EndpointPriority computes the signed priority score for an endpoint (higher is better).
// Healthy endpoints always score > 0; failing endpoints score <= 0 and drop strictly
// below healthy endpoints with each consecutive failure.
func EndpointPriority(ep Endpoint) int {
	score := ep.Transport.Rank() + hostAddrRank(ep.Host)
	if ep.FailureCount == 0 && !ep.LastSuccess.IsZero() {
		score += 20
	}
	if ep.FailureCount > 0 {
		failures := ep.FailureCount
		if failures > 1000 {
			failures = 1000
		}
		score -= 500 * failures
	}
	return score
}

// RankEndpoints returns a ranked defensive copy of eps with updated Priority fields.
func RankEndpoints(eps []Endpoint) []Endpoint {
	if len(eps) == 0 {
		return nil
	}
	out := make([]Endpoint, len(eps))
	for i, ep := range eps {
		ep = normalizeEndpoint(ep)
		ep.Priority = EndpointPriority(ep)
		out[i] = ep
	}
	slices.SortStableFunc(out, func(a, b Endpoint) int {
		if c := cmp.Compare(b.Priority, a.Priority); c != 0 {
			return c
		}
		if !a.LastSuccess.Equal(b.LastSuccess) {
			if a.LastSuccess.After(b.LastSuccess) {
				return -1
			}
			return 1
		}
		if !a.LastSeen.Equal(b.LastSeen) {
			if a.LastSeen.After(b.LastSeen) {
				return -1
			}
			return 1
		}
		if c := cmp.Compare(a.Host, b.Host); c != 0 {
			return c
		}
		if c := cmp.Compare(a.Port, b.Port); c != 0 {
			return c
		}
		return cmp.Compare(a.ResourcePath, b.ResourcePath)
	})
	return out
}

// Graph maintains an in-memory 6-tier Printer Identity Graph.
// Graph itself is not synchronized; wrap with Store for concurrent access and persistence.
type Graph struct {
	records map[string]*PrinterRecord
}

// NewGraph constructs a Graph initialized with optional existing records.
func NewGraph(records ...PrinterRecord) *Graph {
	g := &Graph{
		records: make(map[string]*PrinterRecord, len(records)),
	}
	for _, rec := range records {
		g.Upsert(rec)
	}
	return g
}

// Get returns a defensive copy of the record with the given ID.
func (g *Graph) Get(id string) (PrinterRecord, bool) {
	rec, ok := g.records[id]
	if !ok {
		return PrinterRecord{}, false
	}
	return *cloneRecord(rec), true
}

// List returns all printer records sorted deterministically by ID.
func (g *Graph) List() []PrinterRecord {
	if len(g.records) == 0 {
		return []PrinterRecord{}
	}
	ids := g.sortedIDs()
	out := make([]PrinterRecord, 0, len(ids))
	for _, id := range ids {
		out = append(out, *cloneRecord(g.records[id]))
	}
	return out
}

// ListPaired returns all paired printer records sorted deterministically by ID.
func (g *Graph) ListPaired() []PrinterRecord {
	ids := g.sortedIDs()
	out := make([]PrinterRecord, 0, len(ids))
	for _, id := range ids {
		rec := g.records[id]
		if rec.Paired {
			out = append(out, *cloneRecord(rec))
		}
	}
	return out
}

// Upsert normalizes and inserts or replaces a PrinterRecord by ID.
func (g *Graph) Upsert(rec PrinterRecord) PrinterRecord {
	c := cloneRecord(&rec)
	c.Identity = normalizeIdentity(c.Identity)
	c.PinnedSPKI = NormalizeSPKI(c.PinnedSPKI)
	c.DisplayName = cleanDisplayString(c.DisplayName)
	c.OSQueueName = cleanDisplayString(c.OSQueueName)
	if len(c.Endpoints) > 0 {
		c.Endpoints = RankEndpoints(c.Endpoints)
	}
	if c.ID == "" {
		var firstEp Endpoint
		if len(c.Endpoints) > 0 {
			firstEp = c.Endpoints[0]
		}
		c.ID = g.uniqueSlug(c.Identity, firstEp)
	}
	if c.DisplayName == "" {
		var firstEp Endpoint
		if len(c.Endpoints) > 0 {
			firstEp = c.Endpoints[0]
		}
		c.DisplayName = defaultDisplayName(c.Identity, firstEp, c.ID)
	}
	now := time.Now().UTC()
	if c.CreatedAt.IsZero() {
		if existing, ok := g.records[c.ID]; ok && !existing.CreatedAt.IsZero() {
			c.CreatedAt = existing.CreatedAt
		} else {
			c.CreatedAt = now
		}
	} else {
		c.CreatedAt = c.CreatedAt.UTC()
	}
	if c.UpdatedAt.IsZero() {
		c.UpdatedAt = now
	} else {
		c.UpdatedAt = c.UpdatedAt.UTC()
	}
	g.records[c.ID] = c
	return *cloneRecord(c)
}

// Delete removes a printer record by ID, returning true if it existed.
func (g *Graph) Delete(id string) bool {
	if _, ok := g.records[id]; !ok {
		return false
	}
	delete(g.records, id)
	return true
}

// Match resolves an incoming Observation against existing records using the
// 6-tier Identity Graph:
//
//	Tier 1: Exact normalized printer-uuid
//	Tier 2: Exact normalized hardware serial (min len 4, non-placeholder)
//	Tier 3: Normalized MAC address intersection
//	Tier 4: Exact normalized wsd_uuid
//	Tier 5: Exact normalized tls_spki_sha256 (matched against PinnedSPKI or Identity)
//	Tier 6: Unambiguous soft key (MDNSInstance + MakeAndModel + Hostname)
//
// Collision Safety: If Tier 1 (UUID) is present on both obs and a candidate record
// and they disagree, that record is strictly excluded across all tiers.
func (g *Graph) Match(obs Observation) (record *PrinterRecord, tier int, ambiguous bool) {
	rec, tier, amb := g.matchInternal(obs)
	if rec == nil {
		return nil, tier, amb
	}
	return cloneRecord(rec), tier, amb
}

func (g *Graph) matchInternal(obs Observation) (record *PrinterRecord, tier int, ambiguous bool) {
	if len(g.records) == 0 {
		return nil, 0, false
	}

	obsID := normalizeIdentity(obs.Identity)
	ids := g.sortedIDs()

	// Pre-filter eligible records enforcing Tier 1 UUID collision safety.
	eligible := make([]*PrinterRecord, 0, len(ids))
	for _, id := range ids {
		rec := g.records[id]
		recUUID := NormalizeUUID(rec.Identity.UUID)
		if obsID.UUID != "" && recUUID != "" && obsID.UUID != recUUID {
			continue
		}
		eligible = append(eligible, rec)
	}
	if len(eligible) == 0 {
		return nil, 0, false
	}

	// Tier 1: Exact normalized printer-uuid.
	if obsID.UUID != "" {
		var matches []*PrinterRecord
		for _, rec := range eligible {
			if NormalizeUUID(rec.Identity.UUID) == obsID.UUID {
				matches = append(matches, rec)
			}
		}
		if rec, amb, handled := resolveMatches(matches, 1); handled {
			return rec, 1, amb
		}
	}

	// Tier 2: Exact normalized hardware serial.
	if obsID.Serial != "" {
		var matches []*PrinterRecord
		for _, rec := range eligible {
			if NormalizeSerial(rec.Identity.Serial) == obsID.Serial {
				matches = append(matches, rec)
			}
		}
		if rec, amb, handled := resolveMatches(matches, 2); handled {
			return rec, 2, amb
		}
	}

	// For Tiers 3-6, also exclude records with an explicitly conflicting hardware serial.
	nonConflicting := eligible[:0]
	for _, rec := range eligible {
		recSerial := NormalizeSerial(rec.Identity.Serial)
		if obsID.Serial != "" && recSerial != "" && obsID.Serial != recSerial {
			continue
		}
		nonConflicting = append(nonConflicting, rec)
	}
	if len(nonConflicting) == 0 {
		return nil, 0, false
	}

	// Tier 3: Normalized MAC address intersection.
	if len(obsID.MACs) > 0 {
		var matches []*PrinterRecord
		for _, rec := range nonConflicting {
			if macsIntersect(obsID.MACs, NormalizeMACs(rec.Identity.MACs)) {
				matches = append(matches, rec)
			}
		}
		if rec, amb, handled := resolveMatches(matches, 3); handled {
			return rec, 3, amb
		}
	}

	// Tier 4: Exact normalized wsd_uuid.
	if obsID.WSDUUID != "" {
		var matches []*PrinterRecord
		for _, rec := range nonConflicting {
			if NormalizeUUID(rec.Identity.WSDUUID) == obsID.WSDUUID {
				matches = append(matches, rec)
			}
		}
		if rec, amb, handled := resolveMatches(matches, 4); handled {
			return rec, 4, amb
		}
	}

	// Tier 5: Exact normalized tls_spki_sha256 (pinned or observed SPKI).
	if obsID.TLSSPKISHA256 != "" {
		var matches []*PrinterRecord
		for _, rec := range nonConflicting {
			pinned := NormalizeSPKI(rec.PinnedSPKI)
			observed := NormalizeSPKI(rec.Identity.TLSSPKISHA256)
			if (pinned != "" && pinned == obsID.TLSSPKISHA256) ||
				(observed != "" && observed == obsID.TLSSPKISHA256) {
				matches = append(matches, rec)
			}
		}
		if rec, amb, handled := resolveMatches(matches, 5); handled {
			return rec, 5, amb
		}
	}

	// Tier 6: Soft key (MDNSInstance + MakeAndModel + Hostname), unambiguous only.
	if hasSoftKey(obsID) {
		var matches []*PrinterRecord
		for _, rec := range nonConflicting {
			if softKeyMatches(obsID, rec.Identity) {
				matches = append(matches, rec)
			}
		}
		if len(matches) == 1 {
			return matches[0], 6, false
		}
		if len(matches) >= 2 {
			return nil, 6, true
		}
	}

	return nil, 0, false
}

// resolveMatches disambiguates Tier 1-5 matches: single match wins; if multiple
// records match, prefer a unique paired record; otherwise flag ambiguity.
func resolveMatches(matches []*PrinterRecord, _ int) (*PrinterRecord, bool, bool) {
	switch len(matches) {
	case 0:
		return nil, false, false
	case 1:
		return matches[0], false, true
	default:
		var paired []*PrinterRecord
		for _, rec := range matches {
			if rec.Paired {
				paired = append(paired, rec)
			}
		}
		if len(paired) == 1 {
			return paired[0], false, true
		}
		return nil, true, true
	}
}

// MergeObservation matches an Observation against the Identity Graph and either
// updates the matched record or inserts a new discovered record.
//
// When ambiguous is true, no record is modified or created to guarantee zero
// cross-contamination between printers sharing a soft key.
func (g *Graph) MergeObservation(obs Observation) (rec *PrinterRecord, ipChanged bool, endpointAdded bool, ambiguous bool) {
	out, _, ipChanged, endpointAdded, ambiguous, _ := g.mergeObservationDetailed(obs)
	return out, ipChanged, endpointAdded, ambiguous
}

func (g *Graph) mergeObservationDetailed(obs Observation) (rec *PrinterRecord, matchTier int, ipChanged bool, endpointAdded bool, ambiguous bool, created bool) {
	now := obs.ObservedAt
	if now.IsZero() {
		now = time.Now().UTC()
	} else {
		now = now.UTC()
	}

	obsID := normalizeIdentity(obs.Identity)
	hasEndpoint := strings.TrimSpace(obs.Endpoint.Host) != ""
	var normEp Endpoint
	if hasEndpoint {
		normEp = normalizeEndpoint(obs.Endpoint)
		if normEp.LastSeen.IsZero() {
			normEp.LastSeen = now
		}
		normEp.Priority = EndpointPriority(normEp)
	}

	matched, tier, amb := g.matchInternal(obs)
	if amb {
		return nil, tier, false, false, true, false
	}

	if matched == nil {
		id := g.uniqueSlug(obsID, normEp)
		createdRec := &PrinterRecord{
			ID:          id,
			DisplayName: defaultDisplayName(obsID, normEp, id),
			Paired:      false,
			Identity:    obsID,
			Quirks:      DefaultQuirksForModel(obsID.MakeAndModel),
			CreatedAt:   now,
			UpdatedAt:   now,
		}
		if hasEndpoint {
			createdRec.Endpoints = RankEndpoints([]Endpoint{normEp})
			endpointAdded = true
		}
		if obs.Capabilities != nil {
			mergeCapabilities(&createdRec.Capabilities, obs.Capabilities)
		}
		g.records[createdRec.ID] = createdRec
		return cloneRecord(createdRec), 0, false, endpointAdded, false, true
	}

	// CSO-01: Whenever an existing record has an established IPPS TLS SPKI pin,
	// refuse to merge or add any non-IPPS (ipp, raw9100, lpr515) endpoint onto
	// that record. Unauthenticated mDNS/WSD plaintext announcements must never
	// downgrade or hijack a pinned IPPS printer.
	if hasEndpoint && NormalizeSPKI(matched.PinnedSPKI) != "" && normEp.Transport != TransportIPPS {
		return cloneRecord(matched), tier, false, false, false, false
	}

	// Merge into existing matched record while preserving ID, Paired, OSQueueName, PinnedSPKI, CreatedAt.
	prevModel := matched.Identity.MakeAndModel
	mergeIdentity(&matched.Identity, obsID, matched.PinnedSPKI)

	if prevModel == "" && matched.Identity.MakeAndModel != "" {
		applyQuirkDefaults(&matched.Quirks, DefaultQuirksForModel(matched.Identity.MakeAndModel))
	}
	if matched.DisplayName == "" || isIPOnlyName(matched.DisplayName) {
		if candidate := defaultDisplayName(matched.Identity, normEp, matched.ID); candidate != "" && !isIPOnlyName(candidate) {
			matched.DisplayName = candidate
		}
	}

	if hasEndpoint {
		ipChanged, endpointAdded = mergeEndpoint(&matched.Endpoints, normEp)
		matched.Endpoints = matched.RankedEndpoints()
	}

	if obs.Capabilities != nil {
		mergeCapabilities(&matched.Capabilities, obs.Capabilities)
	}

	matched.UpdatedAt = now
	return cloneRecord(matched), tier, ipChanged, endpointAdded, false, false
}

// MarkEndpointSuccess records a successful connection/job on an endpoint,
// resets its consecutive FailureCount, and re-ranks endpoints.
func (g *Graph) MarkEndpointSuccess(id string, ep Endpoint, at time.Time) bool {
	rec, ok := g.records[id]
	if !ok {
		return false
	}
	if at.IsZero() {
		at = time.Now().UTC()
	} else {
		at = at.UTC()
	}
	target := normalizeEndpoint(ep)
	found := false
	for i := range rec.Endpoints {
		if sameEndpointSlot(rec.Endpoints[i], target) {
			if at.After(rec.Endpoints[i].LastSuccess) {
				rec.Endpoints[i].LastSuccess = at
			}
			if at.After(rec.Endpoints[i].LastSeen) {
				rec.Endpoints[i].LastSeen = at
			}
			rec.Endpoints[i].FailureCount = 0
			found = true
			break
		}
	}
	if !found && target.Host != "" && (NormalizeSPKI(rec.PinnedSPKI) == "" || target.Transport == TransportIPPS) {
		target.LastSeen = at
		target.LastSuccess = at
		target.FailureCount = 0
		rec.Endpoints = append(rec.Endpoints, target)
	}
	rec.Endpoints = rec.RankedEndpoints()
	rec.UpdatedAt = at
	return true
}

// MarkEndpointFailure increments an endpoint's consecutive failure count and re-ranks endpoints.
func (g *Graph) MarkEndpointFailure(id string, ep Endpoint, at time.Time) bool {
	rec, ok := g.records[id]
	if !ok {
		return false
	}
	if at.IsZero() {
		at = time.Now().UTC()
	} else {
		at = at.UTC()
	}
	target := normalizeEndpoint(ep)
	for i := range rec.Endpoints {
		if sameEndpointSlot(rec.Endpoints[i], target) {
			rec.Endpoints[i].FailureCount++
			rec.Endpoints = rec.RankedEndpoints()
			rec.UpdatedAt = at
			return true
		}
	}
	return false
}

// DefaultQuirksForModel returns known firmware quirk defaults for a printer make/model.
func DefaultQuirksForModel(makeAndModel string) QuirkProfile {
	lower := strings.ToLower(strings.TrimSpace(makeAndModel))
	if lower == "" {
		return QuirkProfile{}
	}

	var q QuirkProfile
	switch {
	case hasToken(lower, "hp") ||
		strings.Contains(lower, "hewlett-packard") ||
		strings.Contains(lower, "smart tank") ||
		strings.Contains(lower, "deskjet") ||
		strings.Contains(lower, "officejet") ||
		strings.Contains(lower, "laserjet") ||
		hasToken(lower, "envy"):
		q.DisableExpect100Continue = true
		q.ForceBufferedContentLength = true
		q.ForceConnectionClose = true
		if strings.Contains(lower, "smart tank") ||
			strings.Contains(lower, "deskjet") ||
			strings.Contains(lower, "officejet") ||
			hasToken(lower, "envy") {
			q.WakeRetryDelayMS = 6000
		}
	case hasToken(lower, "brother"):
		q.DisableExpect100Continue = true
		q.ForceBufferedContentLength = true
	case hasToken(lower, "canon") ||
		strings.Contains(lower, "pixma") ||
		strings.Contains(lower, "maxify") ||
		strings.Contains(lower, "imageclass"):
		q.DisableExpect100Continue = true
		q.ForceConnectionClose = true
	case hasToken(lower, "epson") ||
		strings.Contains(lower, "ecotank") ||
		strings.Contains(lower, "workforce"):
		q.DisableExpect100Continue = true
	case hasToken(lower, "pantum"):
		q.DisableExpect100Continue = true
	}
	return q
}

func applyQuirkDefaults(dst *QuirkProfile, def QuirkProfile) {
	if def.DisableExpect100Continue {
		dst.DisableExpect100Continue = true
	}
	if def.ForceBufferedContentLength {
		dst.ForceBufferedContentLength = true
	}
	if def.ForceConnectionClose {
		dst.ForceConnectionClose = true
	}
	if def.ForceIPP11 {
		dst.ForceIPP11 = true
	}
	if def.DisableCreateJob {
		dst.DisableCreateJob = true
	}
	if dst.WakeRetryDelayMS == 0 && def.WakeRetryDelayMS > 0 {
		dst.WakeRetryDelayMS = def.WakeRetryDelayMS
	}
	if dst.SheetBackOverride == "" && def.SheetBackOverride != "" {
		dst.SheetBackOverride = def.SheetBackOverride
	}
	if dst.PreferredFormat == "" && def.PreferredFormat != "" {
		dst.PreferredFormat = def.PreferredFormat
	}
}

// --- Normalization Helpers ---

// NormalizeUUID normalizes an IPP/mDNS/WSD UUID to lowercase without "urn:uuid:" or braces.
// Returns "" for empty or known placeholder all-zero/all-F UUIDs.
func NormalizeUUID(s string) string {
	s = strings.TrimSpace(strings.ToLower(s))
	s = strings.TrimPrefix(s, "urn:uuid:")
	s = strings.TrimPrefix(s, "{")
	s = strings.TrimSuffix(s, "}")
	s = strings.TrimSpace(s)
	if s == "" {
		return ""
	}
	// Format bare 32-hex UUIDs into canonical 8-4-4-4-12 form.
	if len(s) == 32 && isHexString(s) {
		s = s[0:8] + "-" + s[8:12] + "-" + s[12:16] + "-" + s[16:20] + "-" + s[20:32]
	}
	if s == "00000000-0000-0000-0000-000000000000" || s == "ffffffff-ffff-ffff-ffff-ffffffffffff" {
		return ""
	}
	return s
}

var bogusSerials = map[string]struct{}{
	"unknown":                {},
	"n/a":                    {},
	"na":                     {},
	"none":                   {},
	"null":                   {},
	"nil":                    {},
	"default":                {},
	"serial":                 {},
	"serialnumber":           {},
	"serial number":          {},
	"not available":          {},
	"not supported":          {},
	"not specified":          {},
	"invalid":                {},
	"unassigned":             {},
	"test":                   {},
	"dummy":                  {},
	"to be filled by o.e.m.": {},
	"1234":                   {},
	"12345":                  {},
	"123456":                 {},
	"12345678":               {},
	"123456789":              {},
	"1234567890":             {},
	"0123456789":             {},
}

// NormalizeSerial trims and uppercases a hardware serial number, returning ""
// if it is shorter than 4 characters or matches a known bogus placeholder.
func NormalizeSerial(s string) string {
	s = strings.TrimFunc(s, func(r rune) bool {
		return unicode.IsSpace(r) || r == 0 || unicode.IsControl(r)
	})
	if len(s) < 4 {
		return ""
	}
	lower := strings.ToLower(s)
	if _, bogus := bogusSerials[lower]; bogus {
		return ""
	}
	hasAlnum := false
	allSame := true
	var first rune
	for i, r := range lower {
		if i == 0 {
			first = r
		} else if r != first {
			allSame = false
		}
		if (r >= 'a' && r <= 'z') || (r >= '0' && r <= '9') {
			hasAlnum = true
		}
	}
	if !hasAlnum || allSame {
		return ""
	}
	return strings.ToUpper(s)
}

// NormalizeMAC parses a 6-byte Ethernet MAC address into canonical lowercase
// "aa:bb:cc:dd:ee:ff" format. Returns "" for invalid, zero, broadcast, multicast,
// or dummy locally-administered zero ("02:00:00:00:00:00") addresses.
func NormalizeMAC(s string) string {
	s = strings.TrimSpace(strings.ToLower(s))
	if s == "" {
		return ""
	}
	var hw net.HardwareAddr
	if len(s) == 12 && isHexString(s) {
		b, err := hex.DecodeString(s)
		if err != nil || len(b) != 6 {
			return ""
		}
		hw = net.HardwareAddr(b)
	} else {
		parsed, err := net.ParseMAC(s)
		if err != nil || len(parsed) != 6 {
			return ""
		}
		hw = parsed
	}
	// Reject all-zero, broadcast, multicast (LSB of byte 0 == 1), and dummy LAA zero.
	if hw[0] == 0 && hw[1] == 0 && hw[2] == 0 && hw[3] == 0 && hw[4] == 0 && hw[5] == 0 {
		return ""
	}
	if hw[0] == 0xff && hw[1] == 0xff && hw[2] == 0xff && hw[3] == 0xff && hw[4] == 0xff && hw[5] == 0xff {
		return ""
	}
	if hw[0]&0x01 != 0 {
		return ""
	}
	if hw[0] == 0x02 && hw[1] == 0 && hw[2] == 0 && hw[3] == 0 && hw[4] == 0 && hw[5] == 0 {
		return ""
	}
	return hw.String()
}

// NormalizeMACs normalizes, deduplicates, and sorts a slice of MAC addresses.
func NormalizeMACs(macs []string) []string {
	if len(macs) == 0 {
		return nil
	}
	seen := make(map[string]struct{}, len(macs))
	out := make([]string, 0, len(macs))
	for _, m := range macs {
		norm := NormalizeMAC(m)
		if norm == "" {
			continue
		}
		if _, exists := seen[norm]; !exists {
			seen[norm] = struct{}{}
			out = append(out, norm)
		}
	}
	if len(out) == 0 {
		return nil
	}
	slices.Sort(out)
	return out
}

// NormalizeSPKI normalizes a SHA-256 SPKI fingerprint string to lowercase without prefix.
func NormalizeSPKI(s string) string {
	s = strings.TrimSpace(strings.ToLower(s))
	s = strings.TrimPrefix(s, "sha256:")
	s = strings.TrimPrefix(s, "sha-256:")
	s = strings.ReplaceAll(s, ":", "")
	return strings.TrimSpace(s)
}

// ValidSlug reports whether s satisfies the S11 queue slug allowlist: ^[a-z0-9][a-z0-9-]{0,47}$.
func ValidSlug(s string) bool {
	if len(s) == 0 || len(s) > 48 {
		return false
	}
	for i := 0; i < len(s); i++ {
		c := s[i]
		isAlnum := (c >= 'a' && c <= 'z') || (c >= '0' && c <= '9')
		if i == 0 && !isAlnum {
			return false
		}
		if !isAlnum && c != '-' {
			return false
		}
	}
	return true
}

// GenerateSlug deterministically creates a stable slug matching ^[a-z0-9][a-z0-9-]{0,47}$.
func GenerateSlug(id PrinterIdentity, ep Endpoint) string {
	id = normalizeIdentity(id)
	label := id.MakeAndModel
	if label == "" {
		label = id.MDNSInstance
	}
	if label == "" {
		label = id.Hostname
	}
	if label == "" {
		label = "printer"
	}

	prefix := slugify(label)
	if prefix == "" {
		prefix = "printer"
	}

	// Pick strongest stable anchor for deterministic 8-hex-char suffix.
	var anchor string
	switch {
	case id.UUID != "":
		anchor = "uuid:" + id.UUID
	case id.Serial != "":
		anchor = "serial:" + id.Serial
	case len(id.MACs) > 0:
		anchor = "mac:" + id.MACs[0]
	case id.WSDUUID != "":
		anchor = "wsd:" + id.WSDUUID
	case id.TLSSPKISHA256 != "":
		anchor = "spki:" + id.TLSSPKISHA256
	default:
		anchor = fmt.Sprintf("soft:%s|%s|%s|%s:%d",
			normalizeSoftInstance(id.MDNSInstance),
			normalizeSoftText(id.MakeAndModel),
			normalizeSoftHost(id.Hostname),
			normalizeHost(ep.Host),
			ep.Port,
		)
	}
	sum := sha256.Sum256([]byte(anchor))
	suffix := hex.EncodeToString(sum[:4]) // 8 hex chars

	// Leave room for "-" + 8-char suffix within 48-char limit (max 39 chars for prefix).
	if len(prefix) > 39 {
		prefix = strings.TrimRight(prefix[:39], "-")
	}
	if prefix == "" {
		prefix = "printer"
	}
	return prefix + "-" + suffix
}

func (g *Graph) uniqueSlug(id PrinterIdentity, ep Endpoint) string {
	base := GenerateSlug(id, ep)
	if _, exists := g.records[base]; !exists {
		return base
	}
	for n := 2; n < 10000; n++ {
		tail := "-" + strconv.Itoa(n)
		maxBase := 48 - len(tail)
		trimmed := base
		if len(trimmed) > maxBase {
			trimmed = strings.TrimRight(trimmed[:maxBase], "-")
		}
		candidate := trimmed + tail
		if _, exists := g.records[candidate]; !exists {
			return candidate
		}
	}
	// Fallback hash if somehow exhausted.
	sum := sha256.Sum256([]byte(fmt.Sprintf("%s-%d", base, time.Now().UnixNano())))
	return "printer-" + hex.EncodeToString(sum[:8])
}

// --- Internal Helpers ---

func (g *Graph) sortedIDs() []string {
	ids := make([]string, 0, len(g.records))
	for id := range g.records {
		ids = append(ids, id)
	}
	slices.Sort(ids)
	return ids
}

func normalizeTransport(t TransportKind) TransportKind {
	return TransportKind(strings.ToLower(strings.TrimSpace(string(t))))
}

func normalizeHost(host string) string {
	h := strings.TrimSpace(host)
	h = strings.TrimPrefix(h, "[")
	h = strings.TrimSuffix(h, "]")
	if addr, err := netip.ParseAddr(h); err == nil {
		if addr.Is4In6() {
			addr = addr.Unmap()
		}
		return addr.String()
	}
	return strings.TrimSuffix(strings.ToLower(h), ".")
}

func normalizeResourcePath(rp string) string {
	return strings.TrimLeft(strings.TrimSpace(rp), "/")
}

func normalizeEndpoint(ep Endpoint) Endpoint {
	ep.Transport = normalizeTransport(ep.Transport)
	ep.Host = normalizeHost(ep.Host)
	if ep.Port == 0 {
		ep.Port = ep.Transport.DefaultPort()
	}
	ep.ResourcePath = normalizeResourcePath(ep.ResourcePath)
	if !ep.LastSeen.IsZero() {
		ep.LastSeen = ep.LastSeen.UTC()
	}
	if !ep.LastSuccess.IsZero() {
		ep.LastSuccess = ep.LastSuccess.UTC()
	}
	if ep.FailureCount < 0 {
		ep.FailureCount = 0
	}
	return ep
}

func hostAddrRank(host string) int {
	h := strings.Trim(strings.TrimSpace(host), "[]")
	addr, err := netip.ParseAddr(h)
	if err != nil {
		return 0
	}
	if addr.Is4In6() {
		addr = addr.Unmap()
	}
	if addr.Is4() {
		if addr.IsLinkLocalUnicast() {
			return 20
		}
		return 40
	}
	if addr.IsLinkLocalUnicast() {
		return 10
	}
	return 30
}

func hostFamily(host string) string {
	h := strings.Trim(strings.TrimSpace(host), "[]")
	addr, err := netip.ParseAddr(h)
	if err != nil {
		return "name"
	}
	if addr.Is4In6() {
		addr = addr.Unmap()
	}
	if addr.Is4() {
		return "v4"
	}
	return "v6"
}

func sameEndpointSlot(a, b Endpoint) bool {
	return normalizeTransport(a.Transport) == normalizeTransport(b.Transport) &&
		strings.EqualFold(normalizeHost(a.Host), normalizeHost(b.Host)) &&
		a.Port == b.Port &&
		normalizeResourcePath(a.ResourcePath) == normalizeResourcePath(b.ResourcePath)
}

func mergeEndpoint(endpoints *[]Endpoint, incoming Endpoint) (ipChanged bool, endpointAdded bool) {
	existingHosts := make(map[string]struct{}, len(*endpoints))
	existingFamilies := make(map[string]struct{}, len(*endpoints))
	for _, ep := range *endpoints {
		h := strings.ToLower(normalizeHost(ep.Host))
		if h != "" {
			existingHosts[h] = struct{}{}
			existingFamilies[hostFamily(h)] = struct{}{}
		}
	}

	for i := range *endpoints {
		if sameEndpointSlot((*endpoints)[i], incoming) {
			if incoming.LastSeen.After((*endpoints)[i].LastSeen) {
				(*endpoints)[i].LastSeen = incoming.LastSeen
			}
			if !incoming.LastSuccess.IsZero() && incoming.LastSuccess.After((*endpoints)[i].LastSuccess) {
				(*endpoints)[i].LastSuccess = incoming.LastSuccess
				(*endpoints)[i].FailureCount = 0
			}
			return false, false
		}
	}

	// New endpoint tuple.
	inHost := strings.ToLower(incoming.Host)
	inFamily := hostFamily(inHost)
	if len(existingHosts) > 0 {
		if _, seenHost := existingHosts[inHost]; !seenHost {
			if _, seenFam := existingFamilies[inFamily]; seenFam {
				ipChanged = true
			}
		}
	}
	*endpoints = append(*endpoints, incoming)
	return ipChanged, true
}

func normalizeIdentity(id PrinterIdentity) PrinterIdentity {
	return PrinterIdentity{
		UUID:          NormalizeUUID(id.UUID),
		Serial:        NormalizeSerial(id.Serial),
		MACs:          NormalizeMACs(id.MACs),
		WSDUUID:       NormalizeUUID(id.WSDUUID),
		TLSSPKISHA256: NormalizeSPKI(id.TLSSPKISHA256),
		MakeAndModel:  cleanDisplayString(id.MakeAndModel),
		MDNSInstance:  cleanDisplayString(id.MDNSInstance),
		Hostname:      normalizeHost(id.Hostname),
	}
}

func mergeIdentity(dst *PrinterIdentity, obs PrinterIdentity, pinnedSPKI string) {
	if dst.UUID == "" && obs.UUID != "" {
		dst.UUID = obs.UUID
	}
	if dst.Serial == "" && obs.Serial != "" {
		dst.Serial = obs.Serial
	}
	if len(obs.MACs) > 0 {
		combined := make([]string, 0, len(dst.MACs)+len(obs.MACs))
		combined = append(combined, dst.MACs...)
		combined = append(combined, obs.MACs...)
		dst.MACs = NormalizeMACs(combined)
	}
	if dst.WSDUUID == "" && obs.WSDUUID != "" {
		dst.WSDUUID = obs.WSDUUID
	}
	if obs.TLSSPKISHA256 != "" {
		pinned := NormalizeSPKI(pinnedSPKI)
		if pinned == "" || obs.TLSSPKISHA256 == pinned {
			dst.TLSSPKISHA256 = obs.TLSSPKISHA256
		}
	}
	if dst.MakeAndModel == "" && obs.MakeAndModel != "" {
		dst.MakeAndModel = obs.MakeAndModel
	}
	if obs.MDNSInstance != "" {
		dst.MDNSInstance = obs.MDNSInstance
	}
	if obs.Hostname != "" {
		dst.Hostname = obs.Hostname
	}
}

func mergeCapabilities(dst *Capabilities, src *Capabilities) {
	if src == nil {
		return
	}
	if len(src.DocumentFormats) > 0 {
		dst.DocumentFormats = slices.Clone(src.DocumentFormats)
		dst.NativePDF = src.NativePDF || containsFold(src.DocumentFormats, "application/pdf")
	} else if src.NativePDF {
		dst.NativePDF = true
	}
	if len(src.ColorModes) > 0 {
		dst.ColorModes = slices.Clone(src.ColorModes)
	}
	if len(src.SidesSupported) > 0 {
		dst.SidesSupported = slices.Clone(src.SidesSupported)
		dst.NativeDuplex = src.NativeDuplex || hasDuplexSide(src.SidesSupported)
	} else if src.NativeDuplex {
		dst.NativeDuplex = true
	}
	if len(src.MediaSupported) > 0 {
		dst.MediaSupported = slices.Clone(src.MediaSupported)
	}
	if src.MediaDefault != "" {
		dst.MediaDefault = src.MediaDefault
	}
	if len(src.ResolutionsDPI) > 0 {
		dst.ResolutionsDPI = slices.Clone(src.ResolutionsDPI)
	}
	if src.MaxCopies > 0 {
		dst.MaxCopies = src.MaxCopies
	}
	if src.SheetBack != "" {
		dst.SheetBack = src.SheetBack
	}
	if len(src.URFSupported) > 0 {
		dst.URFSupported = slices.Clone(src.URFSupported)
	}
	if len(src.PWGRasterSpaces) > 0 {
		dst.PWGRasterSpaces = slices.Clone(src.PWGRasterSpaces)
	}
	if src.SupportsCreateJob != nil {
		v := *src.SupportsCreateJob
		dst.SupportsCreateJob = &v
	}
}

func macsIntersect(a, b []string) bool {
	if len(a) == 0 || len(b) == 0 {
		return false
	}
	for _, x := range a {
		for _, y := range b {
			if x == y {
				return true
			}
		}
	}
	return false
}

func hasSoftKey(id PrinterIdentity) bool {
	return normalizeSoftInstance(id.MDNSInstance) != "" ||
		normalizeSoftText(id.MakeAndModel) != "" ||
		normalizeSoftHost(id.Hostname) != ""
}

func softKeyMatches(obs, rec PrinterIdentity) bool {
	oInst, rInst := normalizeSoftInstance(obs.MDNSInstance), normalizeSoftInstance(rec.MDNSInstance)
	oModel, rModel := normalizeSoftText(obs.MakeAndModel), normalizeSoftText(rec.MakeAndModel)
	oHost, rHost := normalizeSoftHost(obs.Hostname), normalizeSoftHost(rec.Hostname)

	matchedFields := 0
	if oInst != "" && rInst != "" {
		if oInst != rInst {
			return false
		}
		matchedFields++
	}
	if oModel != "" && rModel != "" {
		if oModel != rModel {
			return false
		}
		matchedFields++
	}
	if oHost != "" && rHost != "" {
		if oHost != rHost {
			return false
		}
		matchedFields++
	}
	return matchedFields > 0
}

// normalizeSoftInstance normalizes an mDNS instance name, stripping mutable
// Bonjour collision counters such as " (2)" or " (3)".
func normalizeSoftInstance(s string) string {
	s = normalizeSoftText(s)
	if strings.HasSuffix(s, ")") {
		if idx := strings.LastIndex(s, " ("); idx > 0 {
			num := s[idx+2 : len(s)-1]
			if len(num) > 0 && isDigits(num) {
				s = strings.TrimSpace(s[:idx])
			}
		}
	}
	return s
}

func normalizeSoftText(s string) string {
	s = strings.ToLower(strings.TrimSpace(s))
	if s == "" {
		return ""
	}
	return strings.Join(strings.Fields(s), " ")
}

func normalizeSoftHost(s string) string {
	s = strings.TrimSuffix(strings.ToLower(strings.TrimSpace(s)), ".")
	s = strings.TrimSuffix(s, ".local")
	return s
}

func cleanDisplayString(s string) string {
	s = strings.Map(func(r rune) rune {
		if unicode.IsControl(r) {
			return -1
		}
		// Strip Unicode bidi override / isolate characters.
		if (r >= 0x202A && r <= 0x202E) || (r >= 0x2066 && r <= 0x2069) || r == 0x200E || r == 0x200F {
			return -1
		}
		return r
	}, s)
	return strings.TrimSpace(s)
}

func defaultDisplayName(id PrinterIdentity, ep Endpoint, fallbackID string) string {
	switch {
	case id.MakeAndModel != "":
		return id.MakeAndModel
	case id.MDNSInstance != "":
		return id.MDNSInstance
	case id.Hostname != "":
		return id.Hostname
	case ep.Host != "":
		return ep.Host
	default:
		return fallbackID
	}
}

func isIPOnlyName(s string) bool {
	_, err := netip.ParseAddr(strings.Trim(strings.TrimSpace(s), "[]"))
	return err == nil
}

func slugify(s string) string {
	var b strings.Builder
	b.Grow(len(s))
	prevHyphen := true
	for _, r := range strings.ToLower(s) {
		switch {
		case (r >= 'a' && r <= 'z') || (r >= '0' && r <= '9'):
			b.WriteRune(r)
			prevHyphen = false
		default:
			if !prevHyphen {
				b.WriteByte('-')
				prevHyphen = true
			}
		}
	}
	return strings.Trim(b.String(), "-")
}

func hasToken(lower, token string) bool {
	start := 0
	for {
		idx := strings.Index(lower[start:], token)
		if idx < 0 {
			return false
		}
		pos := start + idx
		leftOK := pos == 0 || !isASCIIAlnum(lower[pos-1])
		rightPos := pos + len(token)
		rightOK := rightPos == len(lower) || !isASCIIAlnum(lower[rightPos])
		if leftOK && rightOK {
			return true
		}
		start = pos + 1
	}
}

func isASCIIAlnum(b byte) bool {
	return (b >= 'a' && b <= 'z') || (b >= '0' && b <= '9')
}

func isHexString(s string) bool {
	for i := 0; i < len(s); i++ {
		c := s[i]
		if !((c >= '0' && c <= '9') || (c >= 'a' && c <= 'f') || (c >= 'A' && c <= 'F')) {
			return false
		}
	}
	return true
}

func isDigits(s string) bool {
	for i := 0; i < len(s); i++ {
		if s[i] < '0' || s[i] > '9' {
			return false
		}
	}
	return true
}

func containsFold(list []string, target string) bool {
	for _, s := range list {
		if strings.EqualFold(strings.TrimSpace(s), target) {
			return true
		}
	}
	return false
}

func hasDuplexSide(sides []string) bool {
	for _, s := range sides {
		l := strings.ToLower(strings.TrimSpace(s))
		if strings.HasPrefix(l, "two-sided-") {
			return true
		}
	}
	return false
}

func cloneRecord(r *PrinterRecord) *PrinterRecord {
	if r == nil {
		return nil
	}
	cp := *r
	cp.Identity.MACs = slices.Clone(r.Identity.MACs)
	cp.Endpoints = slices.Clone(r.Endpoints)
	cp.Capabilities = r.Capabilities.Clone()
	return &cp
}

// Clone returns a deep copy of c with all slice and pointer fields cloned.
func (c Capabilities) Clone() Capabilities {
	cp := c
	cp.DocumentFormats = slices.Clone(c.DocumentFormats)
	cp.ColorModes = slices.Clone(c.ColorModes)
	cp.SidesSupported = slices.Clone(c.SidesSupported)
	cp.MediaSupported = slices.Clone(c.MediaSupported)
	cp.ResolutionsDPI = slices.Clone(c.ResolutionsDPI)
	cp.URFSupported = slices.Clone(c.URFSupported)
	cp.PWGRasterSpaces = slices.Clone(c.PWGRasterSpaces)
	if c.SupportsCreateJob != nil {
		v := *c.SupportsCreateJob
		cp.SupportsCreateJob = &v
	}
	return cp
}
