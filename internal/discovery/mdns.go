// Package discovery implements the 4-signal printer discovery and fast
// 3-stage relocation pipeline: pure-Go RFC 6762/6763 mDNS/DNS-SD (plus Windows
// dnsapi.dll supplement), WS-Discovery (UDP 3702), allowlisted read-only SNMP
// Printer-MIB, zero-admin OS ARP neighbor cache lookup, and bounded /24
// last-resort probing.
package discovery

import (
	"context"
	"encoding/binary"
	"errors"
	"fmt"
	"net"
	"net/netip"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/David-BOOM/OpenPrinterDriver/internal/identity"
	"github.com/David-BOOM/OpenPrinterDriver/internal/security"
)

const (
	// MDNSMulticastIPv4 is the RFC 6762 IPv4 link-local multicast address for mDNS.
	MDNSMulticastIPv4 = "224.0.0.251:5353"
	// MDNSMulticastIPv6 is the RFC 6762 IPv6 link-local multicast address for mDNS.
	MDNSMulticastIPv6 = "[ff02::fb]:5353"

	// Hard safety limits for untrusted LAN DNS/mDNS packets (S8).
	MaxDNSPacketSize      = 16 * 1024
	MaxDNSNameLen         = 255
	MaxDNSLabelLen        = 63
	MaxDNSCompressionHops = 16
	MaxDNSRecords         = 256
	MaxTXTRecordSize      = 1500
	MaxTXTValueLen        = 255

	// Standard DNS resource record types used in DNS-SD.
	DNSTypeA    uint16 = 1
	DNSTypePTR  uint16 = 12
	DNSTypeTXT  uint16 = 16
	DNSTypeAAAA uint16 = 28
	DNSTypeSRV  uint16 = 33

	dnsClassIN uint16 = 1
)

// DefaultMDNSServices lists the four DNS-SD printer service types browsed by default.
var DefaultMDNSServices = []string{
	"_ipps._tcp.local.",
	"_ipp._tcp.local.",
	"_pdl-datastream._tcp.local.",
	"_printer._tcp.local.",
}

var (
	ErrDNSPacketTooShort  = errors.New("discovery: DNS packet shorter than 12-byte header")
	ErrDNSPacketTooLarge  = errors.New("discovery: DNS packet exceeds 16 KiB safety cap")
	ErrDNSTooManyRecords  = errors.New("discovery: DNS packet exceeds max record count")
	ErrDNSCompressionLoop = errors.New("discovery: DNS compression pointer loop or hop limit exceeded")
	ErrDNSMalformedName   = errors.New("discovery: malformed DNS name or label")
	ErrDNSMalformedRDATA  = errors.New("discovery: malformed or truncated DNS RDATA")
)

// DNSHeader is the 12-byte RFC 1035 DNS message header.
type DNSHeader struct {
	ID      uint16
	Flags   uint16
	QDCount uint16
	ANCount uint16
	NSCount uint16
	ARCount uint16
}

// DNSQuestion represents a single DNS question entry.
type DNSQuestion struct {
	Name  string
	Type  uint16
	Class uint16
}

// DNSSRV holds parsed RFC 2782 SRV record fields.
type DNSSRV struct {
	Priority uint16
	Weight   uint16
	Port     uint16
	Target   string
}

// DNSResourceRecord holds a parsed DNS resource record.
type DNSResourceRecord struct {
	Name  string
	Type  uint16
	Class uint16
	TTL   uint32
	PTR   string
	SRV   *DNSSRV
	TXT   []string
	IP    netip.Addr
}

// DNSPacket represents a parsed DNS/mDNS message.
type DNSPacket struct {
	Header      DNSHeader
	Questions   []DNSQuestion
	Answers     []DNSResourceRecord
	Authorities []DNSResourceRecord
	Additionals []DNSResourceRecord
}

// MDNSTXT holds sanitized DNS-SD printer TXT record fields (RFC 6763 / PWG 5100.14).
type MDNSTXT struct {
	UUID         string
	MakeAndModel string
	PDLs         []string
	ResourcePath string
	Color        bool
	ColorSet     bool
	Duplex       bool
	DuplexSet    bool
	AdminURL     string
	USBModel     string
	USBMfg       string
	USBCMD       string
	MAC          string
	QTotal       int
	URF          []string
	Priority     int
	Note         string
	Raw          map[string]string
}

// MDNSOptions configures active/passive mDNS browsing and observation filtering.
type MDNSOptions struct {
	Services              []string
	Timeout               time.Duration
	AllowLoopbackForTests bool
	DisablePlatformBrowse bool
	ObservedAt            time.Time
}

// ParseDNSPacket decodes an untrusted DNS/mDNS UDP payload with strict packet-size,
// record-count, name-length, slice-bounds, and compression-pointer loop guards.
func ParseDNSPacket(raw []byte) (*DNSPacket, error) {
	if len(raw) < 12 {
		return nil, ErrDNSPacketTooShort
	}
	if len(raw) > MaxDNSPacketSize {
		return nil, fmt.Errorf("%w: %d bytes", ErrDNSPacketTooLarge, len(raw))
	}

	hdr := DNSHeader{
		ID:      binary.BigEndian.Uint16(raw[0:2]),
		Flags:   binary.BigEndian.Uint16(raw[2:4]),
		QDCount: binary.BigEndian.Uint16(raw[4:6]),
		ANCount: binary.BigEndian.Uint16(raw[6:8]),
		NSCount: binary.BigEndian.Uint16(raw[8:10]),
		ARCount: binary.BigEndian.Uint16(raw[10:12]),
	}
	totalRecords := int(hdr.QDCount) + int(hdr.ANCount) + int(hdr.NSCount) + int(hdr.ARCount)
	if totalRecords > MaxDNSRecords {
		return nil, fmt.Errorf("%w: %d", ErrDNSTooManyRecords, totalRecords)
	}

	pkt := &DNSPacket{
		Header:      hdr,
		Questions:   make([]DNSQuestion, 0, hdr.QDCount),
		Answers:     make([]DNSResourceRecord, 0, hdr.ANCount),
		Authorities: make([]DNSResourceRecord, 0, hdr.NSCount),
		Additionals: make([]DNSResourceRecord, 0, hdr.ARCount),
	}

	off := 12
	for i := 0; i < int(hdr.QDCount); i++ {
		name, next, err := decodeDNSName(raw, off)
		if err != nil {
			return nil, err
		}
		if next+4 > len(raw) {
			return nil, ErrDNSMalformedRDATA
		}
		pkt.Questions = append(pkt.Questions, DNSQuestion{
			Name:  name,
			Type:  binary.BigEndian.Uint16(raw[next : next+2]),
			Class: binary.BigEndian.Uint16(raw[next+2 : next+4]),
		})
		off = next + 4
	}

	parseSection := func(count uint16, dst *[]DNSResourceRecord) error {
		for i := 0; i < int(count); i++ {
			rr, next, err := parseDNSRR(raw, off)
			if err != nil {
				return err
			}
			*dst = append(*dst, rr)
			off = next
		}
		return nil
	}

	if err := parseSection(hdr.ANCount, &pkt.Answers); err != nil {
		return nil, err
	}
	if err := parseSection(hdr.NSCount, &pkt.Authorities); err != nil {
		return nil, err
	}
	if err := parseSection(hdr.ARCount, &pkt.Additionals); err != nil {
		return nil, err
	}
	return pkt, nil
}

func parseDNSRR(raw []byte, off int) (DNSResourceRecord, int, error) {
	name, next, err := decodeDNSName(raw, off)
	if err != nil {
		return DNSResourceRecord{}, 0, err
	}
	if next+10 > len(raw) {
		return DNSResourceRecord{}, 0, ErrDNSMalformedRDATA
	}
	rr := DNSResourceRecord{
		Name:  name,
		Type:  binary.BigEndian.Uint16(raw[next : next+2]),
		Class: binary.BigEndian.Uint16(raw[next+2 : next+4]) & 0x7FFF, // mask RFC 6762 cache-flush bit
		TTL:   binary.BigEndian.Uint32(raw[next+4 : next+8]),
	}
	rdLen := int(binary.BigEndian.Uint16(raw[next+8 : next+10]))
	rdataStart := next + 10
	rdataEnd := rdataStart + rdLen
	if rdataEnd > len(raw) {
		return DNSResourceRecord{}, 0, ErrDNSMalformedRDATA
	}

	switch rr.Type {
	case DNSTypeA:
		if rdLen != 4 {
			return DNSResourceRecord{}, 0, ErrDNSMalformedRDATA
		}
		var b [4]byte
		copy(b[:], raw[rdataStart:rdataEnd])
		rr.IP = netip.AddrFrom4(b)
	case DNSTypeAAAA:
		if rdLen != 16 {
			return DNSResourceRecord{}, 0, ErrDNSMalformedRDATA
		}
		var b [16]byte
		copy(b[:], raw[rdataStart:rdataEnd])
		rr.IP = netip.AddrFrom16(b)
	case DNSTypePTR:
		if rdLen == 0 {
			return DNSResourceRecord{}, 0, ErrDNSMalformedRDATA
		}
		ptr, ptrEnd, err := decodeDNSName(raw, rdataStart)
		if err != nil {
			return DNSResourceRecord{}, 0, err
		}
		if ptrEnd > rdataEnd {
			return DNSResourceRecord{}, 0, ErrDNSMalformedRDATA
		}
		rr.PTR = ptr
	case DNSTypeSRV:
		if rdLen < 7 {
			return DNSResourceRecord{}, 0, ErrDNSMalformedRDATA
		}
		target, targetEnd, err := decodeDNSName(raw, rdataStart+6)
		if err != nil {
			return DNSResourceRecord{}, 0, err
		}
		if targetEnd > rdataEnd {
			return DNSResourceRecord{}, 0, ErrDNSMalformedRDATA
		}
		rr.SRV = &DNSSRV{
			Priority: binary.BigEndian.Uint16(raw[rdataStart : rdataStart+2]),
			Weight:   binary.BigEndian.Uint16(raw[rdataStart+2 : rdataStart+4]),
			Port:     binary.BigEndian.Uint16(raw[rdataStart+4 : rdataStart+6]),
			Target:   target,
		}
	case DNSTypeTXT:
		limitEnd := rdataEnd
		if rdLen > MaxTXTRecordSize {
			limitEnd = rdataStart + MaxTXTRecordSize
		}
		pos := rdataStart
		for pos < limitEnd {
			sLen := int(raw[pos])
			pos++
			if pos+sLen > rdataEnd {
				return DNSResourceRecord{}, 0, ErrDNSMalformedRDATA
			}
			if pos+sLen > limitEnd {
				break
			}
			if sLen > 0 {
				rr.TXT = append(rr.TXT, string(raw[pos:pos+sLen]))
			}
			pos += sLen
		}
	}

	return rr, rdataEnd, nil
}

// decodeDNSName decodes an RFC 1035 domain name with compression-pointer cycle
// detection and hard hop/length caps.
func decodeDNSName(pkt []byte, offset int) (string, int, error) {
	if offset < 0 || offset >= len(pkt) {
		return "", 0, ErrDNSMalformedName
	}

	var b strings.Builder
	var seen [MaxDNSCompressionHops]int
	hops := 0
	jumped := false
	endOffset := 0
	cur := offset

	for {
		if cur < 0 || cur >= len(pkt) {
			return "", 0, ErrDNSMalformedName
		}
		l := pkt[cur]
		if l == 0 {
			if !jumped {
				endOffset = cur + 1
			}
			break
		}
		// Compression pointer (top two bits 11).
		if l&0xC0 == 0xC0 {
			if cur+1 >= len(pkt) {
				return "", 0, ErrDNSMalformedName
			}
			ptr := int(l&0x3F)<<8 | int(pkt[cur+1])
			if ptr >= len(pkt) || ptr == cur {
				return "", 0, ErrDNSCompressionLoop
			}
			for i := 0; i < hops; i++ {
				if seen[i] == ptr {
					return "", 0, ErrDNSCompressionLoop
				}
			}
			if hops >= MaxDNSCompressionHops {
				return "", 0, ErrDNSCompressionLoop
			}
			seen[hops] = ptr
			hops++
			if !jumped {
				endOffset = cur + 2
				jumped = true
			}
			cur = ptr
			continue
		}
		// Reserved label types (01 or 10) are invalid.
		if l&0xC0 != 0 {
			return "", 0, ErrDNSMalformedName
		}
		labelLen := int(l)
		if labelLen > MaxDNSLabelLen || cur+1+labelLen > len(pkt) {
			return "", 0, ErrDNSMalformedName
		}
		if b.Len()+labelLen+1 > MaxDNSNameLen {
			return "", 0, ErrDNSMalformedName
		}
		if b.Len() > 0 {
			b.WriteByte('.')
		}
		// Escape literal dots inside DNS-SD instance labels so suffix splitting stays unambiguous.
		labelBytes := pkt[cur+1 : cur+1+labelLen]
		for _, ch := range labelBytes {
			if ch == '.' {
				b.WriteString(`\.`)
			} else {
				b.WriteByte(ch)
			}
		}
		cur += 1 + labelLen
	}

	return b.String(), endOffset, nil
}

// BuildMDNSQuery encodes an RFC 6762 PTR query for the supplied DNS-SD service names.
func BuildMDNSQuery(services []string) ([]byte, error) {
	if len(services) == 0 {
		services = DefaultMDNSServices
	}
	if len(services) > MaxDNSRecords {
		return nil, ErrDNSTooManyRecords
	}
	buf := make([]byte, 12, 12+len(services)*36)
	binary.BigEndian.PutUint16(buf[4:6], uint16(len(services)))

	for _, svc := range services {
		encoded, err := encodeDNSName(svc)
		if err != nil {
			return nil, err
		}
		buf = append(buf, encoded...)
		buf = binary.BigEndian.AppendUint16(buf, DNSTypePTR)
		buf = binary.BigEndian.AppendUint16(buf, dnsClassIN)
	}
	if len(buf) > MaxDNSPacketSize {
		return nil, ErrDNSPacketTooLarge
	}
	return buf, nil
}

func encodeDNSName(name string) ([]byte, error) {
	clean := strings.TrimSuffix(strings.TrimSpace(name), ".")
	if clean == "" {
		return []byte{0}, nil
	}
	labels := strings.Split(clean, ".")
	out := make([]byte, 0, len(clean)+2)
	for _, lbl := range labels {
		if len(lbl) == 0 || len(lbl) > MaxDNSLabelLen {
			return nil, fmt.Errorf("%w: invalid label %q", ErrDNSMalformedName, lbl)
		}
		out = append(out, byte(len(lbl)))
		out = append(out, lbl...)
	}
	out = append(out, 0)
	if len(out) > MaxDNSNameLen+1 {
		return nil, ErrDNSMalformedName
	}
	return out, nil
}

// ParseMDNSTXT extracts and sanitizes DNS-SD printer TXT key=value pairs.
// All strings are stripped of control and Unicode bidi characters; rp, adminurl,
// pdl MIME types, UUID, and MAC are validated before acceptance.
func ParseMDNSTXT(entries []string) MDNSTXT {
	out := MDNSTXT{
		Raw: make(map[string]string, len(entries)),
	}
	for _, entry := range entries {
		if len(entry) == 0 {
			continue
		}
		k, v, hasEq := strings.Cut(entry, "=")
		if !hasEq {
			continue
		}
		key := strings.ToLower(strings.TrimSpace(security.StripControlAndBidi(k, 64)))
		val := strings.TrimSpace(security.StripControlAndBidi(v, MaxTXTValueLen))
		if key == "" {
			continue
		}
		if _, exists := out.Raw[key]; exists {
			// RFC 6763 §6.4: first occurrence of a key takes precedence.
			continue
		}
		out.Raw[key] = val

		switch key {
		case "uuid":
			if err := security.ValidateUUID(val); err == nil {
				out.UUID = identity.NormalizeUUID(val)
			}
		case "ty":
			out.MakeAndModel = val
		case "rp":
			if cleanRP, err := security.ValidateResourcePath(val); err == nil {
				out.ResourcePath = strings.TrimLeft(cleanRP, "/")
			}
		case "pdl":
			for _, rawMIME := range strings.Split(val, ",") {
				m := strings.ToLower(strings.TrimSpace(rawMIME))
				if m != "" && security.ValidateMIMEType(m) == nil {
					out.PDLs = append(out.PDLs, m)
				}
			}
		case "color":
			if b, ok := parseMDNSBool(val); ok {
				out.Color = b
				out.ColorSet = true
			}
		case "duplex":
			if b, ok := parseMDNSBool(val); ok {
				out.Duplex = b
				out.DuplexSet = true
			}
		case "adminurl":
			if cleanURL, err := security.ValidateAdminURL(val); err == nil {
				out.AdminURL = cleanURL
			}
		case "usb_mdl":
			out.USBModel = val
		case "usb_mfg":
			out.USBMfg = val
		case "usb_cmd":
			out.USBCMD = val
		case "mac":
			if norm := identity.NormalizeMAC(val); norm != "" {
				out.MAC = norm
			}
		case "qtotal":
			if n, err := strconv.Atoi(val); err == nil && n > 0 && n <= 64 {
				out.QTotal = n
			}
		case "urf":
			for _, tok := range strings.Split(val, ",") {
				tok = strings.TrimSpace(tok)
				if tok != "" {
					out.URF = append(out.URF, tok)
				}
			}
		case "priority":
			if n, err := strconv.Atoi(val); err == nil && n >= 0 && n <= 65535 {
				out.Priority = n
			}
		case "note":
			out.Note = val
		}
	}
	return out
}

func parseMDNSBool(v string) (bool, bool) {
	switch strings.ToLower(strings.TrimSpace(v)) {
	case "t", "true", "1", "yes":
		return true, true
	case "f", "false", "0", "no":
		return false, true
	default:
		return false, false
	}
}

// MDNSPacketsToObservations correlates PTR, SRV, TXT, A, and AAAA records across
// one or more mDNS packets into SSRF-validated identity.Observation values.
func MDNSPacketsToObservations(packets []*DNSPacket, opts MDNSOptions) []identity.Observation {
	if len(packets) == 0 {
		return nil
	}
	now := opts.ObservedAt
	if now.IsZero() {
		now = time.Now().UTC()
	} else {
		now = now.UTC()
	}

	srvs := make(map[string]DNSSRV)
	txts := make(map[string]MDNSTXT)
	hosts := make(map[string][]netip.Addr)
	hostSeen := make(map[string]map[netip.Addr]struct{})
	goodbye := make(map[string]bool)

	addRecord := func(rr DNSResourceRecord) {
		normName := strings.ToLower(strings.TrimSuffix(rr.Name, "."))
		switch rr.Type {
		case DNSTypeSRV:
			if rr.TTL == 0 {
				goodbye[normName] = true
				return
			}
			if rr.SRV != nil {
				delete(goodbye, normName)
				srvs[normName] = *rr.SRV
			}
		case DNSTypeTXT:
			if rr.TTL == 0 {
				return
			}
			if len(rr.TXT) > 0 {
				txts[normName] = ParseMDNSTXT(rr.TXT)
			}
		case DNSTypeA, DNSTypeAAAA:
			if rr.TTL == 0 || !rr.IP.IsValid() {
				return
			}
			if hostSeen[normName] == nil {
				hostSeen[normName] = make(map[netip.Addr]struct{})
			}
			if _, exists := hostSeen[normName][rr.IP]; !exists {
				hostSeen[normName][rr.IP] = struct{}{}
				hosts[normName] = append(hosts[normName], rr.IP)
			}
		}
	}

	for _, pkt := range packets {
		if pkt == nil {
			continue
		}
		for _, rr := range pkt.Answers {
			addRecord(rr)
		}
		for _, rr := range pkt.Additionals {
			addRecord(rr)
		}
	}

	var instances []string
	for inst := range srvs {
		if !goodbye[inst] {
			instances = append(instances, inst)
		}
	}
	sort.Strings(instances)

	var out []identity.Observation
	for _, inst := range instances {
		srv := srvs[inst]
		transport, svcSuffix, ok := transportFromServiceName(inst)
		if !ok {
			continue
		}
		targetKey := strings.ToLower(strings.TrimSuffix(srv.Target, "."))
		ips := hosts[targetKey]
		if len(ips) == 0 {
			continue
		}
		txt := txts[inst]

		displayInst := extractMDNSInstanceLabel(inst, svcSuffix)
		model := txt.MakeAndModel
		if model == "" && txt.USBModel != "" {
			if txt.USBMfg != "" && !strings.HasPrefix(strings.ToLower(txt.USBModel), strings.ToLower(txt.USBMfg)) {
				model = txt.USBMfg + " " + txt.USBModel
			} else {
				model = txt.USBModel
			}
		}

		hostname := security.StripControlAndBidi(strings.TrimSuffix(srv.Target, "."), 253)
		var macs []string
		if txt.MAC != "" {
			macs = []string{txt.MAC}
		}

		var caps *identity.Capabilities
		if len(txt.PDLs) > 0 || txt.ColorSet || txt.DuplexSet || len(txt.URF) > 0 {
			c := &identity.Capabilities{
				DocumentFormats: append([]string(nil), txt.PDLs...),
				URFSupported:    append([]string(nil), txt.URF...),
			}
			if txt.ColorSet {
				if txt.Color {
					c.ColorModes = []string{"color", "monochrome"}
				} else {
					c.ColorModes = []string{"monochrome"}
				}
			}
			if txt.DuplexSet {
				c.NativeDuplex = txt.Duplex
				if txt.Duplex {
					c.SidesSupported = []string{"one-sided", "two-sided-long-edge", "two-sided-short-edge"}
				} else {
					c.SidesSupported = []string{"one-sided"}
				}
			}
			caps = c
		}

		for _, ip := range ips {
			if err := security.ValidatePrinterAddr(ip, srv.Port, opts.AllowLoopbackForTests); err != nil {
				continue
			}
			out = append(out, identity.Observation{
				Identity: identity.PrinterIdentity{
					UUID:         txt.UUID,
					MACs:         macs,
					MakeAndModel: model,
					MDNSInstance: displayInst,
					Hostname:     hostname,
				},
				Endpoint: identity.Endpoint{
					Transport:    transport,
					Host:         ip.String(),
					Port:         srv.Port,
					ResourcePath: txt.ResourcePath,
					LastSeen:     now,
				},
				Capabilities: caps,
				Source:       "mdns",
				ObservedAt:   now,
			})
		}
	}
	return out
}

func transportFromServiceName(instance string) (identity.TransportKind, string, bool) {
	lower := strings.ToLower(strings.TrimSuffix(instance, "."))
	switch {
	case strings.HasSuffix(lower, "._ipps._tcp.local"):
		return identity.TransportIPPS, "._ipps._tcp.local", true
	case strings.HasSuffix(lower, "._ipp._tcp.local"):
		return identity.TransportIPP, "._ipp._tcp.local", true
	case strings.HasSuffix(lower, "._pdl-datastream._tcp.local"):
		return identity.TransportRAW9100, "._pdl-datastream._tcp.local", true
	case strings.HasSuffix(lower, "._printer._tcp.local"):
		return identity.TransportLPR515, "._printer._tcp.local", true
	default:
		return "", "", false
	}
}

func extractMDNSInstanceLabel(fullName, suffix string) string {
	trimmed := strings.TrimSuffix(fullName, ".")
	if len(trimmed) > len(suffix) && strings.EqualFold(trimmed[len(trimmed)-len(suffix):], suffix) {
		trimmed = trimmed[:len(trimmed)-len(suffix)]
	}
	trimmed = strings.ReplaceAll(trimmed, `\.`, ".")
	return strings.TrimSpace(security.StripControlAndBidi(trimmed, 128))
}

// MDNSTTLCache caches mDNS observations with explicit application-level TTL expiry
// (used by passive mDNS and the Windows dnsapi.dll browse supplement).
type MDNSTTLCache struct {
	mu      sync.Mutex
	entries map[string]ttlEntry
}

type ttlEntry struct {
	obs       identity.Observation
	expiresAt time.Time
}

// NewMDNSTTLCache creates an empty TTL cache.
func NewMDNSTTLCache() *MDNSTTLCache {
	return &MDNSTTLCache{entries: make(map[string]ttlEntry)}
}

// Put stores or refreshes an observation with the given TTL. A zero TTL removes the entry.
func (c *MDNSTTLCache) Put(key string, obs identity.Observation, ttl time.Duration, now time.Time) {
	c.mu.Lock()
	defer c.mu.Unlock()
	if ttl <= 0 {
		delete(c.entries, key)
		return
	}
	if now.IsZero() {
		now = time.Now().UTC()
	}
	c.entries[key] = ttlEntry{obs: obs, expiresAt: now.Add(ttl)}
}

// Prune deletes all entries whose TTL has elapsed at now and returns the count removed.
func (c *MDNSTTLCache) Prune(now time.Time) int {
	c.mu.Lock()
	defer c.mu.Unlock()
	if now.IsZero() {
		now = time.Now().UTC()
	}
	removed := 0
	for k, e := range c.entries {
		if !now.Before(e.expiresAt) {
			delete(c.entries, k)
			removed++
		}
	}
	return removed
}

// Snapshot prunes expired entries and returns all live cached observations.
func (c *MDNSTTLCache) Snapshot(now time.Time) []identity.Observation {
	c.mu.Lock()
	defer c.mu.Unlock()
	if now.IsZero() {
		now = time.Now().UTC()
	}
	out := make([]identity.Observation, 0, len(c.entries))
	for k, e := range c.entries {
		if !now.Before(e.expiresAt) {
			delete(c.entries, k)
			continue
		}
		out = append(out, e.obs)
	}
	return out
}

// BrowseMDNS performs an active bounded mDNS/DNS-SD browse on active physical
// LAN interfaces (supplemented by platform DNS-SD where available).
func BrowseMDNS(ctx context.Context, opts MDNSOptions) ([]identity.Observation, error) {
	if opts.Timeout <= 0 {
		opts.Timeout = 2 * time.Second
	}
	services := opts.Services
	if len(services) == 0 {
		services = DefaultMDNSServices
	}

	queryBytes, err := BuildMDNSQuery(services)
	if err != nil {
		return nil, err
	}

	browseCtx, cancel := context.WithTimeout(ctx, opts.Timeout)
	defer cancel()

	var (
		mu       sync.Mutex
		packets  []*DNSPacket
		extraObs []identity.Observation
		wg       sync.WaitGroup
	)

	// Pure-Go UDP 5353 multicast browse.
	wg.Add(1)
	go func() {
		defer wg.Done()
		pkts := queryMDNSUDP(browseCtx, queryBytes)
		if len(pkts) > 0 {
			mu.Lock()
			packets = append(packets, pkts...)
			mu.Unlock()
		}
	}()

	// Optional platform supplement (Windows dnsapi.dll; no-op on Unix).
	if !opts.DisablePlatformBrowse {
		wg.Add(1)
		go func() {
			defer wg.Done()
			obs := browseMDNSPlatform(browseCtx, services, opts)
			if len(obs) > 0 {
				mu.Lock()
				extraObs = append(extraObs, obs...)
				mu.Unlock()
			}
		}()
	}

	wg.Wait()
	out := MDNSPacketsToObservations(packets, opts)
	out = append(out, extraObs...)
	return dedupeObservations(out), nil
}

// ListenMDNS passively listens for UDP 5353 mDNS printer announcements until ctx is canceled.
func ListenMDNS(ctx context.Context, opts MDNSOptions, onObs func(identity.Observation)) error {
	if onObs == nil {
		return nil
	}
	mcastAddr, err := net.ResolveUDPAddr("udp4", MDNSMulticastIPv4)
	if err != nil {
		return err
	}
	conn, err := net.ListenMulticastUDP("udp4", nil, mcastAddr)
	if err != nil {
		return fmt.Errorf("mdns listen multicast: %w", err)
	}
	defer conn.Close()

	go func() {
		<-ctx.Done()
		_ = conn.SetReadDeadline(time.Now())
	}()

	buf := make([]byte, MaxDNSPacketSize)
	for {
		if ctx.Err() != nil {
			return ctx.Err()
		}
		_ = conn.SetReadDeadline(time.Now().Add(500 * time.Millisecond))
		n, _, err := conn.ReadFromUDP(buf)
		if err != nil {
			if ne, ok := err.(net.Error); ok && ne.Timeout() {
				continue
			}
			if ctx.Err() != nil {
				return ctx.Err()
			}
			return err
		}
		pkt, err := ParseDNSPacket(buf[:n])
		if err != nil {
			continue
		}
		obsList := MDNSPacketsToObservations([]*DNSPacket{pkt}, opts)
		for _, obs := range obsList {
			onObs(obs)
		}
	}
}

func queryMDNSUDP(ctx context.Context, query []byte) []*DNSPacket {
	dstAddr, err := net.ResolveUDPAddr("udp4", MDNSMulticastIPv4)
	if err != nil {
		return nil
	}

	// Bind an ephemeral UDP socket to send the PTR query and receive unicast/multicast replies,
	// plus best-effort multicast listener to capture multicast responses.
	conn, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4zero, Port: 0})
	if err != nil {
		return nil
	}
	defer conn.Close()

	var mcastConn *net.UDPConn
	if mc, err := net.ListenMulticastUDP("udp4", nil, dstAddr); err == nil {
		mcastConn = mc
		defer mcastConn.Close()
	}

	_, _ = conn.WriteToUDP(query, dstAddr)

	var (
		mu   sync.Mutex
		pkts []*DNSPacket
		wg   sync.WaitGroup
	)
	readLoop := func(c *net.UDPConn) {
		defer wg.Done()
		buf := make([]byte, MaxDNSPacketSize)
		for {
			if ctx.Err() != nil {
				return
			}
			deadline := time.Now().Add(200 * time.Millisecond)
			if d, ok := ctx.Deadline(); ok && d.Before(deadline) {
				deadline = d
			}
			_ = c.SetReadDeadline(deadline)
			n, _, err := c.ReadFromUDP(buf)
			if err != nil {
				if ne, ok := err.(net.Error); ok && ne.Timeout() {
					if ctx.Err() != nil {
						return
					}
					continue
				}
				return
			}
			pkt, err := ParseDNSPacket(buf[:n])
			if err != nil {
				continue
			}
			if len(pkt.Answers) == 0 && len(pkt.Additionals) == 0 {
				continue
			}
			mu.Lock()
			pkts = append(pkts, pkt)
			mu.Unlock()
		}
	}

	wg.Add(1)
	go readLoop(conn)
	if mcastConn != nil {
		wg.Add(1)
		go readLoop(mcastConn)
	}
	wg.Wait()
	return pkts
}
