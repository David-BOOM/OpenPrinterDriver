package discovery

import (
	"context"
	"errors"
	"fmt"
	"net"
	"net/netip"
	"slices"
	"strconv"
	"strings"
	"syscall"
	"time"

	"github.com/David-BOOM/OpenPrinterDriver/internal/identity"
	"github.com/David-BOOM/OpenPrinterDriver/internal/security"
	"github.com/gosnmp/gosnmp"
)

// Strictly allowlisted read-only Printer-MIB / Host-Resources-MIB / IF-MIB OIDs (S8).
const (
	OIDSysDescr                    = ".1.3.6.1.2.1.1.1.0"
	OIDSysName                     = ".1.3.6.1.2.1.1.5.0"
	OIDIfPhysAddressBase           = ".1.3.6.1.2.1.2.2.1.6"
	OIDHRDeviceDescr               = ".1.3.6.1.2.1.25.3.2.1.3.1"
	OIDHRPrinterStatus             = ".1.3.6.1.2.1.25.3.5.1.1.1"
	OIDHRPrinterDetectedErrorState = ".1.3.6.1.2.1.25.3.5.1.2.1"
	OIDPrtGeneralSerialNumber      = ".1.3.6.1.2.1.43.5.1.1.17.1"
	OIDPrtMarkerSuppliesDescBase   = ".1.3.6.1.2.1.43.11.1.1.6.1"
	OIDPrtMarkerSuppliesMaxCapBase = ".1.3.6.1.2.1.43.11.1.1.8.1"
	OIDPrtMarkerSuppliesLevelBase  = ".1.3.6.1.2.1.43.11.1.1.9.1"
	OIDHPGdStatusID                = ".1.3.6.1.4.1.11.2.3.9.1.1.7.0"

	defaultSNMPPort      uint16 = 161
	defaultSNMPTimeout          = 1500 * time.Millisecond
	maxSNMPRetries              = 1
	maxSNMPWalkInterfaces       = 32
	maxSNMPWalkSupplies         = 16
)

// ErrSNMPWalkLimit is returned internally to stop bounded SNMP walks cleanly.
var errSNMPWalkStop = errors.New("snmp walk bounded stop")

// SNMPOptions configures a bounded read-only SNMPv1/v2c printer probe.
type SNMPOptions struct {
	Port                  uint16
	Community             string
	Timeout               time.Duration
	Retries               int
	AllowLoopbackForTests bool
}

// SNMPSupply holds a single RFC 3805 prtMarkerSupplies entry.
// Negative Level/MaxCapacity values follow RFC 3805: -1=other/N/A, -2=unknown, -3=someRemaining/OK.
type SNMPSupply struct {
	Index       int
	Description string
	Level       int
	MaxCapacity int
}

// SNMPResult captures sanitized read-only Printer-MIB / Host-Resources-MIB data.
type SNMPResult struct {
	IP             netip.Addr
	SysDescr       string
	SysName        string
	DeviceDescr    string
	Serial         string
	MACs           []string
	PrinterStatus  int // 1=other, 2=unknown, 3=idle, 4=printing, 5=warmup
	ErrorStateBits []byte
	ErrorReasons   []string
	Supplies       []SNMPSupply
}

// ToObservation converts an SNMPResult into an identity.Observation anchored to ep.
func (r *SNMPResult) ToObservation(ep identity.Endpoint, observedAt time.Time) identity.Observation {
	if observedAt.IsZero() {
		observedAt = time.Now().UTC()
	} else {
		observedAt = observedAt.UTC()
	}
	model := r.DeviceDescr
	if model == "" {
		model = r.SysDescr
	}
	if ep.Host == "" && r.IP.IsValid() {
		ep.Host = r.IP.String()
	}
	if ep.Transport == "" {
		ep.Transport = identity.TransportRAW9100
		if ep.Port == 0 {
			ep.Port = 9100
		}
	}
	ep.LastSeen = observedAt

	return identity.Observation{
		Identity: identity.PrinterIdentity{
			Serial:       r.Serial,
			MACs:         append([]string(nil), r.MACs...),
			MakeAndModel: model,
			Hostname:     r.SysName,
		},
		Endpoint:   ep,
		Source:     "snmp",
		ObservedAt: observedAt,
	}
}

// ProbeSNMP performs a strictly allowlisted, read-only SNMPv2c (with v1 fallback)
// query against ip for hardware serial, MAC addresses, printer status, error state,
// and marker supplies.
func ProbeSNMP(ctx context.Context, ip netip.Addr, opts SNMPOptions) (*SNMPResult, error) {
	if err := security.ValidatePrinterIP(ip, opts.AllowLoopbackForTests); err != nil {
		return nil, fmt.Errorf("snmp target rejected: %w", err)
	}
	normIP := ip.WithZone("").Unmap()

	port := opts.Port
	if port == 0 {
		port = defaultSNMPPort
	}
	community := opts.Community
	if community == "" {
		community = "public"
	}
	timeout := opts.Timeout
	if timeout <= 0 {
		timeout = defaultSNMPTimeout
	}
	retries := opts.Retries
	if retries < 0 {
		retries = 0
	}
	if retries > maxSNMPRetries {
		retries = maxSNMPRetries
	}

	res, err := probeSNMPVersion(ctx, normIP, port, community, timeout, retries, gosnmp.Version2c, opts.AllowLoopbackForTests)
	if err != nil && ctx.Err() == nil {
		// Fall back once to SNMPv1 for legacy print servers / consumer devices.
		v1Res, v1Err := probeSNMPVersion(ctx, normIP, port, community, timeout, 0, gosnmp.Version1, opts.AllowLoopbackForTests)
		if v1Err == nil {
			return v1Res, nil
		}
	}
	return res, err
}

func probeSNMPVersion(
	ctx context.Context,
	ip netip.Addr,
	port uint16,
	community string,
	timeout time.Duration,
	retries int,
	version gosnmp.SnmpVersion,
	allowLoopback bool,
) (*SNMPResult, error) {
	client := &gosnmp.GoSNMP{
		Target:    ip.String(),
		Port:      port,
		Transport: "udp",
		Community: community,
		Version:   version,
		Timeout:   timeout,
		Retries:   retries,
		MaxOids:   16,
		Context:   ctx,
		Control: func(network, address string, _ syscall.RawConn) error {
			ap, err := netip.ParseAddrPort(address)
			if err != nil {
				return security.ErrInvalidAddr
			}
			return security.ValidatePrinterIP(ap.Addr(), allowLoopback)
		},
	}

	if err := client.Connect(); err != nil {
		return nil, fmt.Errorf("snmp connect %s:%d: %w", ip, port, err)
	}
	defer client.Conn.Close()

	scalars := []string{
		OIDSysDescr,
		OIDSysName,
		OIDHRDeviceDescr,
		OIDHRPrinterStatus,
		OIDHRPrinterDetectedErrorState,
		OIDPrtGeneralSerialNumber,
		OIDHPGdStatusID,
	}

	pkt, err := client.Get(scalars)
	if err != nil {
		return nil, fmt.Errorf("snmp get: %w", err)
	}

	res := &SNMPResult{IP: ip}
	var ieee1284ID string

	for _, pdu := range pkt.Variables {
		if isSNMPMissing(pdu.Type) {
			continue
		}
		switch pdu.Name {
		case OIDSysDescr:
			res.SysDescr = sanitizeSNMPString(pdu)
		case OIDSysName:
			res.SysName = sanitizeSNMPString(pdu)
		case OIDHRDeviceDescr:
			res.DeviceDescr = sanitizeSNMPString(pdu)
		case OIDHRPrinterStatus:
			res.PrinterStatus = int(snmpInt64(pdu))
		case OIDHRPrinterDetectedErrorState:
			if b, ok := snmpBytes(pdu); ok && len(b) > 0 {
				if len(b) > 2 {
					b = b[:2]
				}
				res.ErrorStateBits = append([]byte(nil), b...)
				res.ErrorReasons = DecodeHRPrinterErrorState(res.ErrorStateBits)
			}
		case OIDPrtGeneralSerialNumber:
			res.Serial = identity.NormalizeSerial(sanitizeSNMPString(pdu))
		case OIDHPGdStatusID:
			ieee1284ID = sanitizeSNMPString(pdu)
		}
	}

	// If prtGeneralSerialNumber was absent/placeholder, extract SN: from IEEE 1284 Device ID.
	if res.Serial == "" && ieee1284ID != "" {
		if sn := extractIEEE1284Field(ieee1284ID, "SN"); sn != "" {
			res.Serial = identity.NormalizeSerial(sn)
		}
	}
	if res.DeviceDescr == "" && ieee1284ID != "" {
		if mdl := extractIEEE1284Field(ieee1284ID, "MDL"); mdl != "" {
			mfg := extractIEEE1284Field(ieee1284ID, "MFG")
			if mfg != "" && !strings.HasPrefix(strings.ToLower(mdl), strings.ToLower(mfg)) {
				res.DeviceDescr = mfg + " " + mdl
			} else {
				res.DeviceDescr = mdl
			}
		}
	}

	// Bounded walk of IF-MIB::ifPhysAddress for hardware MACs.
	var macs []string
	_ = boundedSNMPWalk(client, OIDIfPhysAddressBase, maxSNMPWalkInterfaces, func(pdu gosnmp.SnmpPDU) {
		if b, ok := snmpBytes(pdu); ok && len(b) == 6 {
			if norm := identity.NormalizeMAC(net.HardwareAddr(b).String()); norm != "" {
				macs = append(macs, norm)
			}
		}
	})
	res.MACs = identity.NormalizeMACs(macs)

	// Bounded walk of Printer-MIB::prtMarkerSupplies{Description,MaxCapacity,Level}.
	suppliesByIdx := make(map[int]*SNMPSupply)
	getSupply := func(oid, base string) *SNMPSupply {
		idx, ok := parseTrailingOIDIndex(oid, base)
		if !ok {
			return nil
		}
		sp, exists := suppliesByIdx[idx]
		if !exists {
			sp = &SNMPSupply{Index: idx, Level: -2, MaxCapacity: -2}
			suppliesByIdx[idx] = sp
		}
		return sp
	}

	_ = boundedSNMPWalk(client, OIDPrtMarkerSuppliesDescBase, maxSNMPWalkSupplies, func(pdu gosnmp.SnmpPDU) {
		if sp := getSupply(pdu.Name, OIDPrtMarkerSuppliesDescBase); sp != nil {
			sp.Description = sanitizeSNMPString(pdu)
		}
	})
	_ = boundedSNMPWalk(client, OIDPrtMarkerSuppliesMaxCapBase, maxSNMPWalkSupplies, func(pdu gosnmp.SnmpPDU) {
		if sp := getSupply(pdu.Name, OIDPrtMarkerSuppliesMaxCapBase); sp != nil {
			sp.MaxCapacity = int(snmpInt64(pdu))
		}
	})
	_ = boundedSNMPWalk(client, OIDPrtMarkerSuppliesLevelBase, maxSNMPWalkSupplies, func(pdu gosnmp.SnmpPDU) {
		if sp := getSupply(pdu.Name, OIDPrtMarkerSuppliesLevelBase); sp != nil {
			sp.Level = int(snmpInt64(pdu))
		}
	})

	if len(suppliesByIdx) > 0 {
		indices := make([]int, 0, len(suppliesByIdx))
		for idx := range suppliesByIdx {
			indices = append(indices, idx)
		}
		slices.Sort(indices)
		res.Supplies = make([]SNMPSupply, 0, len(indices))
		for _, idx := range indices {
			res.Supplies = append(res.Supplies, *suppliesByIdx[idx])
		}
	}

	return res, nil
}

// boundedSNMPWalk walks rootOID enforcing a strict entry cap and strictly-increasing
// OID guard (S8) so buggy or adversarial LAN agents cannot trigger infinite loops.
func boundedSNMPWalk(client *gosnmp.GoSNMP, rootOID string, maxEntries int, fn func(gosnmp.SnmpPDU)) error {
	count := 0
	var prevOID string
	err := client.Walk(rootOID, func(pdu gosnmp.SnmpPDU) error {
		if isSNMPMissing(pdu.Type) {
			return errSNMPWalkStop
		}
		if prevOID != "" && compareOIDs(pdu.Name, prevOID) <= 0 {
			return errSNMPWalkStop
		}
		prevOID = pdu.Name
		count++
		if count > maxEntries {
			return errSNMPWalkStop
		}
		fn(pdu)
		return nil
	})
	if errors.Is(err, errSNMPWalkStop) {
		return nil
	}
	return err
}

// DecodeHRPrinterErrorState decodes the RFC 2790 2-byte big-endian bitmask
// (MSB of byte 0 = bit 0) into standardized reason keywords.
func DecodeHRPrinterErrorState(bits []byte) []string {
	if len(bits) == 0 {
		return nil
	}
	// RFC 2790 §hrPrinterDetectedErrorState bit positions (MSB=0).
	names := []string{
		"media-low-warning",          // bit 0: lowPaper
		"media-empty-error",          // bit 1: noPaper
		"marker-supply-low-warning",  // bit 2: lowToner
		"marker-supply-empty-error",  // bit 3: noToner
		"door-open-error",            // bit 4: doorOpen
		"media-jam-error",            // bit 5: jammed
		"offline-report",             // bit 6: offline
		"service-needed-error",       // bit 7: serviceRequested
		"input-tray-missing-error",   // bit 8: inputTrayMissing
		"output-tray-missing-error",  // bit 9: outputTrayMissing
		"marker-supply-empty-error",  // bit 10: markerSupplyMissing
		"output-area-almost-full",    // bit 11: outputNearFull
		"output-area-full-error",     // bit 12: outputFull
		"media-empty-error",          // bit 13: inputTrayEmpty
		"overdue-prevent-maint",      // bit 14: overduePreventMaint
	}

	var out []string
	seen := make(map[string]struct{})
	for bit := 0; bit < len(names); bit++ {
		byteIdx := bit / 8
		if byteIdx >= len(bits) {
			break
		}
		mask := byte(0x80 >> (bit % 8))
		if bits[byteIdx]&mask != 0 {
			r := names[bit]
			if _, ok := seen[r]; !ok {
				seen[r] = struct{}{}
				out = append(out, r)
			}
		}
	}
	return out
}

func isSNMPMissing(t gosnmp.Asn1BER) bool {
	return t == gosnmp.NoSuchObject || t == gosnmp.NoSuchInstance || t == gosnmp.EndOfMibView || t == gosnmp.Null
}

func snmpBytes(pdu gosnmp.SnmpPDU) ([]byte, bool) {
	switch v := pdu.Value.(type) {
	case []byte:
		return v, true
	case string:
		return []byte(v), true
	default:
		return nil, false
	}
}

func sanitizeSNMPString(pdu gosnmp.SnmpPDU) string {
	b, ok := snmpBytes(pdu)
	if !ok {
		return ""
	}
	return strings.TrimSpace(security.StripControlAndBidi(string(b), 255))
}

func snmpInt64(pdu gosnmp.SnmpPDU) int64 {
	if pdu.Value == nil {
		return 0
	}
	return gosnmp.ToBigInt(pdu.Value).Int64()
}

func extractIEEE1284Field(devID, key string) string {
	upperKey := strings.ToUpper(key) + ":"
	for _, part := range strings.Split(devID, ";") {
		part = strings.TrimSpace(part)
		if len(part) > len(upperKey) && strings.EqualFold(part[:len(upperKey)], upperKey) {
			return strings.TrimSpace(part[len(upperKey):])
		}
	}
	return ""
}

func parseTrailingOIDIndex(oid, base string) (int, bool) {
	prefix := base + "."
	if !strings.HasPrefix(oid, prefix) {
		return 0, false
	}
	tail := oid[len(prefix):]
	if strings.Contains(tail, ".") {
		parts := strings.Split(tail, ".")
		tail = parts[len(parts)-1]
	}
	n, err := strconv.Atoi(tail)
	if err != nil || n < 0 {
		return 0, false
	}
	return n, true
}

func compareOIDs(a, b string) int {
	pa := strings.Split(strings.TrimPrefix(a, "."), ".")
	pb := strings.Split(strings.TrimPrefix(b, "."), ".")
	minLen := len(pa)
	if len(pb) < minLen {
		minLen = len(pb)
	}
	for i := 0; i < minLen; i++ {
		na, errA := strconv.Atoi(pa[i])
		nb, errB := strconv.Atoi(pb[i])
		if errA != nil || errB != nil {
			if pa[i] < pb[i] {
				return -1
			}
			if pa[i] > pb[i] {
				return 1
			}
			continue
		}
		if na < nb {
			return -1
		}
		if na > nb {
			return 1
		}
	}
	switch {
	case len(pa) < len(pb):
		return -1
	case len(pa) > len(pb):
		return 1
	default:
		return 0
	}
}
