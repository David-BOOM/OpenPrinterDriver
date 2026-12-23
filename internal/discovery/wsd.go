package discovery

import (
	"bytes"
	"context"
	"crypto/rand"
	"encoding/xml"
	"errors"
	"fmt"
	"io"
	"net"
	"net/netip"
	"net/url"
	"strconv"
	"strings"
	"time"

	"github.com/David-BOOM/OpenPrinterDriver/internal/identity"
	"github.com/David-BOOM/OpenPrinterDriver/internal/security"
)

const (
	// WSDMulticastIPv4 is the OASIS WS-Discovery IPv4 multicast address.
	WSDMulticastIPv4 = "239.255.255.250:3702"
	// WSDMulticastIPv6 is the OASIS WS-Discovery IPv6 multicast address.
	WSDMulticastIPv6 = "[ff02::c]:3702"

	// Hard bounds for untrusted LAN SOAP/XML WS-Discovery packets (S8).
	MaxWSDPacketSize = 64 * 1024
	MaxWSDXMLDepth   = 32
	maxWSDXMLTokens  = 4096
	maxWSDMatches    = 64
)

var (
	ErrWSDPacketEmpty      = errors.New("discovery: empty WS-Discovery packet")
	ErrWSDPacketTooLarge   = errors.New("discovery: WS-Discovery packet exceeds 64 KiB safety cap")
	ErrWSDMalformedXML     = errors.New("discovery: malformed or disallowed WS-Discovery XML")
	ErrWSDDepthExceeded    = errors.New("discovery: WS-Discovery XML nesting depth exceeded")
	ErrWSDInvalidSourceIP  = errors.New("discovery: WS-Discovery source IP rejected by SSRF policy")
	ErrWSDNoValidMatches   = errors.New("discovery: WS-Discovery response contained no valid source-bound matches")
)

// WSDMatch is a parsed, source-IP-bound WS-Discovery ProbeMatch or Hello entry.
type WSDMatch struct {
	WSDUUID  string
	Types    []string
	Scopes   []string
	XAddrs   []string
	SourceIP netip.Addr
	Port     uint16
}

// WSDOptions configures active WS-Discovery UDP 3702 probing.
type WSDOptions struct {
	Timeout               time.Duration
	TargetAddr            string // Optional override for loopback tests; defaults to WSDMulticastIPv4
	AllowLoopbackForTests bool
	ObservedAt            time.Time
}

// BuildWSDProbe constructs a minimal OASIS WS-Discovery 1.1 SOAP Probe message
// targeting WS-Print devices (wprt:PrintDeviceType).
func BuildWSDProbe(messageID string) []byte {
	msgID := identity.NormalizeUUID(messageID)
	if msgID == "" {
		msgID = randomUUIDv4()
	}
	return []byte(`<?xml version="1.0" encoding="utf-8"?>` +
		`<soap:Envelope xmlns:soap="http://www.w3.org/2003/05/soap-envelope" ` +
		`xmlns:wsa="http://schemas.xmlsoap.org/ws/2004/08/addressing" ` +
		`xmlns:wsd="http://schemas.xmlsoap.org/ws/2005/04/discovery" ` +
		`xmlns:wsdp="http://schemas.xmlsoap.org/ws/2006/02/devprof" ` +
		`xmlns:wprt="http://schemas.microsoft.com/windows/2006/08/wdp/print">` +
		`<soap:Header>` +
		`<wsa:To>urn:schemas-xmlsoap-org:ws:2005:04:discovery</wsa:To>` +
		`<wsa:Action>http://schemas.xmlsoap.org/ws/2005/04/discovery/Probe</wsa:Action>` +
		`<wsa:MessageID>urn:uuid:` + msgID + `</wsa:MessageID>` +
		`</soap:Header>` +
		`<soap:Body><wsd:Probe><wsd:Types>wprt:PrintDeviceType</wsd:Types></wsd:Probe></soap:Body>` +
		`</soap:Envelope>`)
}

// ParseWSDProbeMatch parses an untrusted WS-Discovery SOAP XML ProbeMatches/Hello
// payload using Go's XXE-immune stdlib encoding/xml decoder under strict 64 KiB
// and nesting-depth caps.
//
// Security invariant (S5/S8): Only XAddrs whose literal IP matches sourceIP and
// passes security.ValidatePrinterAddr are accepted (eliminating WSD SSRF redirection).
func ParseWSDProbeMatch(raw []byte, sourceIP netip.Addr, allowLoopbackForTests bool) ([]WSDMatch, error) {
	if len(raw) == 0 {
		return nil, ErrWSDPacketEmpty
	}
	if len(raw) > MaxWSDPacketSize {
		return nil, fmt.Errorf("%w: %d bytes", ErrWSDPacketTooLarge, len(raw))
	}
	if err := security.ValidatePrinterIP(sourceIP, allowLoopbackForTests); err != nil {
		return nil, fmt.Errorf("%w: %v", ErrWSDInvalidSourceIP, err)
	}
	normSource := sourceIP.WithZone("").Unmap()

	dec := xml.NewDecoder(bytes.NewReader(raw))
	dec.Strict = true
	dec.Entity = map[string]string{} // Explicitly forbid custom XML entities (XXE/Billion-Laughs safe).

	var (
		matches     []WSDMatch
		stack       []string
		inMatch     bool
		cur         WSDMatch
		curField    string
		curText     strings.Builder
		tokenCount  int
	)

	for {
		tok, err := dec.Token()
		if errors.Is(err, io.EOF) {
			break
		}
		if err != nil {
			return nil, fmt.Errorf("%w: %v", ErrWSDMalformedXML, err)
		}
		tokenCount++
		if tokenCount > maxWSDXMLTokens {
			return nil, fmt.Errorf("%w: token limit exceeded", ErrWSDMalformedXML)
		}

		switch t := tok.(type) {
		case xml.Directive:
			upper := strings.ToUpper(string(t))
			if strings.Contains(upper, "DOCTYPE") || strings.Contains(upper, "ENTITY") {
				return nil, fmt.Errorf("%w: DTD/ENTITY directives forbidden", ErrWSDMalformedXML)
			}
		case xml.StartElement:
			if len(stack) >= MaxWSDXMLDepth {
				return nil, ErrWSDDepthExceeded
			}
			local := strings.ToLower(t.Name.Local)
			stack = append(stack, local)

			if !inMatch && (local == "probematch" || local == "hello") {
				inMatch = true
				cur = WSDMatch{SourceIP: normSource}
				curField = ""
				curText.Reset()
				continue
			}
			if inMatch {
				switch local {
				case "address":
					if len(stack) >= 2 && stack[len(stack)-2] == "endpointreference" {
						curField = "address"
						curText.Reset()
					}
				case "types", "scopes", "xaddrs":
					curField = local
					curText.Reset()
				}
			}
		case xml.CharData:
			if inMatch && curField != "" {
				if curText.Len() < 4096 {
					curText.Write(t)
				}
			}
		case xml.EndElement:
			if len(stack) == 0 {
				return nil, ErrWSDMalformedXML
			}
			local := stack[len(stack)-1]
			stack = stack[:len(stack)-1]

			if inMatch && curField != "" && local == curField {
				val := security.StripControlAndBidi(curText.String(), 4096)
				switch curField {
				case "address":
					cur.WSDUUID = identity.NormalizeUUID(val)
				case "types":
					cur.Types = append(cur.Types, strings.Fields(val)...)
				case "scopes":
					cur.Scopes = append(cur.Scopes, strings.Fields(val)...)
				case "xaddrs":
					for _, rawURL := range strings.Fields(val) {
						cleanURL, port, ok := validateWSDXAddr(rawURL, normSource, allowLoopbackForTests)
						if ok {
							cur.XAddrs = append(cur.XAddrs, cleanURL)
							if cur.Port == 0 {
								cur.Port = port
							}
						}
					}
				}
				curField = ""
				curText.Reset()
			}

			if inMatch && (local == "probematch" || local == "hello") {
				inMatch = false
				if len(cur.XAddrs) > 0 {
					matches = append(matches, cur)
					if len(matches) >= maxWSDMatches {
						return matches, nil
					}
				}
			}
		}
	}

	if len(matches) == 0 {
		return nil, ErrWSDNoValidMatches
	}
	return matches, nil
}

// validateWSDXAddr enforces strict source-IP binding and SSRF port/IP validation
// on every XAddr returned in a WS-Discovery response.
func validateWSDXAddr(rawURL string, sourceIP netip.Addr, allowLoopbackForTests bool) (string, uint16, bool) {
	if len(rawURL) == 0 || len(rawURL) > 1024 {
		return "", 0, false
	}
	u, err := url.Parse(rawURL)
	if err != nil || u.User != nil {
		return "", 0, false
	}
	scheme := strings.ToLower(u.Scheme)
	if scheme != "http" && scheme != "https" {
		return "", 0, false
	}
	host := u.Hostname()
	if host == "" {
		return "", 0, false
	}
	addr, err := netip.ParseAddr(host)
	if err != nil {
		// Reject hostnames in XAddrs so WSD cannot redirect via DNS to a different IP.
		return "", 0, false
	}
	addr = addr.WithZone("").Unmap()
	if addr != sourceIP {
		// Strict source-IP binding: XAddr IP must match the UDP responder's source IP.
		return "", 0, false
	}

	var port uint16
	if portStr := u.Port(); portStr != "" {
		p, err := strconv.Atoi(portStr)
		if err != nil || p < 1 || p > 65535 {
			return "", 0, false
		}
		port = uint16(p)
	} else if scheme == "https" {
		port = 443
	} else {
		port = 80
	}

	if err := security.ValidatePrinterAddr(addr, port, allowLoopbackForTests); err != nil {
		return "", 0, false
	}
	u.Scheme = scheme
	return u.String(), port, true
}

// WSDMatchesToObservations converts validated WS-Discovery matches into IPP/IPPS
// candidate Observations anchored on the verified source IP.
func WSDMatchesToObservations(matches []WSDMatch, observedAt time.Time) []identity.Observation {
	if len(matches) == 0 {
		return nil
	}
	if observedAt.IsZero() {
		observedAt = time.Now().UTC()
	} else {
		observedAt = observedAt.UTC()
	}

	out := make([]identity.Observation, 0, len(matches))
	for _, m := range matches {
		if !m.SourceIP.IsValid() {
			continue
		}
		transport := identity.TransportIPP
		port := uint16(631)
		if m.Port == 443 || m.Port == 8443 {
			transport = identity.TransportIPPS
			port = 443
		}
		out = append(out, identity.Observation{
			Identity: identity.PrinterIdentity{
				WSDUUID: m.WSDUUID,
			},
			Endpoint: identity.Endpoint{
				Transport:    transport,
				Host:         m.SourceIP.String(),
				Port:         port,
				ResourcePath: "ipp/print",
				LastSeen:     observedAt,
			},
			Source:     "wsd",
			ObservedAt: observedAt,
		})
	}
	return out
}

// DiscoverWSD sends an active WS-Discovery UDP 3702 SOAP Probe and parses
// source-IP-bound responses until ctx or opts.Timeout expires.
func DiscoverWSD(ctx context.Context, opts WSDOptions) ([]identity.Observation, error) {
	if opts.Timeout <= 0 {
		opts.Timeout = 2 * time.Second
	}
	target := opts.TargetAddr
	if target == "" {
		target = WSDMulticastIPv4
	}
	dstAddr, err := net.ResolveUDPAddr("udp4", target)
	if err != nil {
		return nil, fmt.Errorf("resolve wsd target: %w", err)
	}

	conn, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4zero, Port: 0})
	if err != nil {
		return nil, fmt.Errorf("wsd listen udp: %w", err)
	}
	defer conn.Close()

	probeCtx, cancel := context.WithTimeout(ctx, opts.Timeout)
	defer cancel()

	probe := BuildWSDProbe("")
	if _, err := conn.WriteToUDP(probe, dstAddr); err != nil {
		return nil, fmt.Errorf("wsd send probe: %w", err)
	}

	capLimit := scanPacketCap
	if capLimit <= 0 {
		capLimit = MaxScanPackets
	}
	buf := make([]byte, MaxWSDPacketSize)
	var allMatches []WSDMatch
	packetsRead := 0
	for packetsRead < capLimit {
		if probeCtx.Err() != nil {
			break
		}
		deadline := time.Now().Add(200 * time.Millisecond)
		if d, ok := probeCtx.Deadline(); ok && d.Before(deadline) {
			deadline = d
		}
		_ = conn.SetReadDeadline(deadline)
		n, src, err := conn.ReadFromUDP(buf)
		if err != nil {
			if ne, ok := err.(net.Error); ok && ne.Timeout() {
				if probeCtx.Err() != nil {
					break
				}
				continue
			}
			break
		}
		packetsRead++
		srcIP, ok := netip.AddrFromSlice(src.IP)
		if !ok {
			continue
		}
		matches, err := ParseWSDProbeMatch(buf[:n], srcIP, opts.AllowLoopbackForTests)
		if err != nil {
			continue
		}
		if len(allMatches)+len(matches) > capLimit {
			remaining := capLimit - len(allMatches)
			if remaining > 0 {
				allMatches = append(allMatches, matches[:remaining]...)
			}
			break
		}
		allMatches = append(allMatches, matches...)
	}

	return dedupeObservations(WSDMatchesToObservations(allMatches, opts.ObservedAt)), nil
}

func randomUUIDv4() string {
	var b [16]byte
	_, _ = rand.Read(b[:])
	b[6] = (b[6] & 0x0f) | 0x40
	b[8] = (b[8] & 0x3f) | 0x80
	return fmt.Sprintf("%08x-%04x-%04x-%04x-%012x",
		b[0:4], b[4:6], b[6:8], b[8:10], b[10:16])
}
