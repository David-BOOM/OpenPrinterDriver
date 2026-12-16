package security

import (
	"context"
	"crypto/tls"
	"errors"
	"fmt"
	"net"
	"net/http"
	"net/netip"
	"syscall"
	"time"
)

var (
	// ErrInvalidAddr indicates an unparseable or invalid IP address.
	ErrInvalidAddr = errors.New("security: invalid printer address")
	// ErrBlockedAddr indicates an IP address blocked by the SSRF egress policy.
	ErrBlockedAddr = errors.New("security: printer address blocked by SSRF policy")
	// ErrBlockedPort indicates a destination port blocked by the SSRF egress policy.
	ErrBlockedPort = errors.New("security: printer port blocked by SSRF policy")
	// ErrRedirectBlocked indicates an outbound HTTP redirect was rejected.
	ErrRedirectBlocked = errors.New("security: HTTP redirects are forbidden for printer requests")

	// Special IP prefixes / addresses blocked explicitly even when overlapping RFC 4193 or non-routable space.
	prefixThisNetwork  = netip.MustParsePrefix("0.0.0.0/8")
	addrBroadcastV4    = netip.MustParseAddr("255.255.255.255")
	addrAWSMetadataV6  = netip.MustParseAddr("fd00:ec2::254")
	addrAlibabaMetaV4  = netip.MustParseAddr("100.100.100.200")
	prefixCloudMetaV4  = netip.MustParsePrefix("169.254.0.0/16")
	prefixLinkLocalV6  = netip.MustParsePrefix("fe80::/10")

	// Default allowed printer transport ports (HTTP/S, LPR, IPP, WSD-Print, alt-HTTP, AppSocket/JetDirect).
	defaultPrinterPorts = map[uint16]struct{}{
		80:   {},
		443:  {},
		515:  {},
		631:  {},
		3910: {},
		3911: {},
		8080: {},
		8443: {},
		9100: {},
		9101: {},
		9102: {},
		9103: {},
		9600: {},
	}

	// Ports that must NEVER be dialed even when an operator configures a custom printer port >1024.
	forbiddenCustomPorts = map[uint16]struct{}{
		1433:  {}, // MSSQL
		2375:  {}, // Docker HTTP
		2376:  {}, // Docker TLS
		2379:  {}, // etcd client
		2380:  {}, // etcd peer
		3306:  {}, // MySQL
		3389:  {}, // RDP
		5432:  {}, // PostgreSQL
		5900:  {}, // VNC
		5985:  {}, // WinRM HTTP
		5986:  {}, // WinRM HTTPS
		6379:  {}, // Redis
		6443:  {}, // Kubernetes API
		10250: {}, // Kubelet
		11211: {}, // Memcached
		16310: {}, // OpenPrinterDriver loopback IPP
		16311: {}, // OpenPrinterDriver loopback Web UI
		16312: {}, // OpenPrinterDriver loopback IPPS
		27017: {}, // MongoDB
	}
)

// IsAllowedPrinterPort reports whether port is in the default printing port allowlist.
func IsAllowedPrinterPort(port uint16) bool {
	_, ok := defaultPrinterPorts[port]
	return ok
}

// ValidatePrinterIP checks only the IP address component against SSRF rules.
// It strips zones and calls addr.Unmap() FIRST to defeat IPv4-mapped IPv6 bypasses.
func ValidatePrinterIP(addr netip.Addr, allowLoopbackForTests bool) error {
	if !addr.IsValid() {
		return ErrInvalidAddr
	}
	// CRITICAL: Strip zone ID and unwrap ::ffff:a.b.c.d BEFORE any classification check.
	addr = addr.WithZone("").Unmap()

	if addr.IsUnspecified() || prefixThisNetwork.Contains(addr) {
		return fmt.Errorf("%w: unspecified address %s", ErrBlockedAddr, addr)
	}
	if addr.IsLoopback() {
		if allowLoopbackForTests {
			return nil
		}
		return fmt.Errorf("%w: loopback address %s", ErrBlockedAddr, addr)
	}
	if addr.IsMulticast() || addr == addrBroadcastV4 {
		return fmt.Errorf("%w: multicast or broadcast address %s", ErrBlockedAddr, addr)
	}
	if addr.IsLinkLocalUnicast() || addr.IsLinkLocalMulticast() ||
		prefixCloudMetaV4.Contains(addr) || prefixLinkLocalV6.Contains(addr) {
		return fmt.Errorf("%w: link-local/metadata address %s", ErrBlockedAddr, addr)
	}
	if addr == addrAWSMetadataV6 || addr == addrAlibabaMetaV4 {
		return fmt.Errorf("%w: cloud metadata address %s", ErrBlockedAddr, addr)
	}
	// Only private LAN space (RFC 1918 + RFC 4193 ULA, excluding cloud metadata above) is allowed.
	if !addr.IsPrivate() {
		return fmt.Errorf("%w: non-private address %s", ErrBlockedAddr, addr)
	}
	return nil
}

// ValidatePrinterAddr validates both IP address and destination port against the
// SSRF egress policy. It unmaps IPv4-mapped IPv6 addresses first and enforces
// the strict printer port allowlist.
func ValidatePrinterAddr(addr netip.Addr, port uint16, allowLoopbackForTests bool) error {
	return ValidatePrinterAddrWithPorts(addr, port, allowLoopbackForTests)
}

// ValidatePrinterAddrWithPorts is like ValidatePrinterAddr but also permits
// explicitly opted-in custom printer ports > 1024 (while still blocking known
// high-risk infrastructure/daemon ports such as SSH, SMB, RDP, Redis, and OPD).
func ValidatePrinterAddrWithPorts(addr netip.Addr, port uint16, allowLoopbackForTests bool, extraAllowedPorts ...uint16) error {
	if err := ValidatePrinterIP(addr, allowLoopbackForTests); err != nil {
		return err
	}
	if err := validatePort(port, extraAllowedPorts); err != nil {
		return err
	}
	return nil
}

func validatePort(port uint16, extraAllowedPorts []uint16) error {
	if port == 0 {
		return fmt.Errorf("%w: port 0", ErrBlockedPort)
	}
	if _, ok := defaultPrinterPorts[port]; ok {
		return nil
	}
	if port > 1024 {
		if _, forbidden := forbiddenCustomPorts[port]; !forbidden {
			for _, extra := range extraAllowedPorts {
				if extra == port {
					return nil
				}
			}
		}
	}
	return fmt.Errorf("%w: port %d not in printing allowlist", ErrBlockedPort, port)
}

// SafeDialContext returns a net.Dialer DialContext function that validates the
// resolved destination IP and port inside net.Dialer.Control (post-DNS resolution,
// pre-connect) to prevent DNS rebinding TOCTOU and IPv4-mapped IPv6 SSRF bypasses.
//
// When allowLoopbackForTests is true, loopback addresses on ephemeral test ports
// (>= 32768) are also permitted so in-process httptest/mockprinter servers work
// without relaxing checks on low/service ports or non-loopback targets.
func SafeDialContext(allowLoopbackForTests bool, extraAllowedPorts ...uint16) func(ctx context.Context, network, address string) (net.Conn, error) {
	dialer := &net.Dialer{
		Timeout:   6 * time.Second,
		KeepAlive: 30 * time.Second,
		Control: func(network, address string, c syscall.RawConn) error {
			ap, err := netip.ParseAddrPort(address)
			if err != nil {
				return fmt.Errorf("%w: unparseable socket address %q", ErrInvalidAddr, address)
			}
			addr := ap.Addr().WithZone("").Unmap()
			port := ap.Port()
			if err := ValidatePrinterIP(addr, allowLoopbackForTests); err != nil {
				return err
			}
			if allowLoopbackForTests && addr.IsLoopback() && port >= 32768 {
				if _, forbidden := forbiddenCustomPorts[port]; !forbidden {
					return nil
				}
			}
			return validatePort(port, extraAllowedPorts)
		},
	}
	return dialer.DialContext
}

// RejectRedirects is an http.Client CheckRedirect callback that rejects every
// 3xx redirect so a rogue LAN printer cannot bounce requests to loopback or metadata IPs.
func RejectRedirects(req *http.Request, via []*http.Request) error {
	return fmt.Errorf("%w: target %s", ErrRedirectBlocked, req.URL.Redacted())
}

// SafeHTTPClient constructs an *http.Client hardened with SafeDialContext,
// RejectRedirects, Expect: 100-continue disabled (HP firmware compatibility),
// and the supplied optional TLS config (such as TOFUTLSConfig).
func SafeHTTPClient(timeout time.Duration, tlsCfg *tls.Config, allowLoopbackForTests bool, extraAllowedPorts ...uint16) *http.Client {
	if timeout <= 0 {
		timeout = 30 * time.Second
	}
	tr := &http.Transport{
		DialContext:           SafeDialContext(allowLoopbackForTests, extraAllowedPorts...),
		TLSClientConfig:       tlsCfg,
		TLSHandshakeTimeout:   10 * time.Second,
		ExpectContinueTimeout: 0,
		ResponseHeaderTimeout: timeout,
		DisableKeepAlives:     true,
		MaxIdleConns:          0,
	}
	return &http.Client{
		Transport:     tr,
		Timeout:       timeout,
		CheckRedirect: RejectRedirects,
	}
}
