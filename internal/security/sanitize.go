package security

import (
	"errors"
	"fmt"
	"net/netip"
	"net/url"
	"strconv"
	"strings"
	"unicode/utf8"
)

var (
	// ErrInvalidSlug indicates a printer slug violates the strict allowlist.
	ErrInvalidSlug = errors.New("security: invalid printer slug")
	// ErrInvalidQueueName indicates an OS print queue name violates the command-injection allowlist.
	ErrInvalidQueueName = errors.New("security: invalid queue name")
	// ErrInvalidAdminURL indicates a printer admin URL is unsafe or non-LAN.
	ErrInvalidAdminURL = errors.New("security: invalid or unsafe admin URL")
	// ErrInvalidResourcePath indicates an IPP resource path contains traversal or smuggling characters.
	ErrInvalidResourcePath = errors.New("security: invalid IPP resource path")
	// ErrInvalidUUID indicates a malformed RFC 4122 UUID string.
	ErrInvalidUUID = errors.New("security: invalid UUID")
	// ErrInvalidMIMEType indicates a malformed PDL MIME type string.
	ErrInvalidMIMEType = errors.New("security: invalid MIME type")
	// ErrInvalidJobID indicates a print job ID violates the strict allowlist.
	ErrInvalidJobID = errors.New("security: invalid job ID")
)

// StripControlAndBidi removes C0/C1 control characters (including NUL, CR, LF),
// DEL, invalid UTF-8 sequences, and Unicode directional/bidi override characters
// (U+202A-U+202E, U+2066-U+2069, U+200E, U+200F, U+061C). If maxLen >= 0, the
// output is truncated cleanly on a UTF-8 rune boundary to at most maxLen bytes.
func StripControlAndBidi(s string, maxLen int) string {
	if maxLen == 0 || s == "" {
		return ""
	}
	var b strings.Builder
	capHint := len(s)
	if maxLen > 0 && capHint > maxLen {
		capHint = maxLen
	}
	b.Grow(capHint)

	for i := 0; i < len(s); {
		r, size := utf8.DecodeRuneInString(s[i:])
		i += size
		if r == utf8.RuneError && size == 1 {
			continue
		}
		if isControlOrBidi(r) {
			continue
		}
		if maxLen > 0 && b.Len()+size > maxLen {
			break
		}
		b.WriteRune(r)
	}
	return b.String()
}

func isControlOrBidi(r rune) bool {
	if r <= 0x1F || (r >= 0x7F && r <= 0x9F) {
		return true
	}
	switch {
	case r >= 0x202A && r <= 0x202E: // LRE, RLE, PDF, LRO, RLO
		return true
	case r >= 0x2066 && r <= 0x2069: // LRI, RLI, FSI, PDI
		return true
	case r == 0x200E || r == 0x200F || r == 0x061C: // LRM, RLM, ALM
		return true
	default:
		return false
	}
}

// ValidateJobID enforces ^[a-zA-Z0-9][a-zA-Z0-9_-]{0,63}$ for spool/API/IPC job IDs.
func ValidateJobID(id string) error {
	if len(id) < 1 || len(id) > 64 {
		return fmt.Errorf("%w: length must be 1..64", ErrInvalidJobID)
	}
	if !isASCIIAlnum(id[0]) {
		return fmt.Errorf("%w: must start with [a-zA-Z0-9]", ErrInvalidJobID)
	}
	for i := 1; i < len(id); i++ {
		c := id[i]
		if !isASCIIAlnum(c) && c != '_' && c != '-' {
			return fmt.Errorf("%w: disallowed character %q", ErrInvalidJobID, c)
		}
	}
	return nil
}

// ValidatePrinterSlug enforces ^[a-z0-9][a-z0-9_-]{0,47}$ (no "..", no leading "-").
func ValidatePrinterSlug(slug string) error {
	if len(slug) < 1 || len(slug) > 48 {
		return fmt.Errorf("%w: length must be 1..48", ErrInvalidSlug)
	}
	if !isLowerAlnum(slug[0]) {
		return fmt.Errorf("%w: must start with [a-z0-9]", ErrInvalidSlug)
	}
	for i := 1; i < len(slug); i++ {
		c := slug[i]
		if !isLowerAlnum(c) && c != '_' && c != '-' {
			return fmt.Errorf("%w: disallowed character %q", ErrInvalidSlug, c)
		}
	}
	return nil
}

// ValidateCUPSQueueID enforces ^opd-[a-z0-9-]{1,48}$ for managed CUPS queue identifiers.
func ValidateCUPSQueueID(id string) error {
	if !strings.HasPrefix(id, "opd-") {
		return fmt.Errorf("%w: CUPS queue ID must start with opd-", ErrInvalidQueueName)
	}
	rest := id[len("opd-"):]
	if len(rest) < 1 || len(rest) > 48 {
		return fmt.Errorf("%w: CUPS queue ID suffix length must be 1..48", ErrInvalidQueueName)
	}
	for i := 0; i < len(rest); i++ {
		c := rest[i]
		if !isLowerAlnum(c) && c != '-' {
			return fmt.Errorf("%w: disallowed character %q", ErrInvalidQueueName, c)
		}
	}
	return nil
}

// ValidateQueueName enforces a strict allowlist for OS print queue display names:
// 1..64 ASCII chars in [A-Za-z0-9 _.-], no leading/trailing space, no leading '-' or '.',
// no "--" flag sequence, and no ".." traversal sequence. This blocks all shell/PowerShell
// and CLI argument injection vectors ($(...), backticks, ;, |, &, <, >, quotes, slashes,
// CRLF, NUL, and option flags).
func ValidateQueueName(name string) error {
	if len(name) < 1 || len(name) > 64 {
		return fmt.Errorf("%w: length must be 1..64", ErrInvalidQueueName)
	}
	if name[0] == ' ' || name[len(name)-1] == ' ' {
		return fmt.Errorf("%w: leading or trailing space disallowed", ErrInvalidQueueName)
	}
	if name[0] == '-' || name[0] == '.' {
		return fmt.Errorf("%w: cannot start with '-' or '.'", ErrInvalidQueueName)
	}
	if strings.Contains(name, "..") || strings.Contains(name, "--") {
		return fmt.Errorf("%w: '..' and '--' sequences disallowed", ErrInvalidQueueName)
	}
	for i := 0; i < len(name); i++ {
		c := name[i]
		if !isASCIIAlnum(c) && c != ' ' && c != '_' && c != '.' && c != '-' {
			return fmt.Errorf("%w: disallowed character 0x%02x", ErrInvalidQueueName, c)
		}
	}
	return nil
}

// ValidateAdminURL verifies that raw is a clean http:// or https:// URL targeting
// a safe non-loopback, non-metadata LAN host: either a private RFC1918/ULA IP literal,
// an mDNS .local hostname, or a single-label LAN hostname (rejecting javascript:, file:,
// data:, userinfo spoofing, loopback/metadata/WAN IPs, multi-label public Internet
// domains, numeric/hex IP obfuscation, and control/bidi characters).
func ValidateAdminURL(raw string) (string, error) {
	if raw == "" || len(raw) > 2048 {
		return "", fmt.Errorf("%w: empty or too long", ErrInvalidAdminURL)
	}
	for _, r := range raw {
		if isControlOrBidi(r) || r == ' ' || r == '\\' {
			return "", fmt.Errorf("%w: control, whitespace, or backslash character disallowed", ErrInvalidAdminURL)
		}
	}
	u, err := url.Parse(raw)
	if err != nil {
		return "", fmt.Errorf("%w: %v", ErrInvalidAdminURL, err)
	}
	scheme := strings.ToLower(u.Scheme)
	if scheme != "http" && scheme != "https" {
		return "", fmt.Errorf("%w: scheme %q not allowed", ErrInvalidAdminURL, u.Scheme)
	}
	if u.User != nil {
		return "", fmt.Errorf("%w: userinfo disallowed", ErrInvalidAdminURL)
	}
	host := u.Hostname()
	if host == "" {
		return "", fmt.Errorf("%w: missing host", ErrInvalidAdminURL)
	}

	if portStr := u.Port(); portStr != "" {
		p, err := strconv.Atoi(portStr)
		if err != nil || p < 1 || p > 65535 || !IsAllowedPrinterPort(uint16(p)) {
			return "", fmt.Errorf("%w: port %q not allowed", ErrInvalidAdminURL, portStr)
		}
	}

	if err := validateAdminHost(host); err != nil {
		return "", err
	}

	u.Scheme = scheme
	return u.String(), nil
}

func validateAdminHost(host string) error {
	// If literal IP (including IPv4-mapped IPv6 or zoned IPv6), enforce strict SSRF IP rules.
	if addr, err := netip.ParseAddr(host); err == nil {
		if err := ValidatePrinterIP(addr, false); err != nil {
			return fmt.Errorf("%w: %v", ErrInvalidAdminURL, err)
		}
		return nil
	}

	hasTrailingDot := strings.HasSuffix(host, ".")
	lower := strings.ToLower(strings.TrimSuffix(host, "."))
	if lower == "" || len(lower) > 253 {
		return fmt.Errorf("%w: invalid hostname", ErrInvalidAdminURL)
	}
	if lower == "localhost" || lower == "localhost.local" || strings.HasSuffix(lower, ".localhost") ||
		lower == "ip6-localhost" || lower == "ip6-loopback" ||
		lower == "metadata.google.internal" || lower == "metadata.goog" ||
		lower == "metadata" || lower == "instance-data" {
		return fmt.Errorf("%w: forbidden host %q", ErrInvalidAdminURL, host)
	}

	labels := strings.Split(lower, ".")
	for _, lbl := range labels {
		if len(lbl) == 0 || len(lbl) > 63 || lbl[0] == '-' || lbl[len(lbl)-1] == '-' {
			return fmt.Errorf("%w: invalid hostname label %q", ErrInvalidAdminURL, lbl)
		}
		for i := 0; i < len(lbl); i++ {
			c := lbl[i]
			if !isLowerAlnum(c) && c != '-' {
				return fmt.Errorf("%w: disallowed hostname char %q", ErrInvalidAdminURL, c)
			}
		}
	}

	// CSO-05: Restrict non-IP hostnames strictly to mDNS .local domains or
	// single-label LAN hostnames (no dots, no trailing root dot), rejecting all
	// multi-label public Internet domains (e.g., phishing.example.com, 127.0.0.1.nip.io).
	if len(labels) == 1 {
		if hasTrailingDot {
			return fmt.Errorf("%w: trailing dot disallowed on single-label host %q", ErrInvalidAdminURL, host)
		}
		// Block non-canonical IPv4 numeric/octal/hex obfuscations (e.g., 2130706433, 0x7f000001).
		if isNumericOrHexLabel(labels[0]) {
			return fmt.Errorf("%w: obfuscated numeric host %q disallowed", ErrInvalidAdminURL, host)
		}
		return nil
	}
	if labels[len(labels)-1] != "local" {
		return fmt.Errorf("%w: non-LAN multi-label domain %q disallowed", ErrInvalidAdminURL, host)
	}
	if labels[0] == "localhost" {
		return fmt.Errorf("%w: forbidden host %q", ErrInvalidAdminURL, host)
	}
	return nil
}

func isNumericOrHexLabel(lbl string) bool {
	if lbl == "" {
		return false
	}
	if strings.HasPrefix(lbl, "0x") && len(lbl) > 2 {
		for i := 2; i < len(lbl); i++ {
			if !isHexDigit(lbl[i]) {
				return false
			}
		}
		return true
	}
	for i := 0; i < len(lbl); i++ {
		if lbl[i] < '0' || lbl[i] > '9' {
			return false
		}
	}
	return true
}

// ValidateResourcePath cleans and validates an IPP resource path (e.g., mDNS TXT rp=).
// It normalizes a leading "/", enforces a strict URL path character set, and rejects
// "..", ".", "//", control/bidi characters, URI schemes, and query/fragment/percent smuggling.
func ValidateResourcePath(rp string) (string, error) {
	if len(rp) > 255 {
		return "", fmt.Errorf("%w: length exceeds 255", ErrInvalidResourcePath)
	}
	if rp == "" {
		return "/", nil
	}
	for _, r := range rp {
		if isControlOrBidi(r) {
			return "", fmt.Errorf("%w: control or bidi character disallowed", ErrInvalidResourcePath)
		}
	}
	if strings.Contains(rp, "://") || strings.HasPrefix(rp, "//") {
		return "", fmt.Errorf("%w: scheme or authority prefix disallowed", ErrInvalidResourcePath)
	}
	for i := 0; i < len(rp); i++ {
		c := rp[i]
		if !isASCIIAlnum(c) && c != '/' && c != '.' && c != '_' && c != '~' && c != '-' {
			return "", fmt.Errorf("%w: disallowed character %q", ErrInvalidResourcePath, c)
		}
	}
	clean := rp
	if !strings.HasPrefix(clean, "/") {
		clean = "/" + clean
	}
	if strings.Contains(clean, "//") {
		return "", fmt.Errorf("%w: empty path segment disallowed", ErrInvalidResourcePath)
	}
	for _, seg := range strings.Split(clean[1:], "/") {
		if seg == "." || seg == ".." || strings.Contains(seg, "..") {
			return "", fmt.Errorf("%w: path traversal segment %q disallowed", ErrInvalidResourcePath, seg)
		}
	}
	return clean, nil
}

// ValidateUUID validates a canonical 36-character RFC 4122 UUID string
// (accepting an optional "urn:uuid:" prefix).
func ValidateUUID(s string) error {
	raw := strings.TrimPrefix(strings.ToLower(strings.TrimSpace(s)), "urn:uuid:")
	if len(raw) != 36 {
		return fmt.Errorf("%w: length must be 36", ErrInvalidUUID)
	}
	for i := 0; i < 36; i++ {
		c := raw[i]
		switch i {
		case 8, 13, 18, 23:
			if c != '-' {
				return fmt.Errorf("%w: missing hyphen", ErrInvalidUUID)
			}
		default:
			if !isHexDigit(c) {
				return fmt.Errorf("%w: invalid hex char %q", ErrInvalidUUID, c)
			}
		}
	}
	return nil
}

// ValidateMIMEType validates a PDL MIME type token against ^[a-z0-9.+-]+/[a-z0-9.+-]+$.
func ValidateMIMEType(s string) error {
	if len(s) < 3 || len(s) > 127 {
		return ErrInvalidMIMEType
	}
	slash := strings.IndexByte(s, '/')
	if slash <= 0 || slash == len(s)-1 || strings.IndexByte(s[slash+1:], '/') != -1 {
		return ErrInvalidMIMEType
	}
	for i := 0; i < len(s); i++ {
		if i == slash {
			continue
		}
		c := s[i]
		if !isLowerAlnum(c) && c != '.' && c != '+' && c != '-' {
			return ErrInvalidMIMEType
		}
	}
	return nil
}

func isLowerAlnum(c byte) bool {
	return (c >= 'a' && c <= 'z') || (c >= '0' && c <= '9')
}

func isASCIIAlnum(c byte) bool {
	return isLowerAlnum(c) || (c >= 'A' && c <= 'Z')
}

func isHexDigit(c byte) bool {
	return (c >= '0' && c <= '9') || (c >= 'a' && c <= 'f') || (c >= 'A' && c <= 'F')
}
