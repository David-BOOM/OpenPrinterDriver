package security

import (
	"crypto/sha256"
	"crypto/subtle"
	"crypto/tls"
	"crypto/x509"
	"encoding/hex"
	"errors"
	"fmt"
	"strings"
)

var (
	// ErrCertPinMismatch is returned when a peer's TLS leaf SPKI SHA-256 does not
	// match the pinned fingerprint. Callers MUST hard-pause and never downgrade to plaintext.
	ErrCertPinMismatch = errors.New("security: TLS certificate SPKI pin mismatch")
	// ErrNoPeerCert is returned when a TLS peer presents no parseable leaf certificate.
	ErrNoPeerCert = errors.New("security: TLS peer presented no certificate")
)

// CertSPKISHA256 computes the lowercase hex SHA-256 digest of cert's SubjectPublicKeyInfo.
func CertSPKISHA256(cert *x509.Certificate) string {
	if cert == nil || len(cert.RawSubjectPublicKeyInfo) == 0 {
		return ""
	}
	sum := sha256.Sum256(cert.RawSubjectPublicKeyInfo)
	return hex.EncodeToString(sum[:])
}

// NormalizeSPKIPin canonicalizes a hex SPKI SHA-256 fingerprint by trimming
// whitespace, stripping an optional "sha256:" prefix and colons, and lowercasing.
func NormalizeSPKIPin(pin string) string {
	s := strings.TrimSpace(strings.ToLower(pin))
	s = strings.TrimPrefix(s, "sha256:")
	s = strings.ReplaceAll(s, ":", "")
	return s
}

// TOFUTLSConfig returns a *tls.Config enforcing TLS >= 1.2 with RFC 8010/7435
// Trust-On-First-Use SPKI pinning:
//   - If pinnedSPKI != "", the leaf certificate's SPKI SHA-256 MUST match pinnedSPKI
//     in constant time; any mismatch fails the handshake with ErrCertPinMismatch.
//   - If pinnedSPKI == "" (initial user-initiated pairing), onFirstSeen is invoked
//     with the leaf certificate's SPKI SHA-256 hex digest so the caller can persist it.
func TOFUTLSConfig(pinnedSPKI string, onFirstSeen func(spki string)) *tls.Config {
	want := NormalizeSPKIPin(pinnedSPKI)
	hasPin := strings.TrimSpace(pinnedSPKI) != ""
	return &tls.Config{
		MinVersion: tls.VersionTLS12,
		// Canonical Go TOFU pattern: self-signed consumer printer certificates cannot
		// chain to OS CAs, so verification is strictly delegated to VerifyPeerCertificate.
		InsecureSkipVerify: true, //nolint:gosec // verified unconditionally below via SPKI pin
		VerifyPeerCertificate: func(rawCerts [][]byte, _ [][]*x509.Certificate) error {
			if len(rawCerts) == 0 {
				return ErrNoPeerCert
			}
			leaf, err := x509.ParseCertificate(rawCerts[0])
			if err != nil {
				return fmt.Errorf("security: parse peer cert: %w", err)
			}
			got := CertSPKISHA256(leaf)
			if got == "" {
				return ErrNoPeerCert
			}
			if hasPin {
				if want == "" || subtle.ConstantTimeCompare([]byte(got), []byte(want)) != 1 {
					return fmt.Errorf("%w: got %s, expected %s", ErrCertPinMismatch, got, want)
				}
				return nil
			}
			if onFirstSeen != nil {
				onFirstSeen(got)
			}
			return nil
		},
	}
}
