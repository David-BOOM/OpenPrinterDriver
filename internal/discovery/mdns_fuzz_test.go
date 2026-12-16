package discovery

import (
	"encoding/binary"
	"testing"
)

// FuzzParseMDNS fuzzes the bounded pure-Go RFC 6762/6763 DNS/mDNS wire parser,
// TXT sanitizer, and observation builder against malformed packets, compression
// pointer loops, oversized labels/records, and hostile TXT fields.
func FuzzParseMDNS(f *testing.F) {
	// Seed 1: Valid PTR query.
	if q, err := BuildMDNSQuery(DefaultMDNSServices); err == nil {
		f.Add(q)
	}
	// Seed 2: Minimal empty header.
	f.Add(make([]byte, 12))
	// Seed 3: Direct compression pointer self-loop (0xC0 0x0C).
	loopPkt := make([]byte, 18)
	binary.BigEndian.PutUint16(loopPkt[4:6], 1) // 1 question
	loopPkt[12] = 0xC0
	loopPkt[13] = 0x0C
	f.Add(loopPkt)
	// Seed 4: Realistic HP Smart Tank mDNS response packet.
	f.Add(buildTestHPResponsePacket("192.168.1.42", 443, "ipp/print", "http://192.168.1.42/"))
	// Seed 5: Truncated / oversized record counts.
	badCounts := make([]byte, 12)
	binary.BigEndian.PutUint16(badCounts[6:8], 0xFFFF)
	f.Add(badCounts)

	f.Fuzz(func(t *testing.T, data []byte) {
		pkt, err := ParseDNSPacket(data)
		if err != nil {
			return
		}
		if pkt == nil {
			t.Fatal("ParseDNSPacket returned nil packet with nil error")
		}
		// Ensure downstream TXT sanitization & observation conversion never panic
		// and never emit SSRF/loopback addresses under production settings.
		obsList := MDNSPacketsToObservations([]*DNSPacket{pkt}, MDNSOptions{
			AllowLoopbackForTests: false,
		})
		for _, obs := range obsList {
			if obs.Endpoint.Host == "127.0.0.1" || obs.Endpoint.Host == "::1" || obs.Endpoint.Host == "169.254.169.254" {
				t.Fatalf("SSRF host leaked through mDNS parser: %q", obs.Endpoint.Host)
			}
		}
	})
}
