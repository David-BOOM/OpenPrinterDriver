package discovery

import (
	"net/netip"
	"strings"
	"testing"
)

// FuzzParseWSDiscovery fuzzes the bounded stdlib encoding/xml WS-Discovery
// ProbeMatch/Hello parser against untrusted SOAP payloads, XXE/Billion-Laughs
// directives, deep nesting, and XAddrs SSRF injection attempts.
func FuzzParseWSDiscovery(f *testing.F) {
	f.Add([]byte(`<?xml version="1.0" encoding="utf-8"?>
<soap:Envelope xmlns:soap="http://www.w3.org/2003/05/soap-envelope"
               xmlns:wsa="http://schemas.xmlsoap.org/ws/2004/08/addressing"
               xmlns:wsd="http://schemas.xmlsoap.org/ws/2005/04/discovery">
  <soap:Body>
    <wsd:ProbeMatches>
      <wsd:ProbeMatch>
        <wsa:EndpointReference><wsa:Address>urn:uuid:1c852a4d-b800-1f08-abcd-308d99fafac2</wsa:Address></wsa:EndpointReference>
        <wsd:Types>wprt:PrintDeviceType</wsd:Types>
        <wsd:XAddrs>http://192.168.1.42:3911/wsd/print</wsd:XAddrs>
      </wsd:ProbeMatch>
    </wsd:ProbeMatches>
  </soap:Body>
</soap:Envelope>`))
	f.Add([]byte(`<!DOCTYPE lolz [<!ENTITY lol "lol">]><soap:Envelope>&lol;</soap:Envelope>`))
	f.Add([]byte(strings.Repeat("<a>", 40) + strings.Repeat("</a>", 40)))
	f.Add([]byte(`<ProbeMatch><XAddrs>http://127.0.0.1:80/ http://169.254.169.254:80/</XAddrs></ProbeMatch>`))
	f.Add([]byte{})

	srcIP := netip.MustParseAddr("192.168.1.42")

	f.Fuzz(func(t *testing.T, data []byte) {
		matches, err := ParseWSDProbeMatch(data, srcIP, false)
		if err != nil {
			return
		}
		for _, m := range matches {
			if m.SourceIP != srcIP {
				t.Fatalf("unexpected source IP %v != %v", m.SourceIP, srcIP)
			}
			for _, xaddr := range m.XAddrs {
				if !strings.Contains(xaddr, "192.168.1.42") {
					t.Fatalf("source-IP binding violated: accepted XAddr %q for source %s", xaddr, srcIP)
				}
			}
		}
	})
}
