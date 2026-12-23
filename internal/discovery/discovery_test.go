package discovery

import (
	"context"
	"encoding/binary"
	"errors"
	"fmt"
	"net"
	"net/netip"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/David-BOOM/OpenPrinterDriver/internal/identity"
	"github.com/gosnmp/gosnmp"
)

// --- Helpers to build realistic DNS wire packets for deterministic tests ---

func appendWireName(buf []byte, name string) []byte {
	clean := strings.TrimSuffix(name, ".")
	if clean == "" {
		return append(buf, 0)
	}
	for _, lbl := range strings.Split(clean, ".") {
		buf = append(buf, byte(len(lbl)))
		buf = append(buf, lbl...)
	}
	return append(buf, 0)
}

func appendRR(buf []byte, name string, rrType uint16, ttl uint32, rdata []byte) []byte {
	buf = appendWireName(buf, name)
	buf = binary.BigEndian.AppendUint16(buf, rrType)
	buf = binary.BigEndian.AppendUint16(buf, dnsClassIN)
	buf = binary.BigEndian.AppendUint32(buf, ttl)
	buf = binary.BigEndian.AppendUint16(buf, uint16(len(rdata)))
	return append(buf, rdata...)
}

func encodeTXTRDATA(entries []string) []byte {
	var out []byte
	for _, e := range entries {
		out = append(out, byte(len(e)))
		out = append(out, e...)
	}
	return out
}

func buildTestHPResponsePacket(ipStr string, port uint16, rp string, adminURL string) []byte {
	service := "_ipps._tcp.local."
	instance := "HP Smart Tank 670._ipps._tcp.local."
	target := "HP308D99.local."

	var buf []byte
	hdr := make([]byte, 12)
	binary.BigEndian.PutUint16(hdr[2:4], 0x8400) // Response, Authoritative
	binary.BigEndian.PutUint16(hdr[6:8], 4)      // 4 answers: PTR, SRV, TXT, A
	buf = append(buf, hdr...)

	// 1. PTR
	ptrRDATA := appendWireName(nil, instance)
	buf = appendRR(buf, service, DNSTypePTR, 120, ptrRDATA)

	// 2. SRV
	var srvRDATA []byte
	srvRDATA = binary.BigEndian.AppendUint16(srvRDATA, 0)
	srvRDATA = binary.BigEndian.AppendUint16(srvRDATA, 0)
	srvRDATA = binary.BigEndian.AppendUint16(srvRDATA, port)
	srvRDATA = appendWireName(srvRDATA, target)
	buf = appendRR(buf, instance, DNSTypeSRV, 120, srvRDATA)

	// 3. TXT
	txtRDATA := encodeTXTRDATA([]string{
		"UUID=1c852a4d-b800-1f08-abcd-308d99fafac2",
		"ty=HP Smart Tank 670 series\r\n\u202e",
		"rp=" + rp,
		"pdl=image/pwg-raster,image/urf,application/PCLm,BAD/MIME/TYPE",
		"Color=T",
		"Duplex=T",
		"mac=30:8D:99:FA:FA:C2",
		"URF=CP1,SRGB24,W8,DM3",
		"qtotal=1",
		"priority=10",
		"adminurl=" + adminURL,
	})
	buf = appendRR(buf, instance, DNSTypeTXT, 120, txtRDATA)

	// 4. A record
	addr := netip.MustParseAddr(ipStr).As4()
	buf = appendRR(buf, target, DNSTypeA, 120, addr[:])

	return buf
}

// --- 1. mDNS Wire Parser, Compression Loop, TXT Sanitizer & TTL Cache Tests ---

func TestMDNSParseAndObservations(t *testing.T) {
	raw := buildTestHPResponsePacket("192.168.1.42", 443, "ipp/print", "http://192.168.1.42/")
	pkt, err := ParseDNSPacket(raw)
	if err != nil {
		t.Fatalf("ParseDNSPacket failed: %v", err)
	}
	if len(pkt.Answers) != 4 {
		t.Fatalf("len(Answers) = %d, want 4", len(pkt.Answers))
	}

	obsList := MDNSPacketsToObservations([]*DNSPacket{pkt}, MDNSOptions{
		ObservedAt: time.Date(2026, 5, 1, 10, 0, 0, 0, time.UTC),
	})
	if len(obsList) != 1 {
		t.Fatalf("len(obsList) = %d, want 1", len(obsList))
	}
	obs := obsList[0]
	if obs.Identity.UUID != "1c852a4d-b800-1f08-abcd-308d99fafac2" {
		t.Errorf("UUID = %q", obs.Identity.UUID)
	}
	if obs.Identity.MakeAndModel != "HP Smart Tank 670 series" {
		t.Errorf("MakeAndModel not sanitized: %q", obs.Identity.MakeAndModel)
	}
	if len(obs.Identity.MACs) != 1 || obs.Identity.MACs[0] != "30:8d:99:fa:fa:c2" {
		t.Errorf("MACs = %v", obs.Identity.MACs)
	}
	if obs.Endpoint.Transport != identity.TransportIPPS || obs.Endpoint.Host != "192.168.1.42" ||
		obs.Endpoint.Port != 443 || obs.Endpoint.ResourcePath != "ipp/print" {
		t.Errorf("unexpected endpoint: %+v", obs.Endpoint)
	}
	if obs.Capabilities == nil || !obs.Capabilities.NativeDuplex || len(obs.Capabilities.DocumentFormats) != 3 {
		t.Errorf("unexpected capabilities: %+v", obs.Capabilities)
	}
}

func TestMDNSCompressionLoopAndBoundsProtection(t *testing.T) {
	t.Run("SelfPointerLoop", func(t *testing.T) {
		pkt := make([]byte, 18)
		binary.BigEndian.PutUint16(pkt[4:6], 1)
		pkt[12] = 0xC0
		pkt[13] = 0x0C // points to offset 12 (self)
		_, err := ParseDNSPacket(pkt)
		if !errors.Is(err, ErrDNSCompressionLoop) {
			t.Fatalf("got err=%v, want ErrDNSCompressionLoop", err)
		}
	})

	t.Run("MutualTwoNodeLoop", func(t *testing.T) {
		pkt := make([]byte, 24)
		binary.BigEndian.PutUint16(pkt[4:6], 1)
		pkt[12] = 0xC0
		pkt[13] = 0x10 // 12 -> 16
		pkt[16] = 0xC0
		pkt[17] = 0x0C // 16 -> 12
		_, err := ParseDNSPacket(pkt)
		if !errors.Is(err, ErrDNSCompressionLoop) {
			t.Fatalf("got err=%v, want ErrDNSCompressionLoop", err)
		}
	})

	t.Run("ExcessiveHopChain", func(t *testing.T) {
		// Build chain of 20 compression pointers (exceeds MaxDNSCompressionHops=16).
		pkt := make([]byte, 12+21*2+4)
		binary.BigEndian.PutUint16(pkt[4:6], 1)
		for i := 0; i < 20; i++ {
			off := 12 + i*2
			next := off + 2
			pkt[off] = 0xC0 | byte(next>>8)
			pkt[off+1] = byte(next & 0xFF)
		}
		pkt[12+20*2] = 0 // root label
		_, err := ParseDNSPacket(pkt)
		if !errors.Is(err, ErrDNSCompressionLoop) {
			t.Fatalf("got err=%v, want ErrDNSCompressionLoop", err)
		}
	})

	t.Run("PacketTooLarge", func(t *testing.T) {
		big := make([]byte, MaxDNSPacketSize+1)
		_, err := ParseDNSPacket(big)
		if !errors.Is(err, ErrDNSPacketTooLarge) {
			t.Fatalf("got err=%v, want ErrDNSPacketTooLarge", err)
		}
	})

	t.Run("SSRFAndTXTSanitization", func(t *testing.T) {
		// Malicious loopback A record must be dropped when AllowLoopbackForTests is false.
		raw := buildTestHPResponsePacket("127.0.0.1", 443, "../../etc/passwd", "javascript:alert(1)")
		pkt, err := ParseDNSPacket(raw)
		if err != nil {
			t.Fatalf("ParseDNSPacket failed: %v", err)
		}
		if obs := MDNSPacketsToObservations([]*DNSPacket{pkt}, MDNSOptions{AllowLoopbackForTests: false}); len(obs) != 0 {
			t.Fatalf("loopback mDNS record leaked: %+v", obs)
		}

		// TXT parser must strip invalid rp and hostile adminurl.
		txt := ParseMDNSTXT([]string{
			"rp=../../etc/passwd",
			"adminurl=http://127.0.0.1/admin",
			"ty=Evil\x00\r\n\u202ePrinter",
			"pdl=image/pwg-raster,javascript/evil;x=1",
		})
		if txt.ResourcePath != "" {
			t.Errorf("hostile rp accepted: %q", txt.ResourcePath)
		}
		if txt.AdminURL != "" {
			t.Errorf("loopback adminurl accepted: %q", txt.AdminURL)
		}
		if txt.MakeAndModel != "EvilPrinter" {
			t.Errorf("bidi/control not stripped: %q", txt.MakeAndModel)
		}
		if len(txt.PDLs) != 1 || txt.PDLs[0] != "image/pwg-raster" {
			t.Errorf("invalid MIME leaked into PDLs: %v", txt.PDLs)
		}
	})

	t.Run("BuildQueryRoundTrip", func(t *testing.T) {
		q, err := BuildMDNSQuery(DefaultMDNSServices)
		if err != nil {
			t.Fatalf("BuildMDNSQuery failed: %v", err)
		}
		pkt, err := ParseDNSPacket(q)
		if err != nil {
			t.Fatalf("ParseDNSPacket(query) failed: %v", err)
		}
		if len(pkt.Questions) != len(DefaultMDNSServices) {
			t.Fatalf("len(Questions) = %d, want %d", len(pkt.Questions), len(DefaultMDNSServices))
		}
	})
}

// --- 2. WS-Discovery SOAP Parser, Source-IP SSRF Guard & Loopback UDP Test ---

func TestWSDProbeMatchAndSourceIPSSRFGuard(t *testing.T) {
	srcIP := netip.MustParseAddr("192.168.1.42")

	t.Run("ValidMatchAndMixedSSRF", func(t *testing.T) {
		xmlBody := `<?xml version="1.0" encoding="utf-8"?>
<soap:Envelope xmlns:soap="http://www.w3.org/2003/05/soap-envelope"
               xmlns:wsa="http://schemas.xmlsoap.org/ws/2004/08/addressing"
               xmlns:wsd="http://schemas.xmlsoap.org/ws/2005/04/discovery">
  <soap:Body>
    <wsd:ProbeMatches>
      <wsd:ProbeMatch>
        <wsa:EndpointReference>
          <wsa:Address>urn:uuid:1C852A4D-B800-1F08-ABCD-308D99FAFAC2</wsa:Address>
        </wsa:EndpointReference>
        <wsd:Types>wprt:PrintDeviceType wsdp:Device</wsd:Types>
        <wsd:XAddrs>http://127.0.0.1:80/evil http://169.254.169.254:80/meta http://192.168.1.99:80/other http://192.168.1.42:3911/wsd/print</wsd:XAddrs>
      </wsd:ProbeMatch>
    </wsd:ProbeMatches>
  </soap:Body>
</soap:Envelope>`

		matches, err := ParseWSDProbeMatch([]byte(xmlBody), srcIP, false)
		if err != nil {
			t.Fatalf("ParseWSDProbeMatch failed: %v", err)
		}
		if len(matches) != 1 {
			t.Fatalf("len(matches) = %d, want 1", len(matches))
		}
		m := matches[0]
		if m.WSDUUID != "1c852a4d-b800-1f08-abcd-308d99fafac2" {
			t.Errorf("WSDUUID = %q", m.WSDUUID)
		}
		if len(m.XAddrs) != 1 || m.XAddrs[0] != "http://192.168.1.42:3911/wsd/print" {
			t.Fatalf("only source-bound XAddr should survive, got %v", m.XAddrs)
		}

		obs := WSDMatchesToObservations(matches, time.Now().UTC())
		if len(obs) != 1 || obs[0].Endpoint.Host != "192.168.1.42" || obs[0].Identity.WSDUUID != m.WSDUUID {
			t.Fatalf("unexpected WSD observations: %+v", obs)
		}
	})

	t.Run("RejectsAllSSRFRedirections", func(t *testing.T) {
		xmlBody := `<ProbeMatch>
			<EndpointReference><Address>urn:uuid:aaaaaaaa-bbbb-cccc-dddd-eeeeeeeeeeee</Address></EndpointReference>
			<XAddrs>http://192.168.1.99:80/redirect http://169.254.169.254/latest http://127.0.0.1:631/ipp http://[::ffff:127.0.0.1]:80/ http://printer.evil.com:80/</XAddrs>
		</ProbeMatch>`
		_, err := ParseWSDProbeMatch([]byte(xmlBody), srcIP, false)
		if !errors.Is(err, ErrWSDNoValidMatches) {
			t.Fatalf("expected ErrWSDNoValidMatches for spoofed XAddrs, got %v", err)
		}
	})

	t.Run("RejectsXXEAndDepthAndSize", func(t *testing.T) {
		xxe := `<?xml version="1.0"?><!DOCTYPE foo [<!ENTITY xxe SYSTEM "file:///etc/passwd">]><ProbeMatch><XAddrs>&xxe;</XAddrs></ProbeMatch>`
		if _, err := ParseWSDProbeMatch([]byte(xxe), srcIP, false); !errors.Is(err, ErrWSDMalformedXML) {
			t.Fatalf("XXE not rejected: %v", err)
		}

		deep := strings.Repeat("<a>", MaxWSDXMLDepth+5) + strings.Repeat("</a>", MaxWSDXMLDepth+5)
		if _, err := ParseWSDProbeMatch([]byte(deep), srcIP, false); !errors.Is(err, ErrWSDDepthExceeded) {
			t.Fatalf("deep XML not rejected: %v", err)
		}

		huge := make([]byte, MaxWSDPacketSize+1)
		if _, err := ParseWSDProbeMatch(huge, srcIP, false); !errors.Is(err, ErrWSDPacketTooLarge) {
			t.Fatalf("oversized WSD packet not rejected: %v", err)
		}
	})

	t.Run("LoopbackMockUDPResponder", func(t *testing.T) {
		pc, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1), Port: 0})
		if err != nil {
			t.Fatalf("listen loopback udp: %v", err)
		}
		defer pc.Close()

		done := make(chan struct{})
		go func() {
			defer close(done)
			buf := make([]byte, 4096)
			_ = pc.SetReadDeadline(time.Now().Add(2 * time.Second))
			n, addr, err := pc.ReadFromUDP(buf)
			if err != nil || n == 0 {
				return
			}
			resp := `<?xml version="1.0" encoding="utf-8"?><soap:Envelope xmlns:soap="http://www.w3.org/2003/05/soap-envelope" xmlns:wsa="http://schemas.xmlsoap.org/ws/2004/08/addressing" xmlns:wsd="http://schemas.xmlsoap.org/ws/2005/04/discovery"><soap:Body><wsd:ProbeMatches><wsd:ProbeMatch><wsa:EndpointReference><wsa:Address>urn:uuid:33333333-4444-5555-6666-777777777777</wsa:Address></wsa:EndpointReference><wsd:XAddrs>http://127.0.0.1:3911/wsd</wsd:XAddrs></wsd:ProbeMatch></wsd:ProbeMatches></soap:Body></soap:Envelope>`
			_, _ = pc.WriteToUDP([]byte(resp), addr)
		}()

		obs, err := DiscoverWSD(context.Background(), WSDOptions{
			TargetAddr:            pc.LocalAddr().String(),
			Timeout:               400 * time.Millisecond,
			AllowLoopbackForTests: true,
		})
		<-done
		if err != nil {
			t.Fatalf("DiscoverWSD failed: %v", err)
		}
		if len(obs) != 1 || obs[0].Identity.WSDUUID != "33333333-4444-5555-6666-777777777777" {
			t.Fatalf("unexpected WSD loopback observations: %+v", obs)
		}
	})
}

// --- 3. Cross-Platform ARP Parser & Read-Only OS Smoke Tests ---

func TestARPParsers(t *testing.T) {
	t.Run("LinuxProcNetARP", func(t *testing.T) {
		sample := `IP address       HW type     Flags       HW address            Mask     Device
192.168.1.42     0x1         0x2         30:8D:99:FA:FA:C2     *        wlan0
192.168.1.43     0x1         0x0         30:8d:99:11:22:33     *        wlan0
192.168.1.44     0x1         0x2         00:00:00:00:00:00     *        wlan0
192.168.1.50     0x1         0x2         aa:bb:cc:dd:ee:ff     *        eth0
`
		table := ParseLinuxProcNetARP([]byte(sample))
		if len(table) != 2 {
			t.Fatalf("expected 2 valid Linux ARP entries, got %v", table)
		}
		if ips := table["30:8d:99:fa:fa:c2"]; len(ips) != 1 || ips[0].String() != "192.168.1.42" {
			t.Errorf("unexpected Linux ARP mapping: %v", ips)
		}
		if _, exists := table["30:8d:99:11:22:33"]; exists {
			t.Errorf("incomplete flags=0x0 entry should have been skipped")
		}
	})

	t.Run("DarwinARPAn", func(t *testing.T) {
		sample := `? (192.168.1.42) at 30:8:99:a:fa:c2 on en0 ifscope [ethernet]
? (192.168.1.99) at (incomplete) on en0 ifscope [ethernet]
? (224.0.0.251) at 1:0:5e:0:0:fb on en0 ifscope permanent [ethernet]
? (192.168.1.1) at aa:bb:cc:dd:ee:ff on en0 ifscope [ethernet]
`
		table := ParseDarwinARPOutput([]byte(sample))
		if len(table) != 2 {
			t.Fatalf("expected 2 valid Darwin ARP entries, got %v", table)
		}
		if ips := table["30:08:99:0a:fa:c2"]; len(ips) != 1 || ips[0].String() != "192.168.1.42" {
			t.Errorf("single-digit BSD hex octet normalization failed: %v", table)
		}
	})

	t.Run("LiveReadOnlySnapshotSmoke", func(t *testing.T) {
		table, err := SnapshotARPTable()
		if err != nil {
			t.Fatalf("SnapshotARPTable read-only smoke test failed: %v", err)
		}
		for mac, ips := range table {
			if identity.NormalizeMAC(mac) != mac {
				t.Errorf("unnormalized MAC in SnapshotARPTable: %q", mac)
			}
			for _, ip := range ips {
				if !ip.IsValid() {
					t.Errorf("invalid IP in SnapshotARPTable for %q", mac)
				}
			}
		}
	})
}

// --- 4. SNMP Mock UDP Responder & Error-Bitmask Tests ---

func TestSNMPMockResponderAndSSRFGuard(t *testing.T) {
	// SSRF guard must reject loopback when AllowLoopbackForTests is false.
	if _, err := ProbeSNMP(context.Background(), netip.MustParseAddr("127.0.0.1"), SNMPOptions{AllowLoopbackForTests: false}); err == nil {
		t.Fatalf("ProbeSNMP must reject 127.0.0.1 when AllowLoopbackForTests is false")
	}
	if _, err := ProbeSNMP(context.Background(), netip.MustParseAddr("169.254.169.254"), SNMPOptions{AllowLoopbackForTests: true}); err == nil {
		t.Fatalf("ProbeSNMP must reject link-local metadata IP")
	}

	// Spin up an in-process loopback UDP mock SNMPv2c responder.
	pc, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1), Port: 0})
	if err != nil {
		t.Fatalf("listen loopback snmp udp: %v", err)
	}
	defer pc.Close()

	scalarValues := map[string]gosnmp.SnmpPDU{
		OIDSysDescr:                    {Name: OIDSysDescr, Type: gosnmp.OctetString, Value: []byte("HP Smart Tank 670 series Firmware 2025")},
		OIDSysName:                     {Name: OIDSysName, Type: gosnmp.OctetString, Value: []byte("HP308D99")},
		OIDHRDeviceDescr:               {Name: OIDHRDeviceDescr, Type: gosnmp.OctetString, Value: []byte("HP Smart Tank 670 series")},
		OIDHRPrinterStatus:             {Name: OIDHRPrinterStatus, Type: gosnmp.Integer, Value: 3},
		OIDHRPrinterDetectedErrorState: {Name: OIDHRPrinterDetectedErrorState, Type: gosnmp.OctetString, Value: []byte{0x44, 0x00}}, // bit 1 (noPaper) + bit 5 (jammed)
		OIDPrtGeneralSerialNumber:      {Name: OIDPrtGeneralSerialNumber, Type: gosnmp.OctetString, Value: []byte("CN29K4G123")},
		OIDHPGdStatusID:                {Name: OIDHPGdStatusID, Type: gosnmp.OctetString, Value: []byte("MFG:HP;MDL:Smart Tank 670;SN:CN29K4G123;")},
	}

	walkTable := []gosnmp.SnmpPDU{
		{Name: OIDIfPhysAddressBase + ".1", Type: gosnmp.OctetString, Value: []byte{0x00, 0x00, 0x00, 0x00, 0x00, 0x00}},
		{Name: OIDIfPhysAddressBase + ".2", Type: gosnmp.OctetString, Value: []byte{0x30, 0x8d, 0x99, 0xfa, 0xfa, 0xc2}},
		{Name: OIDPrtMarkerSuppliesDescBase + ".1", Type: gosnmp.OctetString, Value: []byte("Black Ink Tank")},
		{Name: OIDPrtMarkerSuppliesDescBase + ".2", Type: gosnmp.OctetString, Value: []byte("Cyan Ink Tank")},
		{Name: OIDPrtMarkerSuppliesMaxCapBase + ".1", Type: gosnmp.Integer, Value: 100},
		{Name: OIDPrtMarkerSuppliesMaxCapBase + ".2", Type: gosnmp.Integer, Value: 100},
		{Name: OIDPrtMarkerSuppliesLevelBase + ".1", Type: gosnmp.Integer, Value: 72},
		{Name: OIDPrtMarkerSuppliesLevelBase + ".2", Type: gosnmp.Integer, Value: -3}, // RFC 3805 OK sentinel
	}

	codec := &gosnmp.GoSNMP{Version: gosnmp.Version2c, Community: "public"}

	stopCh := make(chan struct{})
	defer close(stopCh)
	go func() {
		buf := make([]byte, 4096)
		for {
			select {
			case <-stopCh:
				return
			default:
			}
			_ = pc.SetReadDeadline(time.Now().Add(100 * time.Millisecond))
			n, addr, err := pc.ReadFromUDP(buf)
			if err != nil {
				continue
			}
			req, err := codec.SnmpDecodePacket(buf[:n])
			if err != nil {
				continue
			}
			resp := &gosnmp.SnmpPacket{
				Version:   req.Version,
				Community: req.Community,
				PDUType:   gosnmp.GetResponse,
				RequestID: req.RequestID,
			}
			switch req.PDUType {
			case gosnmp.GetRequest:
				for _, v := range req.Variables {
					if pdu, ok := scalarValues[v.Name]; ok {
						resp.Variables = append(resp.Variables, pdu)
					} else {
						resp.Variables = append(resp.Variables, gosnmp.SnmpPDU{Name: v.Name, Type: gosnmp.NoSuchObject})
					}
				}
			case gosnmp.GetNextRequest:
				for _, v := range req.Variables {
					found := false
					for _, row := range walkTable {
						if compareOIDs(row.Name, v.Name) > 0 {
							resp.Variables = append(resp.Variables, row)
							found = true
							break
						}
					}
					if !found {
						resp.Variables = append(resp.Variables, gosnmp.SnmpPDU{Name: v.Name, Type: gosnmp.EndOfMibView})
					}
				}
			}
			rawResp, err := resp.MarshalMsg()
			if err == nil {
				_, _ = pc.WriteToUDP(rawResp, addr)
			}
		}
	}()

	port := uint16(pc.LocalAddr().(*net.UDPAddr).Port)
	res, err := ProbeSNMP(context.Background(), netip.MustParseAddr("127.0.0.1"), SNMPOptions{
		Port:                  port,
		Timeout:               1500 * time.Millisecond,
		Retries:               1,
		AllowLoopbackForTests: true,
	})
	if err != nil {
		t.Fatalf("ProbeSNMP mock failed: %v", err)
	}
	if res.Serial != "CN29K4G123" || res.DeviceDescr != "HP Smart Tank 670 series" || res.PrinterStatus != 3 {
		t.Fatalf("unexpected SNMP scalar fields: %+v", res)
	}
	if len(res.MACs) != 1 || res.MACs[0] != "30:8d:99:fa:fa:c2" {
		t.Fatalf("unexpected SNMP MACs: %v", res.MACs)
	}
	if len(res.Supplies) != 2 || res.Supplies[0].Level != 72 || res.Supplies[1].Level != -3 {
		t.Fatalf("unexpected SNMP supplies: %+v", res.Supplies)
	}
	// 0x44 == 0100_0100 -> bit 1 (media-empty-error) + bit 5 (media-jam-error)
	if len(res.ErrorReasons) != 2 || res.ErrorReasons[0] != "media-empty-error" || res.ErrorReasons[1] != "media-jam-error" {
		t.Fatalf("unexpected SNMP error reasons: %v", res.ErrorReasons)
	}

	obs := res.ToObservation(identity.Endpoint{Transport: identity.TransportIPP, Host: "192.168.1.42", Port: 631}, time.Now())
	if obs.Identity.Serial != "CN29K4G123" || obs.Source != "snmp" {
		t.Fatalf("ToObservation mismatch: %+v", obs)
	}
}

// --- 5. Bounded /24 Subnet Probe Tests ---

func TestProbeSubnetGuardsAndConcurrency(t *testing.T) {
	// 1. SSRF: loopback / link-local / public WAN must make ZERO dials when AllowLoopbackForTests is false.
	var dialed atomic.Int32
	fakeDial := func(ctx context.Context, network, addr string) (net.Conn, error) {
		dialed.Add(1)
		return nil, errors.New("refused")
	}
	for _, blocked := range []string{"127.0.0.1/32", "169.254.169.0/24", "8.8.8.0/24"} {
		_, _ = ProbeSubnet(context.Background(), netip.MustParsePrefix(blocked), SubnetProbeOptions{
			AllowLoopbackForTests: false,
			DialFunc:              fakeDial,
		})
	}
	if dialed.Load() != 0 {
		t.Fatalf("SSRF guard failed: made %d dials on blocked prefixes", dialed.Load())
	}

	// 2. Prefix /16 MUST be clamped to /24 (<= 254 hosts * 1 port = 254 dials) & respect concurrency cap.
	var count, active, peak atomic.Int32
	cands, err := ProbeSubnet(context.Background(), netip.MustParsePrefix("192.168.42.5/16"), SubnetProbeOptions{
		Ports:          []uint16{631},
		MaxConcurrency: 100, // must be clamped to 24
		DialFunc: func(ctx context.Context, network, addr string) (net.Conn, error) {
			cur := active.Add(1)
			for {
				p := peak.Load()
				if cur <= p || peak.CompareAndSwap(p, cur) {
					break
				}
			}
			defer active.Add(-1)
			count.Add(1)
			if addr == "192.168.42.42:631" {
				c1, c2 := net.Pipe()
				_ = c2.Close()
				return c1, nil
			}
			return nil, errors.New("refused")
		},
	})
	if err != nil {
		t.Fatalf("ProbeSubnet failed: %v", err)
	}
	if count.Load() != 254 {
		t.Fatalf("/16 clamp failed: dialed %d hosts, want 254", count.Load())
	}
	if peak.Load() > DefaultSubnetMaxConcurrency {
		t.Fatalf("concurrency cap exceeded: peak=%d > %d", peak.Load(), DefaultSubnetMaxConcurrency)
	}
	if len(cands) != 1 || cands[0].IP.String() != "192.168.42.42" || cands[0].Port != 631 {
		t.Fatalf("unexpected subnet candidates: %+v", cands)
	}

	// 3. Real loopback TCP listener smoke test on 127.0.0.1/32 (AllowLoopbackForTests=true).
	ln, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen loopback tcp: %v", err)
	}
	defer ln.Close()
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			_ = c.Close()
		}
	}()
	testPort := uint16(ln.Addr().(*net.TCPAddr).Port)
	found, err := ProbeSubnet(context.Background(), netip.MustParsePrefix("127.0.0.1/32"), SubnetProbeOptions{
		Ports:                 []uint16{testPort},
		AllowLoopbackForTests: true,
	})
	if err != nil || len(found) != 1 || found[0].Port != testPort {
		t.Fatalf("loopback TCP subnet probe failed: found=%+v err=%v", found, err)
	}
}

// --- 6. Manager Discover, 3-Stage Relocate Escalation & Passive Hello Bus ---

func TestManagerRelocateThreeStageEscalation(t *testing.T) {
	pairedRec := identity.PrinterRecord{
		ID:     "hp-smart-tank-670-main",
		Paired: true,
		Identity: identity.PrinterIdentity{
			UUID:         "1c852a4d-b800-1f08-abcd-308d99fafac2",
			MACs:         []string{"30:8d:99:fa:fa:c2"},
			MakeAndModel: "HP Smart Tank 670 series",
		},
		Endpoints: []identity.Endpoint{
			{Transport: identity.TransportIPPS, Host: "192.168.1.42", Port: 443, ResourcePath: "ipp/print"},
		},
	}

	t.Run("Stage1_ARPHitSkipsMulticastAndSubnet", func(t *testing.T) {
		var mdnsCalled, wsdCalled, subnetCalled bool
		m := NewManager()
		m.LookupIPByMACFunc = func(mac string) ([]netip.Addr, error) {
			return []netip.Addr{netip.MustParseAddr("192.168.1.88")}, nil
		}
		m.BrowseMDNSFunc = func(ctx context.Context, opts MDNSOptions) ([]identity.Observation, error) {
			mdnsCalled = true
			return nil, nil
		}
		m.DiscoverWSDFunc = func(ctx context.Context, opts WSDOptions) ([]identity.Observation, error) {
			wsdCalled = true
			return nil, nil
		}
		m.ProbeSubnetFunc = func(ctx context.Context, prefix netip.Prefix, opts SubnetProbeOptions) ([]SubnetCandidate, error) {
			subnetCalled = true
			return nil, nil
		}

		obs, err := m.Relocate(context.Background(), pairedRec)
		if err != nil {
			t.Fatalf("Relocate Stage 1 failed: %v", err)
		}
		if len(obs) != 1 || obs[0].Endpoint.Host != "192.168.1.88" || obs[0].Source != "arp" {
			t.Fatalf("unexpected Stage 1 result: %+v", obs)
		}
		if mdnsCalled || wsdCalled || subnetCalled {
			t.Fatalf("Stage 1 hit should short-circuit Stages 2 & 3 (mdns=%v wsd=%v subnet=%v)", mdnsCalled, wsdCalled, subnetCalled)
		}
	})

	t.Run("Stage2_MDNSHitFiltersWrongUUIDAndSkipsSubnet", func(t *testing.T) {
		var subnetCalled bool
		m := NewManager()
		m.LookupIPByMACFunc = func(mac string) ([]netip.Addr, error) { return nil, nil }
		m.BrowseMDNSFunc = func(ctx context.Context, opts MDNSOptions) ([]identity.Observation, error) {
			return []identity.Observation{
				// Colliding wrong printer — MUST be filtered out!
				{
					Identity: identity.PrinterIdentity{UUID: "99999999-9999-9999-9999-999999999999", MakeAndModel: "HP Smart Tank 670 series"},
					Endpoint: identity.Endpoint{Transport: identity.TransportIPPS, Host: "192.168.1.42", Port: 443},
					Source:   "mdns",
				},
				// True printer at new DHCP IP!
				{
					Identity: identity.PrinterIdentity{UUID: "1c852a4d-b800-1f08-abcd-308d99fafac2", MakeAndModel: "HP Smart Tank 670 series"},
					Endpoint: identity.Endpoint{Transport: identity.TransportIPPS, Host: "192.168.1.91", Port: 443, ResourcePath: "ipp/print"},
					Source:   "mdns",
				},
			}, nil
		}
		m.DiscoverWSDFunc = func(ctx context.Context, opts WSDOptions) ([]identity.Observation, error) { return nil, nil }
		m.ProbeSubnetFunc = func(ctx context.Context, prefix netip.Prefix, opts SubnetProbeOptions) ([]SubnetCandidate, error) {
			subnetCalled = true
			return nil, nil
		}

		obs, err := m.Relocate(context.Background(), pairedRec)
		if err != nil {
			t.Fatalf("Relocate Stage 2 failed: %v", err)
		}
		if len(obs) != 1 || obs[0].Endpoint.Host != "192.168.1.91" {
			t.Fatalf("expected only true UUID match at .91, got %+v", obs)
		}
		if subnetCalled {
			t.Fatalf("Stage 2 hit should not invoke Stage 3 subnet probe")
		}
	})

	t.Run("Stage3_SubnetFallbackAndRateLimit", func(t *testing.T) {
		var subnetCalls int
		m := NewManager()
		m.SubnetMinInterval = 10 * time.Second
		m.LookupIPByMACFunc = func(mac string) ([]netip.Addr, error) { return nil, nil }
		m.BrowseMDNSFunc = func(ctx context.Context, opts MDNSOptions) ([]identity.Observation, error) { return nil, nil }
		m.DiscoverWSDFunc = func(ctx context.Context, opts WSDOptions) ([]identity.Observation, error) { return nil, nil }
		m.ProbeSubnetFunc = func(ctx context.Context, prefix netip.Prefix, opts SubnetProbeOptions) ([]SubnetCandidate, error) {
			subnetCalls++
			if prefix.String() != "192.168.1.0/24" {
				t.Errorf("expected /24 derived from last endpoint, got %s", prefix)
			}
			return []SubnetCandidate{{IP: netip.MustParseAddr("192.168.1.105"), Port: 631, Transport: identity.TransportIPP}}, nil
		}

		obs, err := m.Relocate(context.Background(), pairedRec)
		if err != nil || len(obs) != 1 || obs[0].Endpoint.Host != "192.168.1.105" {
			t.Fatalf("Stage 3 fallback failed: obs=%+v err=%v", obs, err)
		}
		// Immediate second Stage 3 relocation must be rate-limited (1/10s S5 guard).
		obs2, err := m.Relocate(context.Background(), pairedRec)
		if err != nil || len(obs2) != 0 || subnetCalls != 1 {
			t.Fatalf("expected S5 rate limit on back-to-back /24 probe: calls=%d obs2=%+v err=%v", subnetCalls, obs2, err)
		}
	})

	t.Run("ExtraProbersAndPassiveHelloBus", func(t *testing.T) {
		m := NewManager()
		m.ExtraProbers = []Prober{
			ProberFunc(func(ctx context.Context) ([]identity.Observation, error) {
				return []identity.Observation{{
					Identity: identity.PrinterIdentity{UUID: "1c852a4d-b800-1f08-abcd-308d99fafac2"},
					Endpoint: identity.Endpoint{Transport: identity.TransportIPP, Host: "192.168.1.77", Port: 631},
					Source:   "mock",
				}}, nil
			}),
		}

		obs, err := m.Discover(context.Background(), DiscoverOptions{
			EnableMDNS: false,
			EnableWSD:  false,
			Timeout:    500 * time.Millisecond,
		})
		if err != nil || len(obs) != 1 || obs[0].Endpoint.Host != "192.168.1.77" {
			t.Fatalf("ExtraProbers discovery failed: obs=%+v err=%v", obs, err)
		}

		ch, unsub := m.SubscribeHello()
		defer unsub()
		m.PublishHello(obs[0])
		select {
		case got := <-ch:
			if got.Endpoint.Host != "192.168.1.77" {
				t.Fatalf("unexpected Hello payload: %+v", got)
			}
		case <-time.After(time.Second):
			t.Fatal("timed out waiting for passive Hello event")
		}
	})
}

func TestScanPacketCapResistsUDPFlood(t *testing.T) {
	if MaxScanPackets != 2000 {
		t.Fatalf("MaxScanPackets = %d, want 2000", MaxScanPackets)
	}

	origCap := scanPacketCap
	scanPacketCap = 10
	defer func() { scanPacketCap = origCap }()

	t.Run("WSDUDPFloodCapped", func(t *testing.T) {
		srvConn, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1), Port: 0})
		if err != nil {
			t.Fatalf("ListenUDP: %v", err)
		}
		defer srvConn.Close()

		done := make(chan struct{})
		go func() {
			defer close(done)
			buf := make([]byte, 4096)
			_ = srvConn.SetReadDeadline(time.Now().Add(2 * time.Second))
			_, clientAddr, rerr := srvConn.ReadFromUDP(buf)
			if rerr != nil {
				return
			}
			for i := 0; i < 40; i++ {
				reply := fmt.Sprintf(`<?xml version="1.0" encoding="utf-8"?>
<soap:Envelope xmlns:soap="http://www.w3.org/2003/05/soap-envelope"
               xmlns:wsa="http://schemas.xmlsoap.org/ws/2004/08/addressing"
               xmlns:wsd="http://schemas.xmlsoap.org/ws/2005/04/discovery">
  <soap:Body><wsd:ProbeMatches><wsd:ProbeMatch>
    <wsa:EndpointReference><wsa:Address>urn:uuid:11111111-2222-4333-8444-%012d</wsa:Address></wsa:EndpointReference>
    <wsd:Types>wsdp:Device print:PrintDeviceType</wsd:Types>
    <wsd:XAddrs>http://127.0.0.1:3911/wsd</wsd:XAddrs>
  </wsd:ProbeMatch></wsd:ProbeMatches></soap:Body>
</soap:Envelope>`, i)
				_, _ = srvConn.WriteToUDP([]byte(reply), clientAddr)
				time.Sleep(time.Millisecond)
			}
		}()

		start := time.Now()
		obs, err := DiscoverWSD(context.Background(), WSDOptions{
			Timeout:               3 * time.Second,
			TargetAddr:            srvConn.LocalAddr().String(),
			AllowLoopbackForTests: true,
		})
		elapsed := time.Since(start)
		<-done
		if err != nil {
			t.Fatalf("DiscoverWSD failed: %v", err)
		}
		if len(obs) == 0 || len(obs) > 10 {
			t.Fatalf("DiD #7 regression: WSD scan returned %d observations with cap=10 (want 1..10)", len(obs))
		}
		if elapsed >= 2*time.Second {
			t.Fatalf("DiD #7 regression: DiscoverWSD waited %v instead of exiting promptly at packet cap=10", elapsed)
		}
	})

	t.Run("MDNSUDPFloodCapped", func(t *testing.T) {
		recvConn, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1), Port: 0})
		if err != nil {
			t.Fatalf("ListenUDP recv: %v", err)
		}
		defer recvConn.Close()

		sendConn, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1), Port: 0})
		if err != nil {
			t.Fatalf("ListenUDP send: %v", err)
		}
		defer sendConn.Close()

		// Build a valid minimal mDNS response packet with 1 A record answer.
		var pkt []byte
		pkt = append(pkt, 0x00, 0x00, 0x84, 0x00, 0x00, 0x00, 0x00, 0x01, 0x00, 0x00, 0x00, 0x00)
		pkt = appendWireName(pkt, "printer.local.")
		pkt = append(pkt, 0x00, 0x01, 0x00, 0x01, 0x00, 0x00, 0x00, 0x78, 0x00, 0x04, 192, 168, 1, 50)

		dst := recvConn.LocalAddr().(*net.UDPAddr)
		go func() {
			for i := 0; i < 40; i++ {
				_, _ = sendConn.WriteToUDP(pkt, dst)
				time.Sleep(time.Millisecond)
			}
		}()

		ctx, cancel := context.WithTimeout(context.Background(), 500*time.Millisecond)
		defer cancel()
		got := readBoundedMDNSPackets(ctx, recvConn)
		if len(got) == 0 || len(got) > 10 {
			t.Fatalf("DiD #7 regression: mDNS scan returned %d packets with cap=10 (want 1..10)", len(got))
		}
	})
}
