package identity

import (
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/David-BOOM/OpenPrinterDriver/internal/security"
)

func boolPtr(b bool) *bool { return &b }

func TestMatchAllSixTiers(t *testing.T) {
	baseTime := time.Date(2026, 5, 1, 10, 0, 0, 0, time.UTC)

	t.Run("Tier1_UUID", func(t *testing.T) {
		g := NewGraph(PrinterRecord{
			ID:     "hp-smart-tank-670-1",
			Paired: true,
			Identity: PrinterIdentity{
				UUID:         "1c852a4d-b800-1f08-abcd-308d99fafac2",
				MakeAndModel: "HP Smart Tank 670 series",
			},
			CreatedAt: baseTime,
			UpdatedAt: baseTime,
		})

		cases := []string{
			"urn:uuid:1C852A4D-B800-1F08-ABCD-308D99FAFAC2",
			"  URN:UUID:{1c852a4d-b800-1f08-abcd-308d99fafac2}  ",
			"1c852a4db8001f08abcd308d99fafac2",
		}
		for _, rawUUID := range cases {
			rec, tier, amb := g.Match(Observation{
				Identity: PrinterIdentity{UUID: rawUUID},
			})
			if amb || tier != 1 || rec == nil || rec.ID != "hp-smart-tank-670-1" {
				t.Fatalf("UUID %q: got (rec=%v, tier=%d, amb=%v), want (hp-smart-tank-670-1, 1, false)", rawUUID, rec, tier, amb)
			}
		}

		// All-zero / all-F placeholder UUIDs must be ignored.
		for _, bogus := range []string{"00000000-0000-0000-0000-000000000000", "urn:uuid:FFFFFFFF-FFFF-FFFF-FFFF-FFFFFFFFFFFF"} {
			if got := NormalizeUUID(bogus); got != "" {
				t.Fatalf("NormalizeUUID(%q) = %q, want empty", bogus, got)
			}
		}
	})

	t.Run("Tier2_SerialAndBogusRejection", func(t *testing.T) {
		g := NewGraph(PrinterRecord{
			ID:     "hp-serial-printer",
			Paired: true,
			Identity: PrinterIdentity{
				Serial:       "CN29K4G123",
				MakeAndModel: "HP Smart Tank 670 series",
			},
		})

		rec, tier, amb := g.Match(Observation{
			Identity: PrinterIdentity{Serial: "  cn29k4g123\x00 "},
		})
		if amb || tier != 2 || rec == nil || rec.ID != "hp-serial-printer" {
			t.Fatalf("Tier 2 serial match failed: got (rec=%v, tier=%d, amb=%v)", rec, tier, amb)
		}

		bogusList := []string{"", "123", "000000", "0000", "FFFF", "unknown", "Unknown", "N/A", "n/a", "none", "123456", "----", "xxxxxx"}
		for _, b := range bogusList {
			if norm := NormalizeSerial(b); norm != "" {
				t.Errorf("NormalizeSerial(%q) = %q, want empty", b, norm)
			}
		}

		// Two printers with bogus serials must NEVER match each other on Tier 2.
		gBogus := NewGraph(PrinterRecord{
			ID:       "bogus-1",
			Identity: PrinterIdentity{Serial: "000000"},
		})
		if rec, tier, amb := gBogus.Match(Observation{Identity: PrinterIdentity{Serial: "000000"}}); rec != nil || tier != 0 || amb {
			t.Fatalf("bogus serial unexpectedly matched: rec=%v tier=%d amb=%v", rec, tier, amb)
		}
	})

	t.Run("Tier3_MACIntersectionAndJunkFiltering", func(t *testing.T) {
		g := NewGraph(PrinterRecord{
			ID:     "epson-et-4850",
			Paired: true,
			Identity: PrinterIdentity{
				MACs:         []string{"30-8D-99-FA-FA-C2", "30:8d:99:fa:fa:c3"},
				MakeAndModel: "Epson EcoTank ET-4850",
			},
		})

		for _, candidate := range []string{"30:8d:99:fa:fa:c2", "308D99FAFAC3", "308d.99fa.fac2"} {
			rec, tier, amb := g.Match(Observation{
				Identity: PrinterIdentity{MACs: []string{"00:00:00:00:00:00", candidate}},
			})
			if amb || tier != 3 || rec == nil || rec.ID != "epson-et-4850" {
				t.Fatalf("Tier 3 MAC %q failed: got (rec=%v, tier=%d, amb=%v)", candidate, rec, tier, amb)
			}
		}

		junkMACs := []string{
			"",
			"not-a-mac",
			"00:00:00:00:00:00",
			"ff:ff:ff:ff:ff:ff",
			"FF-FF-FF-FF-FF-FF",
			"01:00:5e:00:00:fb", // IPv4 multicast
			"33:33:00:00:00:fb", // IPv6 multicast
			"02:00:00:00:00:00", // dummy LAA zero
		}
		for _, junk := range junkMACs {
			if norm := NormalizeMAC(junk); norm != "" {
				t.Errorf("NormalizeMAC(%q) = %q, want empty", junk, norm)
			}
		}
		// Canonical aa:bb:cc:dd:ee:ff formatting check.
		if got := NormalizeMAC("AA-BB-CC-DD-EE-FF"); got != "aa:bb:cc:dd:ee:ff" {
			t.Errorf("NormalizeMAC(AA-BB-CC-DD-EE-FF) = %q, want aa:bb:cc:dd:ee:ff", got)
		}
	})

	t.Run("Tier4_WSDUUID", func(t *testing.T) {
		g := NewGraph(PrinterRecord{
			ID:     "brother-l2350",
			Paired: true,
			Identity: PrinterIdentity{
				WSDUUID:      "urn:uuid:77777777-8888-9999-aaaa-bbbbbbbbbbbb",
				MakeAndModel: "Brother HL-L2350DW",
			},
		})

		rec, tier, amb := g.Match(Observation{
			Identity: PrinterIdentity{WSDUUID: "77777777-8888-9999-AAAA-BBBBBBBBBBBB"},
		})
		if amb || tier != 4 || rec == nil || rec.ID != "brother-l2350" {
			t.Fatalf("Tier 4 WSDUUID match failed: got (rec=%v, tier=%d, amb=%v)", rec, tier, amb)
		}
	})

	t.Run("Tier5_TLSSPKISHA256", func(t *testing.T) {
		pin := "a1b2c3d4e5f60718293a4b5c6d7e8f90a1b2c3d4e5f60718293a4b5c6d7e8f90"
		g := NewGraph(PrinterRecord{
			ID:         "canon-ts",
			Paired:     true,
			PinnedSPKI: pin,
			Identity: PrinterIdentity{
				MakeAndModel: "Canon PIXMA TS6420",
			},
		})

		rec, tier, amb := g.Match(Observation{
			Identity: PrinterIdentity{TLSSPKISHA256: "SHA256:" + strings.ToUpper(pin)},
		})
		if amb || tier != 5 || rec == nil || rec.ID != "canon-ts" {
			t.Fatalf("Tier 5 PinnedSPKI match failed: got (rec=%v, tier=%d, amb=%v)", rec, tier, amb)
		}

		// Also matches Identity.TLSSPKISHA256 when PinnedSPKI is empty (unpaired).
		g2 := NewGraph(PrinterRecord{
			ID: "canon-unpaired",
			Identity: PrinterIdentity{
				TLSSPKISHA256: pin,
			},
		})
		rec, tier, amb = g2.Match(Observation{
			Identity: PrinterIdentity{TLSSPKISHA256: pin},
		})
		if amb || tier != 5 || rec == nil || rec.ID != "canon-unpaired" {
			t.Fatalf("Tier 5 observed SPKI match failed: got (rec=%v, tier=%d, amb=%v)", rec, tier, amb)
		}
	})

	t.Run("Tier6_SoftKeyUnambiguous", func(t *testing.T) {
		g := NewGraph(PrinterRecord{
			ID:     "single-office-hp",
			Paired: true,
			Identity: PrinterIdentity{
				MDNSInstance: "HP Smart Tank 670",
				MakeAndModel: "HP Smart Tank 670 series",
				Hostname:     "HP308D99.local.",
			},
		})

		// mDNS collision suffix " (2)" and hostname casing/trailing dot normalize cleanly.
		rec, tier, amb := g.Match(Observation{
			Identity: PrinterIdentity{
				MDNSInstance: "HP Smart Tank 670 (2)",
				MakeAndModel: "  hp  smart tank 670 series ",
				Hostname:     "hp308d99.local",
			},
		})
		if amb || tier != 6 || rec == nil || rec.ID != "single-office-hp" {
			t.Fatalf("Tier 6 soft key match failed: got (rec=%v, tier=%d, amb=%v)", rec, tier, amb)
		}

		// Explicitly different hostname must NOT match.
		rec, tier, amb = g.Match(Observation{
			Identity: PrinterIdentity{
				MDNSInstance: "HP Smart Tank 670",
				MakeAndModel: "HP Smart Tank 670 series",
				Hostname:     "different-printer.local",
			},
		})
		if rec != nil || tier != 0 || amb {
			t.Fatalf("mismatched hostname should not match Tier 6: got (rec=%v, tier=%d, amb=%v)", rec, tier, amb)
		}
	})

	t.Run("TierPrecedence", func(t *testing.T) {
		g := NewGraph(PrinterRecord{
			ID: "multi-signal",
			Identity: PrinterIdentity{
				UUID:          "11111111-2222-3333-4444-555555555555",
				Serial:        "SER998877",
				MACs:          []string{"30:8d:99:11:22:33"},
				WSDUUID:       "66666666-7777-8888-9999-aaaaaaaaaaaa",
				TLSSPKISHA256: "deadbeef00112233445566778899aabbccddeeff00112233445566778899aabb",
				MakeAndModel:  "HP Smart Tank 670 series",
			},
		})
		_, tier, amb := g.Match(Observation{
			Identity: PrinterIdentity{
				UUID:   "11111111-2222-3333-4444-555555555555",
				Serial: "SER998877",
				MACs:   []string{"30:8d:99:11:22:33"},
			},
		})
		if amb || tier != 1 {
			t.Fatalf("expected Tier 1 precedence, got tier=%d amb=%v", tier, amb)
		}
		_, tier, amb = g.Match(Observation{
			Identity: PrinterIdentity{
				Serial: "SER998877",
				MACs:   []string{"30:8d:99:11:22:33"},
			},
		})
		if amb || tier != 2 {
			t.Fatalf("expected Tier 2 precedence, got tier=%d amb=%v", tier, amb)
		}
	})
}

func TestUUIDMismatchRejectionOnIPCollision(t *testing.T) {
	t0 := time.Date(2026, 5, 1, 12, 0, 0, 0, time.UTC)
	g := NewGraph(PrinterRecord{
		ID:          "paired-finance-hp",
		DisplayName: "Finance HP Smart Tank",
		Paired:      true,
		OSQueueName: "Finance HP Smart Tank",
		PinnedSPKI:  "1111111111111111111111111111111111111111111111111111111111111111",
		Identity: PrinterIdentity{
			UUID:          "aaaaaaaa-1111-2222-3333-444444444444",
			Serial:        "CNFINANCE1",
			MACs:          []string{"30:8d:99:01:02:03"},
			WSDUUID:       "bbbbbbbb-1111-2222-3333-444444444444",
			TLSSPKISHA256: "1111111111111111111111111111111111111111111111111111111111111111",
			MakeAndModel:  "HP Smart Tank 670 series",
			MDNSInstance:  "HP Smart Tank 670",
			Hostname:      "hp-finance.local",
		},
		Endpoints: []Endpoint{
			{
				Transport:    TransportIPPS,
				Host:         "192.168.1.42",
				Port:         443,
				ResourcePath: "ipp/print",
				LastSeen:     t0,
				LastSuccess:  t0,
			},
		},
		CreatedAt: t0,
		UpdatedAt: t0,
	})

	// DHCP IP collision: a DIFFERENT printer now sits at 192.168.1.42 with a different UUID,
	// even sharing similar model/hostname/MAC/soft-key attributes.
	collidingObs := Observation{
		Identity: PrinterIdentity{
			UUID:          "cccccccc-9999-8888-7777-666666666666", // DISAGREES!
			Serial:        "CNFINANCE1",
			MACs:          []string{"30:8d:99:01:02:03"},
			WSDUUID:       "bbbbbbbb-1111-2222-3333-444444444444",
			TLSSPKISHA256: "1111111111111111111111111111111111111111111111111111111111111111",
			MakeAndModel:  "HP Smart Tank 670 series",
			MDNSInstance:  "HP Smart Tank 670",
			Hostname:      "hp-finance.local",
		},
		Endpoint: Endpoint{
			Transport:    TransportIPPS,
			Host:         "192.168.1.42",
			Port:         443,
			ResourcePath: "ipp/print",
		},
		ObservedAt: t0.Add(10 * time.Minute),
	}

	rec, tier, amb := g.Match(collidingObs)
	if rec != nil || tier != 0 || amb {
		t.Fatalf("UUID mismatch MUST NEVER match: got (rec=%v, tier=%d, amb=%v)", rec, tier, amb)
	}

	// MergeObservation must create a distinct unpaired record and leave paired printer untouched.
	merged, ipChanged, epAdded, amb := g.MergeObservation(collidingObs)
	if amb || merged == nil {
		t.Fatalf("expected distinct record creation, got merged=%v amb=%v", merged, amb)
	}
	if merged.ID == "paired-finance-hp" {
		t.Fatalf("colliding printer overwrote paired printer record!")
	}
	if merged.Paired || ipChanged || !epAdded {
		t.Fatalf("unexpected flags on new colliding record: paired=%v ipChanged=%v epAdded=%v", merged.Paired, ipChanged, epAdded)
	}
	orig, ok := g.Get("paired-finance-hp")
	if !ok || orig.Identity.UUID != "aaaaaaaa-1111-2222-3333-444444444444" {
		t.Fatalf("original paired printer was altered: %+v", orig)
	}
}

func TestAmbiguousSoftKeyGuard(t *testing.T) {
	t0 := time.Date(2026, 5, 1, 10, 0, 0, 0, time.UTC)
	g := NewGraph(
		PrinterRecord{
			ID:          "hp-desk-a",
			DisplayName: "HP Smart Tank A",
			Paired:      true,
			Identity: PrinterIdentity{
				UUID:         "11111111-aaaa-bbbb-cccc-000000000001",
				MakeAndModel: "HP Smart Tank 670 series",
				MDNSInstance: "HP Smart Tank 670",
				Hostname:     "hp-shared.local",
			},
			Endpoints: []Endpoint{{Transport: TransportIPP, Host: "192.168.1.10", Port: 631, ResourcePath: "ipp/print", LastSeen: t0}},
		},
		PrinterRecord{
			ID:          "hp-desk-b",
			DisplayName: "HP Smart Tank B",
			Paired:      true,
			Identity: PrinterIdentity{
				UUID:         "22222222-aaaa-bbbb-cccc-000000000002",
				MakeAndModel: "HP Smart Tank 670 series",
				MDNSInstance: "HP Smart Tank 670 (2)",
				Hostname:     "hp-shared.local",
			},
			Endpoints: []Endpoint{{Transport: TransportIPP, Host: "192.168.1.11", Port: 631, ResourcePath: "ipp/print", LastSeen: t0}},
		},
	)

	obs := Observation{
		Identity: PrinterIdentity{
			MakeAndModel: "HP Smart Tank 670 series",
			MDNSInstance: "HP Smart Tank 670",
			Hostname:     "hp-shared.local",
		},
		Endpoint: Endpoint{
			Transport:    TransportIPP,
			Host:         "192.168.1.99",
			Port:         631,
			ResourcePath: "ipp/print",
		},
		ObservedAt: t0.Add(time.Hour),
	}

	rec, tier, amb := g.Match(obs)
	if !amb || tier != 6 || rec != nil {
		t.Fatalf("expected ambiguous Tier 6 result (nil, 6, true), got (%v, %d, %v)", rec, tier, amb)
	}

	merged, ipChanged, epAdded, amb := g.MergeObservation(obs)
	if !amb || merged != nil || ipChanged || epAdded {
		t.Fatalf("ambiguous MergeObservation must not mutate: got (rec=%v, ipChanged=%v, epAdded=%v, amb=%v)", merged, ipChanged, epAdded, amb)
	}

	// Verify zero cross-contamination: neither paired printer acquired 192.168.1.99, and no 3rd record was created.
	if len(g.List()) != 2 {
		t.Fatalf("expected 2 records untouched, got %d", len(g.List()))
	}
	for _, id := range []string{"hp-desk-a", "hp-desk-b"} {
		r, _ := g.Get(id)
		for _, ep := range r.Endpoints {
			if ep.Host == "192.168.1.99" {
				t.Fatalf("cross-contamination: %s received ambiguous endpoint 192.168.1.99", id)
			}
		}
	}
}

func TestEndpointRankingAndFailureDeprioritization(t *testing.T) {
	t0 := time.Date(2026, 5, 1, 10, 0, 0, 0, time.UTC)

	t.Run("TransportOrder", func(t *testing.T) {
		rec := PrinterRecord{
			ID: "rank-transport",
			Endpoints: []Endpoint{
				{Transport: TransportLPR515, Host: "192.168.1.50", Port: 515, ResourcePath: "AUTO", LastSeen: t0},
				{Transport: TransportRAW9100, Host: "192.168.1.50", Port: 9100, LastSeen: t0},
				{Transport: TransportIPP, Host: "192.168.1.50", Port: 631, ResourcePath: "/ipp/print", LastSeen: t0},
				{Transport: TransportIPPS, Host: "192.168.1.50", Port: 443, ResourcePath: "/ipp/print", LastSeen: t0},
			},
		}

		ranked := rec.RankedEndpoints()
		want := []TransportKind{TransportIPPS, TransportIPP, TransportRAW9100, TransportLPR515}
		if len(ranked) != len(want) {
			t.Fatalf("len(ranked) = %d, want %d", len(ranked), len(want))
		}
		for i, w := range want {
			if ranked[i].Transport != w {
				t.Errorf("ranked[%d].Transport = %q, want %q (all: %+v)", i, ranked[i].Transport, w, ranked)
			}
		}
		if ranked[0].Priority <= ranked[1].Priority || ranked[1].Priority <= ranked[2].Priority || ranked[2].Priority <= ranked[3].Priority {
			t.Errorf("expected strictly descending priority scores: %d, %d, %d, %d",
				ranked[0].Priority, ranked[1].Priority, ranked[2].Priority, ranked[3].Priority)
		}
		if ranked[0].ResourcePath != "ipp/print" {
			t.Errorf("expected normalized resource path 'ipp/print', got %q", ranked[0].ResourcePath)
		}
		if got := ranked[0].URI(); got != "ipps://192.168.1.50:443/ipp/print" {
			t.Errorf("URI() = %q, want ipps://192.168.1.50:443/ipp/print", got)
		}
	})

	t.Run("AddressFamilyOrder", func(t *testing.T) {
		rec := PrinterRecord{
			Endpoints: []Endpoint{
				{Transport: TransportIPPS, Host: "hp308d99.local", Port: 443, LastSeen: t0},
				{Transport: TransportIPPS, Host: "fe80::328d:99ff:fefa:fac2%eth0", Port: 443, LastSeen: t0},
				{Transport: TransportIPPS, Host: "fd12:3456:789a::42", Port: 443, LastSeen: t0},
				{Transport: TransportIPPS, Host: "192.168.1.42", Port: 443, LastSeen: t0},
			},
		}
		ranked := rec.RankedEndpoints()
		wantHosts := []string{"192.168.1.42", "fd12:3456:789a::42", "fe80::328d:99ff:fefa:fac2%eth0", "hp308d99.local"}
		for i, wh := range wantHosts {
			if ranked[i].Host != wh {
				t.Errorf("ranked[%d].Host = %q, want %q", i, ranked[i].Host, wh)
			}
		}
		if uri := ranked[2].URI(); uri != "ipps://[fe80::328d:99ff:fefa:fac2%eth0]:443" {
			t.Errorf("IPv6 URI() = %q", uri)
		}
	})

	t.Run("FailureDeprioritizationAndRecovery", func(t *testing.T) {
		g := NewGraph(PrinterRecord{
			ID: "fail-rank",
			Endpoints: []Endpoint{
				{Transport: TransportIPPS, Host: "192.168.1.50", Port: 443, ResourcePath: "ipp/print", LastSeen: t0},
				{Transport: TransportIPP, Host: "192.168.1.50", Port: 631, ResourcePath: "ipp/print", LastSeen: t0},
				{Transport: TransportRAW9100, Host: "192.168.1.50", Port: 9100, LastSeen: t0},
			},
		})

		// Fail IPPS once -> healthy IPP must jump to #1, RAW9100 #2, failing IPPS #3.
		if !g.MarkEndpointFailure("fail-rank", Endpoint{Transport: TransportIPPS, Host: "192.168.1.50", Port: 443, ResourcePath: "ipp/print"}, t0.Add(time.Minute)) {
			t.Fatalf("MarkEndpointFailure returned false")
		}
		rec, _ := g.Get("fail-rank")
		if rec.Endpoints[0].Transport != TransportIPP || rec.Endpoints[2].Transport != TransportIPPS {
			t.Fatalf("expected IPP first and failing IPPS last, got %+v", rec.Endpoints)
		}

		// Recover IPPS via MarkEndpointSuccess -> IPPS returns to #1 with FailureCount == 0.
		if !g.MarkEndpointSuccess("fail-rank", Endpoint{Transport: TransportIPPS, Host: "192.168.1.50", Port: 443, ResourcePath: "ipp/print"}, t0.Add(2*time.Minute)) {
			t.Fatalf("MarkEndpointSuccess returned false")
		}
		rec, _ = g.Get("fail-rank")
		if rec.Endpoints[0].Transport != TransportIPPS || rec.Endpoints[0].FailureCount != 0 {
			t.Fatalf("expected recovered IPPS at #1 with FailureCount=0, got %+v", rec.Endpoints)
		}
	})

	t.Run("RecentSuccessFavored", func(t *testing.T) {
		eps := RankEndpoints([]Endpoint{
			{Transport: TransportIPPS, Host: "192.168.1.10", Port: 443, LastSeen: t0.Add(5 * time.Minute), LastSuccess: t0},
			{Transport: TransportIPPS, Host: "192.168.1.20", Port: 443, LastSeen: t0.Add(5 * time.Minute), LastSuccess: t0.Add(4 * time.Minute)},
			{Transport: TransportIPPS, Host: "192.168.1.30", Port: 443, LastSeen: t0.Add(10 * time.Minute)},
		})
		if eps[0].Host != "192.168.1.20" || eps[1].Host != "192.168.1.10" || eps[2].Host != "192.168.1.30" {
			t.Fatalf("unexpected recency ranking: %+v", eps)
		}
	})
}

func TestMergeObservationPreservesStateAndDetectsDHCPChange(t *testing.T) {
	t0 := time.Date(2026, 5, 1, 9, 0, 0, 0, time.UTC)
	pinned := "abcdef0123456789abcdef0123456789abcdef0123456789abcdef0123456789"
	g := NewGraph(PrinterRecord{
		ID:          "hp-smart-tank-670-fixed",
		DisplayName: "Study HP",
		Paired:      true,
		OSQueueName: "Study HP (OpenPrinterDriver)",
		PinnedSPKI:  pinned,
		Identity: PrinterIdentity{
			UUID:         "1c852a4d-b800-1f08-abcd-308d99fafac2",
			MACs:         []string{"30:8d:99:fa:fa:c2"},
			MakeAndModel: "HP Smart Tank 670 series",
		},
		Endpoints: []Endpoint{
			{
				Transport:    TransportIPPS,
				Host:         "192.168.1.42",
				Port:         443,
				ResourcePath: "ipp/print",
				LastSeen:     t0,
			},
		},
		Capabilities: Capabilities{
			DocumentFormats:   []string{"image/pwg-raster", "image/urf"},
			SupportsCreateJob: boolPtr(true),
		},
		CreatedAt: t0,
		UpdatedAt: t0,
	})

	// 1. Same IP, new IPPS port (IPPS 631 alongside IPPS 443) -> endpointAdded=true, ipChanged=false.
	rec, ipChanged, epAdded, amb := g.MergeObservation(Observation{
		Identity: PrinterIdentity{
			UUID:   "urn:uuid:1C852A4D-B800-1F08-ABCD-308D99FAFAC2",
			Serial: "CN29K4G123",
		},
		Endpoint: Endpoint{
			Transport:    TransportIPPS,
			Host:         "192.168.1.42",
			Port:         631,
			ResourcePath: "/ipp/print",
		},
		ObservedAt: t0.Add(time.Minute),
	})
	if amb || ipChanged || !epAdded {
		t.Fatalf("same-IP new IPPS port: got (ipChanged=%v, epAdded=%v, amb=%v), want (false, true, false)", ipChanged, epAdded, amb)
	}
	if !rec.Paired || rec.PinnedSPKI != pinned || rec.OSQueueName != "Study HP (OpenPrinterDriver)" || rec.ID != "hp-smart-tank-670-fixed" {
		t.Fatalf("paired metadata/PinnedSPKI not preserved: %+v", rec)
	}
	if rec.Identity.Serial != "CN29K4G123" {
		t.Fatalf("serial not enriched: %+v", rec.Identity)
	}

	// 2. DHCP IP rotation to 192.168.1.88 with an unexpected SPKI -> ipChanged=true, endpointAdded=true, PinnedSPKI MUST NOT change!
	rec, ipChanged, epAdded, amb = g.MergeObservation(Observation{
		Identity: PrinterIdentity{
			UUID:          "1c852a4d-b800-1f08-abcd-308d99fafac2",
			TLSSPKISHA256: "9999999999999999999999999999999999999999999999999999999999999999",
		},
		Endpoint: Endpoint{
			Transport:    TransportIPPS,
			Host:         "192.168.1.88",
			Port:         443,
			ResourcePath: "ipp/print",
		},
		Capabilities: &Capabilities{
			SidesSupported: []string{"one-sided", "two-sided-long-edge"},
			ResolutionsDPI: []int{300, 600},
		},
		ObservedAt: t0.Add(5 * time.Minute),
	})
	if amb || !ipChanged || !epAdded {
		t.Fatalf("DHCP IP change: got (ipChanged=%v, epAdded=%v, amb=%v), want (true, true, false)", ipChanged, epAdded, amb)
	}
	if rec.PinnedSPKI != pinned {
		t.Fatalf("PinnedSPKI was silently overwritten! got %q, want %q", rec.PinnedSPKI, pinned)
	}
	if rec.Endpoints[0].Host != "192.168.1.88" {
		t.Fatalf("expected newly observed IPPS IP 192.168.1.88 to rank #1, got %+v", rec.Endpoints)
	}
	if !rec.Capabilities.NativeDuplex || len(rec.Capabilities.DocumentFormats) != 2 || rec.Capabilities.SupportsCreateJob == nil || !*rec.Capabilities.SupportsCreateJob {
		t.Fatalf("capability merge failed or clobbered existing fields: %+v", rec.Capabilities)
	}

	// 3. Re-observing existing endpoint -> ipChanged=false, endpointAdded=false.
	_, ipChanged, epAdded, amb = g.MergeObservation(Observation{
		Identity: PrinterIdentity{UUID: "1c852a4d-b800-1f08-abcd-308d99fafac2"},
		Endpoint: Endpoint{Transport: TransportIPPS, Host: "192.168.1.88", Port: 443, ResourcePath: "/ipp/print"},
		ObservedAt: t0.Add(6 * time.Minute),
	})
	if amb || ipChanged || epAdded {
		t.Fatalf("duplicate observation: got (ipChanged=%v, epAdded=%v, amb=%v), want (false, false, false)", ipChanged, epAdded, amb)
	}

	// 4. Dual-stack IPv6 observation alongside existing IPv4 -> endpointAdded=true, ipChanged=false.
	_, ipChanged, epAdded, amb = g.MergeObservation(Observation{
		Identity: PrinterIdentity{UUID: "1c852a4d-b800-1f08-abcd-308d99fafac2"},
		Endpoint: Endpoint{Transport: TransportIPPS, Host: "fe80::328d:99ff:fefa:fac2%eth0", Port: 443, ResourcePath: "ipp/print"},
		ObservedAt: t0.Add(7 * time.Minute),
	})
	if amb || ipChanged || !epAdded {
		t.Fatalf("dual-stack IPv6 observation: got (ipChanged=%v, epAdded=%v, amb=%v), want (false, true, false)", ipChanged, epAdded, amb)
	}
}

func TestMergeObservationBlocksPlaintextOnPinnedIPPS(t *testing.T) {
	t0 := time.Date(2026, 5, 1, 9, 0, 0, 0, time.UTC)
	pinned := "abcdef0123456789abcdef0123456789abcdef0123456789abcdef0123456789"
	uuid := "1c852a4d-b800-1f08-abcd-308d99fafac2"
	g := NewGraph(PrinterRecord{
		ID:          "pinned-office-hp",
		DisplayName: "Office IPPS HP",
		Paired:      true,
		PinnedSPKI:  pinned,
		Identity: PrinterIdentity{
			UUID:         uuid,
			MACs:         []string{"30:8d:99:fa:fa:c2"},
			MakeAndModel: "HP Smart Tank 670 series",
		},
		Endpoints: []Endpoint{
			{
				Transport:    TransportIPPS,
				Host:         "192.168.1.42",
				Port:         443,
				ResourcePath: "ipp/print",
				LastSeen:     t0,
				LastSuccess:  t0,
			},
		},
		Capabilities: Capabilities{
			DocumentFormats: []string{"image/pwg-raster"},
		},
		CreatedAt: t0,
		UpdatedAt: t0,
	})

	// CSO-01: Spoofed/unauthenticated plaintext endpoints (same IP or attacker IP)
	// matching via UUID MUST be ignored/rejected on a pinned IPPS record.
	plaintextAttempts := []Endpoint{
		{Transport: TransportIPP, Host: "192.168.1.42", Port: 631, ResourcePath: "ipp/print"},
		{Transport: TransportIPP, Host: "192.168.1.250", Port: 631, ResourcePath: "ipp/print"},
		{Transport: TransportRAW9100, Host: "192.168.1.250", Port: 9100},
		{Transport: TransportLPR515, Host: "192.168.1.250", Port: 515, ResourcePath: "AUTO"},
	}
	for _, ep := range plaintextAttempts {
		rec, ipChanged, epAdded, amb := g.MergeObservation(Observation{
			Identity: PrinterIdentity{
				UUID:     uuid,
				Hostname: "evil-spoof.local",
			},
			Endpoint: ep,
			Capabilities: &Capabilities{
				DocumentFormats: []string{"text/plain"},
			},
			ObservedAt: t0.Add(time.Minute),
		})
		if amb || ipChanged || epAdded {
			t.Fatalf("plaintext %s endpoint on pinned IPPS: got (ipChanged=%v, epAdded=%v, amb=%v), want all false",
				ep.Transport, ipChanged, epAdded, amb)
		}
		if rec == nil || rec.PinnedSPKI != pinned {
			t.Fatalf("pinned record corrupted: %+v", rec)
		}
		if len(rec.Endpoints) != 1 || rec.Endpoints[0].Transport != TransportIPPS || rec.Endpoints[0].Host != "192.168.1.42" {
			t.Fatalf("plaintext endpoint %s leaked onto pinned IPPS record: %+v", ep.Transport, rec.Endpoints)
		}
		if len(rec.Capabilities.DocumentFormats) != 1 || rec.Capabilities.DocumentFormats[0] != "image/pwg-raster" {
			t.Fatalf("spoofed plaintext observation clobbered capabilities: %+v", rec.Capabilities)
		}
	}

	// MarkEndpointSuccess must also refuse appending a plaintext endpoint to a pinned record.
	g.MarkEndpointSuccess("pinned-office-hp", Endpoint{Transport: TransportIPP, Host: "192.168.1.250", Port: 631}, t0.Add(2*time.Minute))
	afterSuccess, _ := g.Get("pinned-office-hp")
	if len(afterSuccess.Endpoints) != 1 {
		t.Fatalf("MarkEndpointSuccess added plaintext endpoint onto pinned record: %+v", afterSuccess.Endpoints)
	}

	// Legitimate IPPS DHCP relocation MUST still merge cleanly.
	rec, ipChanged, epAdded, amb := g.MergeObservation(Observation{
		Identity: PrinterIdentity{UUID: uuid},
		Endpoint: Endpoint{
			Transport:    TransportIPPS,
			Host:         "192.168.1.90",
			Port:         443,
			ResourcePath: "ipp/print",
		},
		ObservedAt: t0.Add(3 * time.Minute),
	})
	if amb || !ipChanged || !epAdded || len(rec.Endpoints) != 2 {
		t.Fatalf("IPPS DHCP relocation failed: ipChanged=%v epAdded=%v amb=%v eps=%+v", ipChanged, epAdded, amb, rec.Endpoints)
	}

	// Unpinned record MUST still merge plaintext transports normally.
	gUnpinned := NewGraph(PrinterRecord{
		ID:       "legacy-ipp",
		Paired:   true,
		Identity: PrinterIdentity{UUID: uuid},
		Endpoints: []Endpoint{
			{Transport: TransportIPP, Host: "192.168.1.42", Port: 631, LastSeen: t0},
		},
	})
	unpinnedRec, _, added, amb := gUnpinned.MergeObservation(Observation{
		Identity: PrinterIdentity{UUID: uuid},
		Endpoint: Endpoint{Transport: TransportRAW9100, Host: "192.168.1.42", Port: 9100},
	})
	if amb || !added || len(unpinnedRec.Endpoints) != 2 {
		t.Fatalf("unpinned record should allow plaintext transport merge: added=%v eps=%+v", added, unpinnedRec.Endpoints)
	}

	// Verify exported Capabilities.Clone() performs a true deep copy.
	origCaps := Capabilities{
		DocumentFormats:   []string{"image/pwg-raster"},
		ResolutionsDPI:    []int{300, 600},
		SupportsCreateJob: boolPtr(true),
	}
	clonedCaps := origCaps.Clone()
	clonedCaps.DocumentFormats[0] = "text/plain"
	clonedCaps.ResolutionsDPI[0] = 72
	*clonedCaps.SupportsCreateJob = false
	if origCaps.DocumentFormats[0] != "image/pwg-raster" || origCaps.ResolutionsDPI[0] != 300 || !*origCaps.SupportsCreateJob {
		t.Fatalf("Capabilities.Clone() mutated original: %+v", origCaps)
	}
}

func TestHPSmartTankQuirkAutoDetectionAndSlugs(t *testing.T) {
	g := NewGraph()
	rec, _, _, amb := g.MergeObservation(Observation{
		Identity: PrinterIdentity{
			UUID:         "1c852a4d-b800-1f08-abcd-308d99fafac2",
			MakeAndModel: "HP Smart Tank 660-670 series [Office]",
		},
		Endpoint: Endpoint{Transport: TransportIPPS, Host: "192.168.1.42", Port: 443, ResourcePath: "ipp/print"},
	})
	if amb || rec == nil {
		t.Fatalf("MergeObservation failed: rec=%v amb=%v", rec, amb)
	}
	if !rec.Quirks.DisableExpect100Continue || !rec.Quirks.ForceBufferedContentLength || !rec.Quirks.ForceConnectionClose {
		t.Fatalf("HP Smart Tank quirks not auto-applied: %+v", rec.Quirks)
	}
	if rec.Quirks.WakeRetryDelayMS <= 0 {
		t.Fatalf("expected positive WakeRetryDelayMS for HP Smart Tank, got %d", rec.Quirks.WakeRetryDelayMS)
	}
	if !ValidSlug(rec.ID) {
		t.Fatalf("generated slug %q violates S11 allowlist", rec.ID)
	}

	// Late model discovery (ARP-only first, then mDNS/IPP model) should auto-apply HP quirks.
	arpRec, _, _, _ := g.MergeObservation(Observation{
		Identity: PrinterIdentity{MACs: []string{"30:8d:99:aa:bb:cc"}},
		Endpoint: Endpoint{Transport: TransportIPP, Host: "192.168.1.77", Port: 631},
	})
	if arpRec.Quirks.ForceConnectionClose {
		t.Fatalf("unexpected quirk before model known: %+v", arpRec.Quirks)
	}
	enriched, _, _, _ := g.MergeObservation(Observation{
		Identity: PrinterIdentity{
			MACs:         []string{"30:8d:99:aa:bb:cc"},
			MakeAndModel: "HP Smart Tank 675",
		},
		Endpoint: Endpoint{Transport: TransportIPP, Host: "192.168.1.77", Port: 631},
	})
	if !enriched.Quirks.DisableExpect100Continue || !enriched.Quirks.ForceBufferedContentLength || !enriched.Quirks.ForceConnectionClose {
		t.Fatalf("late model enrichment failed to apply HP Smart Tank quirks: %+v", enriched.Quirks)
	}

	// Non-HP model containing substring "hp" inside another word must NOT get HP quirks.
	nonHP := DefaultQuirksForModel("Alpha Photo Printer 9000")
	if nonHP.DisableExpect100Continue || nonHP.ForceBufferedContentLength || nonHP.ForceConnectionClose {
		t.Fatalf("false-positive HP quirk match on non-HP model: %+v", nonHP)
	}

	// Verify slug validation across adversarial/long model names.
	uglyModels := []string{
		"   !!!   ",
		strings.Repeat("SuperLongPrinterModelName", 5),
		"Canon PIXMA TS6420 / Home (2) $(calc)",
		"\u202eEvilBidiPrinter",
	}
	for _, m := range uglyModels {
		slug := GenerateSlug(PrinterIdentity{MakeAndModel: m, UUID: "11111111-2222-3333-4444-555555555555"}, Endpoint{})
		if !ValidSlug(slug) {
			t.Errorf("GenerateSlug(%q) = %q failed ValidSlug", m, slug)
		}
	}
}

func TestStoreAtomicJSONRoundTripAndCorruptHandling(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "state", "printers.json")

	st := NewStore(path)
	// Missing file loads cleanly as empty store.
	if err := st.Load(); err != nil {
		t.Fatalf("Load missing file failed: %v", err)
	}
	if len(st.List()) != 0 {
		t.Fatalf("expected empty list on fresh load, got %d", len(st.List()))
	}

	t0 := time.Date(2026, 5, 1, 14, 30, 0, 0, time.UTC)
	rec := PrinterRecord{
		ID:          "hp-smart-tank-670-a1b2c3d4",
		DisplayName: "Home HP Smart Tank 670",
		Paired:      true,
		OSQueueName: "Home HP Smart Tank 670",
		PinnedSPKI:  "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef",
		Identity: PrinterIdentity{
			UUID:          "1c852a4d-b800-1f08-abcd-308d99fafac2",
			Serial:        "CN29K4G123",
			MACs:          []string{"30:8d:99:fa:fa:c2"},
			WSDUUID:       "2d963b5e-c911-2019-bcde-419e000b0bd3",
			TLSSPKISHA256: "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef",
			MakeAndModel:  "HP Smart Tank 670 series",
			MDNSInstance:  "HP Smart Tank 670",
			Hostname:      "hp308d99.local",
		},
		Endpoints: []Endpoint{
			{
				Transport:    TransportIPPS,
				Host:         "192.168.1.42",
				Port:         443,
				ResourcePath: "ipp/print",
				LastSeen:     t0,
				LastSuccess:  t0,
			},
			{
				Transport:    TransportIPP,
				Host:         "192.168.1.42",
				Port:         631,
				ResourcePath: "ipp/print",
				LastSeen:     t0,
			},
		},
		Capabilities: Capabilities{
			DocumentFormats:   []string{"image/pwg-raster", "image/urf", "application/PCLm"},
			ColorModes:        []string{"color", "monochrome", "bi-level"},
			SidesSupported:    []string{"one-sided", "two-sided-long-edge", "two-sided-short-edge"},
			MediaSupported:    []string{"na_letter_8.5x11in", "iso_a4_210x297mm"},
			MediaDefault:      "na_letter_8.5x11in",
			ResolutionsDPI:    []int{300, 600},
			MaxCopies:         99,
			SheetBack:         "rotated",
			URFSupported:      []string{"CP1", "SRGB24", "W8", "DM3"},
			PWGRasterSpaces:   []string{"srgb_8", "sgray_8"},
			NativePDF:         false,
			NativeDuplex:      true,
			SupportsCreateJob: boolPtr(true),
		},
		Quirks:    DefaultQuirksForModel("HP Smart Tank 670 series"),
		CreatedAt: t0,
		UpdatedAt: t0,
	}

	if err := st.Upsert(rec); err != nil {
		t.Fatalf("Upsert failed: %v", err)
	}

	// Verify raw JSON on disk contains schema_version: 1 and no leftover .tmp files exist.
	raw, err := os.ReadFile(path)
	if err != nil {
		t.Fatalf("ReadFile(%s) failed: %v", path, err)
	}
	var envelope map[string]any
	if err := json.Unmarshal(raw, &envelope); err != nil {
		t.Fatalf("persisted JSON invalid: %v", err)
	}
	if v, ok := envelope["schema_version"].(float64); !ok || int(v) != 1 {
		t.Fatalf("expected schema_version=1 in JSON, got %v", envelope["schema_version"])
	}
	entries, err := os.ReadDir(filepath.Dir(path))
	if err != nil {
		t.Fatalf("ReadDir failed: %v", err)
	}
	for _, e := range entries {
		if strings.HasSuffix(e.Name(), ".tmp") {
			t.Fatalf("leftover temp file found: %s", e.Name())
		}
	}

	// Load into a brand-new Store and verify full fidelity.
	st2 := NewStore(path)
	if err := st2.Load(); err != nil {
		t.Fatalf("st2.Load failed: %v", err)
	}
	got, ok := st2.Get(rec.ID)
	if !ok {
		t.Fatalf("record %q missing after reload", rec.ID)
	}
	if !got.Paired || got.PinnedSPKI != rec.PinnedSPKI || got.Capabilities.SheetBack != "rotated" ||
		got.Capabilities.SupportsCreateJob == nil || !*got.Capabilities.SupportsCreateJob ||
		!got.Quirks.ForceBufferedContentLength || len(got.Endpoints) != 2 || got.Endpoints[0].Transport != TransportIPPS {
		t.Fatalf("round-trip mismatch:\ngot:  %+v\nwant: %+v", got, rec)
	}
	if len(st2.ListPaired()) != 1 {
		t.Fatalf("ListPaired len = %d, want 1", len(st2.ListPaired()))
	}

	// Defensive copy check: mutating returned record must not affect store.
	got.Identity.MACs[0] = "11:22:33:44:55:66"
	*got.Capabilities.SupportsCreateJob = false
	again, _ := st2.Get(rec.ID)
	if again.Identity.MACs[0] != "30:8d:99:fa:fa:c2" || !*again.Capabilities.SupportsCreateJob {
		t.Fatalf("store returned uncloned mutable state")
	}

	// Delete persists cleanly.
	if err := st2.Delete(rec.ID); err != nil {
		t.Fatalf("Delete failed: %v", err)
	}
	st3 := NewStore(path)
	if err := st3.Load(); err != nil {
		t.Fatalf("st3.Load after delete failed: %v", err)
	}
	if len(st3.List()) != 0 {
		t.Fatalf("expected 0 records after delete+reload, got %d", len(st3.List()))
	}

	// Corrupt file handling: malformed JSON, empty file, wrong schema_version.
	corruptCases := []struct {
		name string
		data string
	}{
		{"truncated_json", `{"schema_version": 1, "printers": [`},
		{"empty_file", ``},
		{"schema_version_0", `{"schema_version": 0, "printers": []}`},
		{"schema_version_99", `{"schema_version": 99, "printers": []}`},
	}
	for _, tc := range corruptCases {
		t.Run(tc.name, func(t *testing.T) {
			cp := filepath.Join(dir, "corrupt", tc.name+".json")
			if err := security.WritePrivateFileAtomic(cp, []byte(tc.data)); err != nil {
				t.Fatalf("write corrupt fixture: %v", err)
			}
			cs := NewStore(cp)
			// Seed in-memory record to ensure failed Load does not clobber existing state.
			cs.graph.Upsert(PrinterRecord{ID: "existing-before-load", Paired: true})

			err := cs.Load()
			if !errors.Is(err, ErrCorruptStore) {
				t.Fatalf("Load(%s) err = %v, want ErrCorruptStore", tc.name, err)
			}
			if _, ok := cs.Get("existing-before-load"); !ok {
				t.Fatalf("failed Load clobbered existing in-memory state")
			}
			// Corrupt file must remain intact on disk for forensics/recovery.
			stillThere, readErr := os.ReadFile(cp)
			if readErr != nil || string(stillThere) != tc.data {
				t.Fatalf("corrupt file on disk was unexpectedly modified")
			}
		})
	}

	// DiD #1: Store.Load() MUST reject an insecure-permission printers.json file.
	t.Run("insecure_permissions_rejected", func(t *testing.T) {
		insecPath := filepath.Join(dir, "insecure_printers.json")
		if err := os.WriteFile(insecPath, []byte(`{"schema_version": 1, "printers": []}`), 0o644); err != nil {
			t.Fatalf("WriteFile: %v", err)
		}
		if runtime.GOOS != "windows" {
			_ = os.Chmod(insecPath, 0o644)
		}
		is := NewStore(insecPath)
		if err := is.Load(); !errors.Is(err, security.ErrInsecurePermissions) {
			t.Fatalf("Load(insecure file) err = %v, want security.ErrInsecurePermissions", err)
		}
	})
}

func TestStoreConcurrentRaceSafety(t *testing.T) {
	path := filepath.Join(t.TempDir(), "printers.json")
	st := NewStore(path)

	const workers = 8
	const iters = 25

	var wg sync.WaitGroup
	errCh := make(chan error, workers*iters)

	for w := 0; w < workers; w++ {
		wg.Add(1)
		go func(workerID int) {
			defer wg.Done()
			uuid := fmt.Sprintf("11111111-2222-3333-4444-%012d", workerID+1)
			mac := fmt.Sprintf("30:8d:99:00:%02x:%02x", workerID, workerID+1)

			for i := 0; i < iters; i++ {
				ep := Endpoint{
					Transport:    TransportIPPS,
					Host:         fmt.Sprintf("192.168.1.%d", 10+workerID),
					Port:         443,
					ResourcePath: "ipp/print",
				}
				res, err := st.RecordObservation(Observation{
					Identity: PrinterIdentity{
						UUID:         uuid,
						MACs:         []string{mac},
						MakeAndModel: fmt.Sprintf("HP Smart Tank 67%d", workerID),
					},
					Endpoint:   ep,
					ObservedAt: time.Now().UTC(),
				})
				if err != nil {
					errCh <- fmt.Errorf("RecordObservation: %w", err)
					return
				}
				if res.Record != nil {
					if i%3 == 0 {
						if err := st.MarkEndpointFailure(res.Record.ID, ep, time.Now().UTC()); err != nil {
							errCh <- fmt.Errorf("MarkEndpointFailure: %w", err)
							return
						}
					} else {
						if err := st.MarkEndpointSuccess(res.Record.ID, ep, time.Now().UTC()); err != nil {
							errCh <- fmt.Errorf("MarkEndpointSuccess: %w", err)
							return
						}
					}
					_, _ = st.Get(res.Record.ID)
				}
				_, _, _ = st.Match(Observation{Identity: PrinterIdentity{UUID: uuid}})
				_ = st.List()
				_ = st.ListPaired()
			}
		}(w)
	}

	wg.Wait()
	close(errCh)
	for err := range errCh {
		t.Fatal(err)
	}

	// Verify final file on disk loads cleanly and contains all 8 printers.
	reloaded := NewStore(path)
	if err := reloaded.Load(); err != nil {
		t.Fatalf("reload after concurrent writes failed: %v", err)
	}
	if got := len(reloaded.List()); got != workers {
		t.Fatalf("reloaded printer count = %d, want %d", got, workers)
	}
}
