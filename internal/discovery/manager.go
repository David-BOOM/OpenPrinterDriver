package discovery

import (
	"context"
	"net/netip"
	"sort"
	"strings"
	"sync"
	"time"

	"github.com/David-BOOM/OpenPrinterDriver/internal/identity"
	"github.com/David-BOOM/OpenPrinterDriver/internal/security"
)

const (
	defaultDiscoverTimeout  = 3 * time.Second
	defaultSubnetRateLimit  = 10 * time.Second
)

// Prober is a pluggable discovery source (used by tests and --mock-printer).
type Prober interface {
	Probe(ctx context.Context) ([]identity.Observation, error)
}

// ProberFunc adapts a function to the Prober interface.
type ProberFunc func(ctx context.Context) ([]identity.Observation, error)

// Probe invokes f(ctx).
func (f ProberFunc) Probe(ctx context.Context) ([]identity.Observation, error) {
	return f(ctx)
}

// DiscoverOptions controls which discovery signals Manager.Discover executes.
type DiscoverOptions struct {
	Timeout               time.Duration
	EnableMDNS            bool
	EnableWSD             bool
	EnableSNMP            bool
	EnableSubnetFallback  bool
	SubnetPrefix          netip.Prefix
	AllowLoopbackForTests bool
}

// DefaultDiscoverOptions returns standard active LAN discovery settings (mDNS + WS-Discovery).
func DefaultDiscoverOptions() DiscoverOptions {
	return DiscoverOptions{
		Timeout:    defaultDiscoverTimeout,
		EnableMDNS: true,
		EnableWSD:  true,
	}
}

// Manager coordinates all four discovery signals (mDNS, WS-Discovery, SNMP/ARP,
// bounded /24 subnet fallback), pluggable ExtraProbers, and passive Hello events.
type Manager struct {
	ExtraProbers          []Prober
	AllowLoopbackForTests bool
	// SubnetMinInterval enforces S5 /24 scan rate limiting (default 10s; <0 disables for tests).
	SubnetMinInterval time.Duration

	// Injectable signal hooks (default to package implementations when nil).
	BrowseMDNSFunc    func(ctx context.Context, opts MDNSOptions) ([]identity.Observation, error)
	DiscoverWSDFunc   func(ctx context.Context, opts WSDOptions) ([]identity.Observation, error)
	ProbeSNMPFunc     func(ctx context.Context, ip netip.Addr, opts SNMPOptions) (*SNMPResult, error)
	LookupIPByMACFunc func(mac string) ([]netip.Addr, error)
	ProbeSubnetFunc   func(ctx context.Context, prefix netip.Prefix, opts SubnetProbeOptions) ([]SubnetCandidate, error)

	mu              sync.Mutex
	lastSubnetProbe time.Time
	helloSubs       map[int]chan identity.Observation
	nextSubID       int
}

// NewManager constructs a Manager with standard production defaults.
func NewManager() *Manager {
	return &Manager{
		SubnetMinInterval: defaultSubnetRateLimit,
		helloSubs:         make(map[int]chan identity.Observation),
	}
}

// SubscribeHello subscribes to passive mDNS/WSD Hello observations for instant
// zero-latency wakeup when a sleeping or relocated printer announces itself.
func (m *Manager) SubscribeHello() (<-chan identity.Observation, func()) {
	m.mu.Lock()
	defer m.mu.Unlock()
	if m.helloSubs == nil {
		m.helloSubs = make(map[int]chan identity.Observation)
	}
	id := m.nextSubID
	m.nextSubID++
	ch := make(chan identity.Observation, 16)
	m.helloSubs[id] = ch
	cancel := func() {
		m.mu.Lock()
		if c, ok := m.helloSubs[id]; ok {
			delete(m.helloSubs, id)
			close(c)
		}
		m.mu.Unlock()
	}
	return ch, cancel
}

// PublishHello broadcasts a passive observation to all active subscribers without blocking.
func (m *Manager) PublishHello(obs identity.Observation) {
	m.mu.Lock()
	defer m.mu.Unlock()
	for _, ch := range m.helloSubs {
		select {
		case ch <- obs:
		default:
		}
	}
}

// Discover executes the enabled discovery signals concurrently and returns
// deduplicated, SSRF-validated Observations.
func (m *Manager) Discover(ctx context.Context, opts DiscoverOptions) ([]identity.Observation, error) {
	if opts.Timeout <= 0 {
		opts.Timeout = defaultDiscoverTimeout
	}
	allowLoopback := opts.AllowLoopbackForTests || m.AllowLoopbackForTests

	dCtx, cancel := context.WithTimeout(ctx, opts.Timeout)
	defer cancel()

	var (
		mu  sync.Mutex
		all []identity.Observation
		wg  sync.WaitGroup
	)
	collect := func(obs []identity.Observation) {
		if len(obs) == 0 {
			return
		}
		mu.Lock()
		all = append(all, obs...)
		mu.Unlock()
	}

	if opts.EnableMDNS {
		wg.Add(1)
		go func() {
			defer wg.Done()
			obs, _ := m.browseMDNS(dCtx, MDNSOptions{
				Timeout:               opts.Timeout,
				AllowLoopbackForTests: allowLoopback,
			})
			collect(obs)
		}()
	}

	if opts.EnableWSD {
		wg.Add(1)
		go func() {
			defer wg.Done()
			obs, _ := m.discoverWSD(dCtx, WSDOptions{
				Timeout:               opts.Timeout,
				AllowLoopbackForTests: allowLoopback,
			})
			collect(obs)
		}()
	}

	for _, prober := range m.ExtraProbers {
		if prober == nil {
			continue
		}
		wg.Add(1)
		go func(p Prober) {
			defer wg.Done()
			obs, _ := p.Probe(dCtx)
			collect(obs)
		}(prober)
	}

	if opts.EnableSubnetFallback && m.allowSubnetScanNow() {
		prefix := opts.SubnetPrefix
		if !prefix.IsValid() {
			if local := LocalLANPrefixes(); len(local) > 0 {
				prefix = local[0]
			}
		}
		if prefix.IsValid() {
			wg.Add(1)
			go func(pfx netip.Prefix) {
				defer wg.Done()
				cands, _ := m.probeSubnet(dCtx, pfx, SubnetProbeOptions{
					AllowLoopbackForTests: allowLoopback,
				})
				now := time.Now().UTC()
				obs := make([]identity.Observation, 0, len(cands))
				for _, c := range cands {
					obs = append(obs, subnetCandidateToObservation(c, now))
				}
				collect(obs)
			}(prefix)
		}
	}

	wg.Wait()

	// Optional SNMP enrichment pass on unique discovered IPs.
	if opts.EnableSNMP && len(all) > 0 && dCtx.Err() == nil {
		all = m.enrichWithSNMP(dCtx, all, allowLoopback)
	}

	return dedupeObservations(all), nil
}

// Relocate locates a known PrinterRecord whose IP/port changed using the fast
// 3-stage escalation ladder:
//
//	Stage 1 (<5 ms): OS ARP neighbor cache lookup by known MAC address(es)
//	Stage 2:         Active mDNS + WS-Discovery + ExtraProbers (identity-matched)
//	Stage 3:         Bounded rate-limited /24 subnet fallback probe (last resort)
func (m *Manager) Relocate(ctx context.Context, rec identity.PrinterRecord) ([]identity.Observation, error) {
	allowLoopback := m.AllowLoopbackForTests
	now := time.Now().UTC()

	// Stage 1: Fast OS ARP MAC lookup (<5 ms, zero network packets).
	if len(rec.Identity.MACs) > 0 {
		stage1 := m.relocateViaARP(ctx, rec, allowLoopback, now)
		if len(stage1) > 0 {
			return dedupeObservations(stage1), nil
		}
	}

	if ctx.Err() != nil {
		return nil, ctx.Err()
	}

	// Stage 2: Active mDNS + WS-Discovery + ExtraProbers, strictly matched against rec.
	stage2Ctx, cancel2 := context.WithTimeout(ctx, 2500*time.Millisecond)
	stage2Raw, _ := m.Discover(stage2Ctx, DiscoverOptions{
		Timeout:               2500 * time.Millisecond,
		EnableMDNS:            true,
		EnableWSD:             true,
		AllowLoopbackForTests: allowLoopback,
	})
	cancel2()

	if matched := filterObservationsForRecord(rec, stage2Raw); len(matched) > 0 {
		return dedupeObservations(matched), nil
	}

	if ctx.Err() != nil {
		return nil, ctx.Err()
	}

	// Stage 3: Last-resort bounded /24 subnet probe on printer's last known IPv4 subnet.
	if !m.allowSubnetScanNow() {
		return nil, nil
	}
	prefix, ok := deriveRelocationPrefix(rec)
	if !ok {
		return nil, nil
	}
	cands, err := m.probeSubnet(ctx, prefix, SubnetProbeOptions{
		AllowLoopbackForTests: allowLoopback,
	})
	if err != nil {
		return nil, err
	}
	out := make([]identity.Observation, 0, len(cands))
	for _, c := range cands {
		out = append(out, subnetCandidateToObservation(c, now))
	}
	return dedupeObservations(out), nil
}

func (m *Manager) relocateViaARP(ctx context.Context, rec identity.PrinterRecord, allowLoopback bool, now time.Time) []identity.Observation {
	preferredTransport := identity.TransportIPP
	preferredPort := uint16(631)
	preferredRP := "ipp/print"
	if ranked := rec.RankedEndpoints(); len(ranked) > 0 {
		preferredTransport = ranked[0].Transport
		preferredPort = ranked[0].Port
		preferredRP = ranked[0].ResourcePath
	}

	var out []identity.Observation
	seenIP := make(map[netip.Addr]struct{})
	for _, mac := range rec.Identity.MACs {
		ips, err := m.lookupIPByMAC(mac)
		if err != nil {
			continue
		}
		for _, ip := range ips {
			normIP := ip.WithZone("").Unmap()
			if _, exists := seenIP[normIP]; exists {
				continue
			}
			if err := security.ValidatePrinterIP(normIP, allowLoopback); err != nil {
				continue
			}
			seenIP[normIP] = struct{}{}

			obs := identity.Observation{
				Identity: identity.PrinterIdentity{
					MACs: []string{mac},
				},
				Endpoint: identity.Endpoint{
					Transport:    preferredTransport,
					Host:         normIP.String(),
					Port:         preferredPort,
					ResourcePath: preferredRP,
					LastSeen:     now,
				},
				Source:     "arp",
				ObservedAt: now,
			}

			// If an SNMP probe hook is explicitly configured, enrich serial/model on the ARP hit.
			if m.ProbeSNMPFunc != nil && ctx.Err() == nil {
				if snmpRes, err := m.ProbeSNMPFunc(ctx, normIP, SNMPOptions{AllowLoopbackForTests: allowLoopback}); err == nil && snmpRes != nil {
					if snmpRes.Serial != "" {
						obs.Identity.Serial = snmpRes.Serial
					}
					if snmpRes.DeviceDescr != "" {
						obs.Identity.MakeAndModel = snmpRes.DeviceDescr
					}
					if len(snmpRes.MACs) > 0 {
						obs.Identity.MACs = identity.NormalizeMACs(append(obs.Identity.MACs, snmpRes.MACs...))
					}
				}
			}
			out = append(out, obs)
		}
	}
	return out
}

func (m *Manager) enrichWithSNMP(ctx context.Context, obsList []identity.Observation, allowLoopback bool) []identity.Observation {
	enriched := make([]identity.Observation, len(obsList))
	copy(enriched, obsList)

	byIP := make(map[netip.Addr]*SNMPResult)
	for i := range enriched {
		ip, err := netip.ParseAddr(enriched[i].Endpoint.Host)
		if err != nil {
			continue
		}
		normIP := ip.WithZone("").Unmap()
		res, probed := byIP[normIP]
		if !probed {
			r, err := m.probeSNMP(ctx, normIP, SNMPOptions{AllowLoopbackForTests: allowLoopback})
			if err == nil {
				res = r
			}
			byIP[normIP] = res
		}
		if res == nil {
			continue
		}
		if enriched[i].Identity.Serial == "" && res.Serial != "" {
			enriched[i].Identity.Serial = res.Serial
		}
		if len(res.MACs) > 0 {
			enriched[i].Identity.MACs = identity.NormalizeMACs(append(enriched[i].Identity.MACs, res.MACs...))
		}
		if enriched[i].Identity.MakeAndModel == "" && res.DeviceDescr != "" {
			enriched[i].Identity.MakeAndModel = res.DeviceDescr
		}
	}
	return enriched
}

func filterObservationsForRecord(rec identity.PrinterRecord, obsList []identity.Observation) []identity.Observation {
	g := identity.NewGraph(rec)
	var matched []identity.Observation
	for _, obs := range obsList {
		mRec, tier, amb := g.Match(obs)
		if !amb && mRec != nil && tier > 0 {
			matched = append(matched, obs)
		}
	}
	return matched
}

func deriveRelocationPrefix(rec identity.PrinterRecord) (netip.Prefix, bool) {
	for _, ep := range rec.RankedEndpoints() {
		addr, err := netip.ParseAddr(ep.Host)
		if err != nil {
			continue
		}
		addr = addr.WithZone("").Unmap()
		if addr.Is4() {
			return netip.PrefixFrom(addr, 24).Masked(), true
		}
	}
	if local := LocalLANPrefixes(); len(local) > 0 {
		return local[0], true
	}
	return netip.Prefix{}, false
}

func subnetCandidateToObservation(c SubnetCandidate, now time.Time) identity.Observation {
	rp := ""
	if c.Transport == identity.TransportIPP || c.Transport == identity.TransportIPPS {
		rp = "ipp/print"
	}
	return identity.Observation{
		Endpoint: identity.Endpoint{
			Transport:    c.Transport,
			Host:         c.IP.String(),
			Port:         c.Port,
			ResourcePath: rp,
			LastSeen:     now,
		},
		Source:     "subnet",
		ObservedAt: now,
	}
}

func (m *Manager) allowSubnetScanNow() bool {
	if m.SubnetMinInterval < 0 {
		return true
	}
	interval := m.SubnetMinInterval
	if interval == 0 {
		interval = defaultSubnetRateLimit
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	now := time.Now()
	if !m.lastSubnetProbe.IsZero() && now.Sub(m.lastSubnetProbe) < interval {
		return false
	}
	m.lastSubnetProbe = now
	return true
}

func (m *Manager) browseMDNS(ctx context.Context, opts MDNSOptions) ([]identity.Observation, error) {
	if m.BrowseMDNSFunc != nil {
		return m.BrowseMDNSFunc(ctx, opts)
	}
	return BrowseMDNS(ctx, opts)
}

func (m *Manager) discoverWSD(ctx context.Context, opts WSDOptions) ([]identity.Observation, error) {
	if m.DiscoverWSDFunc != nil {
		return m.DiscoverWSDFunc(ctx, opts)
	}
	return DiscoverWSD(ctx, opts)
}

func (m *Manager) probeSNMP(ctx context.Context, ip netip.Addr, opts SNMPOptions) (*SNMPResult, error) {
	if m.ProbeSNMPFunc != nil {
		return m.ProbeSNMPFunc(ctx, ip, opts)
	}
	return ProbeSNMP(ctx, ip, opts)
}

func (m *Manager) lookupIPByMAC(mac string) ([]netip.Addr, error) {
	if m.LookupIPByMACFunc != nil {
		return m.LookupIPByMACFunc(mac)
	}
	return LookupIPByMAC(mac)
}

func (m *Manager) probeSubnet(ctx context.Context, prefix netip.Prefix, opts SubnetProbeOptions) ([]SubnetCandidate, error) {
	if m.ProbeSubnetFunc != nil {
		return m.ProbeSubnetFunc(ctx, prefix, opts)
	}
	return ProbeSubnet(ctx, prefix, opts)
}

func dedupeObservations(in []identity.Observation) []identity.Observation {
	if len(in) == 0 {
		return nil
	}
	type key struct {
		transport identity.TransportKind
		host      string
		port      uint16
		rp        string
		uuid      string
		wsdUUID   string
	}
	seen := make(map[key]int, len(in))
	out := make([]identity.Observation, 0, len(in))
	for _, obs := range in {
		k := key{
			transport: obs.Endpoint.Transport,
			host:      strings.ToLower(strings.TrimSpace(obs.Endpoint.Host)),
			port:      obs.Endpoint.Port,
			rp:        strings.TrimLeft(strings.TrimSpace(obs.Endpoint.ResourcePath), "/"),
			uuid:      identity.NormalizeUUID(obs.Identity.UUID),
			wsdUUID:   identity.NormalizeUUID(obs.Identity.WSDUUID),
		}
		if idx, exists := seen[k]; exists {
			// Merge richer identity fields if duplicate endpoint observed across signals.
			if out[idx].Identity.Serial == "" && obs.Identity.Serial != "" {
				out[idx].Identity.Serial = obs.Identity.Serial
			}
			if out[idx].Identity.MakeAndModel == "" && obs.Identity.MakeAndModel != "" {
				out[idx].Identity.MakeAndModel = obs.Identity.MakeAndModel
			}
			if len(obs.Identity.MACs) > 0 {
				out[idx].Identity.MACs = identity.NormalizeMACs(append(out[idx].Identity.MACs, obs.Identity.MACs...))
			}
			if out[idx].Capabilities == nil && obs.Capabilities != nil {
				out[idx].Capabilities = obs.Capabilities
			}
			continue
		}
		seen[k] = len(out)
		out = append(out, obs)
	}

	sort.SliceStable(out, func(i, j int) bool {
		if out[i].Endpoint.Host != out[j].Endpoint.Host {
			return out[i].Endpoint.Host < out[j].Endpoint.Host
		}
		if out[i].Endpoint.Transport != out[j].Endpoint.Transport {
			return out[i].Endpoint.Transport.Rank() > out[j].Endpoint.Transport.Rank()
		}
		return out[i].Endpoint.Port < out[j].Endpoint.Port
	})
	return out
}
