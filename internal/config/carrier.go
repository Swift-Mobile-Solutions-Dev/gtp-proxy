package config

import (
	"net/netip"
	"sort"
	"time"
)

// Carrier-grade defaults.
const (
	DefaultDrainTimeout     = 30 * time.Second
	DefaultBackendDownFor   = 30 * time.Second
	DefaultOCIUtilizationPc = 80
	DefaultOCIPeriod        = 10 * time.Second
	DefaultOCIRateDrops     = 100
	DefaultOCIRateReduction = 25

	// Oversize policies for fragmentable (DF=0) IPv4 G-PDUs above path_mtu.
	OversizeForward = "forward" // let the outer IP layer fragment (default)
	OversizeDrop    = "drop"
)

// RouteBackend is one member of a route's backend pool.
type RouteBackend struct {
	Name     string `yaml:"name"`
	Priority int    `yaml:"priority,omitempty"` // lower is preferred; default 0
	Weight   int    `yaml:"weight,omitempty"`   // share within a priority; default 1
}

// Failover tunes backend health handling.
type Failover struct {
	// DownFor is how long a backend that failed a Create Session (send error
	// or timeout) is skipped. Default 30s.
	DownFor time.Duration `yaml:"down_for,omitempty"`
}

// Overload configures TS 29.274 §12.3 Overload Control Information.
type Overload struct {
	// EmitOCI adds an OCI IE to Create Session Responses (and local rejects)
	// while the proxy itself is under pressure.
	EmitOCI bool `yaml:"emit_oci,omitempty"`
	// SessionUtilizationPct: OCI is emitted once the session table is at least
	// this full (1-100). Default 80.
	SessionUtilizationPct int `yaml:"session_utilization_pct,omitempty"`
	// RateLimitDropsPerSec: OCI is emitted when per-peer rate limiting drops at
	// least this many requests in a second. Default 100.
	RateLimitDropsPerSec int `yaml:"rate_limit_drops_per_sec,omitempty"`
	// RateLimitReductionPct is the metric advertised under rate-limit
	// pressure (1-100). Default 25.
	RateLimitReductionPct int `yaml:"rate_limit_reduction_pct,omitempty"`
	// PeriodOfValidity is how long advertised OCI stays valid. Default 10s.
	PeriodOfValidity time.Duration `yaml:"period_of_validity,omitempty"`
	// IgnoreBackendOCI disables shedding/rerouting on backend OCI.
	IgnoreBackendOCI bool `yaml:"ignore_backend_oci,omitempty"`
}

// GTPU configures the user-plane relay.
type GTPU struct {
	// PathMTU is the IP MTU of the egress path. Outer packets (IP + UDP + GTP-U
	// + inner packet) above it are subject to the DF / oversize handling. 0 =
	// no check.
	PathMTU int `yaml:"path_mtu,omitempty"`
	// OversizePolicy applies to oversize IPv4 G-PDUs without DF: "forward"
	// (default; outer IP fragments) or "drop". Oversize packets that cannot be
	// fragmented (IPv4 DF, IPv6) are always dropped.
	OversizePolicy string `yaml:"oversize_policy,omitempty"`
	// ICMPErrors makes the relay answer dropped oversize packets with ICMP
	// Fragmentation Needed / Packet Too Big through the reverse tunnel.
	ICMPErrors bool `yaml:"icmp_errors,omitempty"`
	// PreserveDSCP copies the inner packet's DSCP onto the outbound UDP packet.
	PreserveDSCP bool `yaml:"preserve_dscp,omitempty"`
}

func (c *Config) applyCarrierDefaults() {
	if c.DrainTimeout == 0 {
		c.DrainTimeout = DefaultDrainTimeout
	}
	if c.Failover.DownFor == 0 {
		c.Failover.DownFor = DefaultBackendDownFor
	}
	o := &c.Overload
	if o.SessionUtilizationPct == 0 {
		o.SessionUtilizationPct = DefaultOCIUtilizationPc
	}
	if o.RateLimitDropsPerSec == 0 {
		o.RateLimitDropsPerSec = DefaultOCIRateDrops
	}
	if o.RateLimitReductionPct == 0 {
		o.RateLimitReductionPct = DefaultOCIRateReduction
	}
	if o.PeriodOfValidity == 0 {
		o.PeriodOfValidity = DefaultOCIPeriod
	}
	if c.GTPU.OversizePolicy == "" {
		c.GTPU.OversizePolicy = OversizeForward
	}
}

// GTPCBinds returns the GTPv2-C addresses to bind.
func (l Listeners) GTPCBinds() []string {
	if len(l.GTPCAddrs) > 0 {
		return l.GTPCAddrs
	}
	if l.GTPC == "" {
		return nil
	}
	return []string{l.GTPC}
}

// GTPUBinds returns the GTPv1-U addresses to bind (empty = no user plane).
func (l Listeners) GTPUBinds() []string {
	if len(l.GTPUAddrs) > 0 {
		return l.GTPUAddrs
	}
	if l.GTPU == "" {
		return nil
	}
	return []string{l.GTPU}
}

// Members returns the route's backend pool in configuration order. A plain
// `backend:` yields a single member.
func (r Route) Members() []RouteBackend {
	if len(r.Backends) > 0 {
		return r.Backends
	}
	if r.Backend == "" {
		return nil
	}
	return []RouteBackend{{Name: r.Backend}}
}

// Primary returns the name of the preferred backend of the route (the pool
// member with the lowest priority value, first in configuration order).
func (r Route) Primary() string {
	best, name := -1, ""
	for _, m := range r.Members() {
		if best < 0 || m.Priority < best {
			best, name = m.Priority, m.Name
		}
	}
	return name
}

// PoolMember is a resolved backend pool entry.
type PoolMember struct {
	Backend  *Backend
	Priority int
	Weight   int // >= 1
}

// resolvePool builds the pool sorted by priority (stable, so configuration
// order breaks ties). Unknown backends are skipped (validation rejects them).
func resolvePool(r *Route, backends map[string]*Backend) []PoolMember {
	var pool []PoolMember
	for _, m := range r.Members() {
		if b := backends[m.Name]; b != nil {
			w := m.Weight
			if w < 1 {
				w = 1
			}
			pool = append(pool, PoolMember{Backend: b, Priority: m.Priority, Weight: w})
		}
	}
	sort.SliceStable(pool, func(i, j int) bool { return pool[i].Priority < pool[j].Priority })
	return pool
}

// AdvertiseC picks the C-plane advertise address for a peer of the given
// address family, honouring the IPv6 override.
func (l Listeners) AdvertiseC(peer netip.Addr) (netip.Addr, bool) {
	return pickAdvertise(l.GTPCAdvertise, l.GTPCAdvertiseV6, peer)
}

// AdvertiseU is AdvertiseC for the user plane (explicit settings only).
func (l Listeners) AdvertiseU(peer netip.Addr) (netip.Addr, bool) {
	return pickAdvertise(l.GTPUAdvertise, l.GTPUAdvertiseV6, peer)
}

func pickAdvertise(v4, v6 string, peer netip.Addr) (netip.Addr, bool) {
	s := v4
	if peer.IsValid() && !peer.Unmap().Is4() && v6 != "" {
		s = v6
	}
	if s == "" {
		return netip.Addr{}, false
	}
	a, err := netip.ParseAddr(s)
	if err != nil {
		return netip.Addr{}, false
	}
	return a.Unmap(), true
}
