package config

import "net/netip"

const (
	minPathMTU = 576
	maxPathMTU = 65535
)

// validateCarrier checks the carrier-grade sections.
func (c *Config) validateCarrier(add func(string, ...any)) {
	l := c.Listeners
	if len(l.GTPCAddrs) > 0 && l.GTPC != "" {
		add("listeners.gtp-c and listeners.gtp-c-addrs are mutually exclusive")
	}
	if len(l.GTPUAddrs) > 0 && l.GTPU != "" {
		add("listeners.gtp-u and listeners.gtp-u-addrs are mutually exclusive")
	}
	for i, a := range l.GTPCAddrs {
		if err := validListenAddr(a); err != nil {
			add("listeners.gtp-c-addrs[%d] %q: %v", i, a, err)
		}
	}
	for i, a := range l.GTPUAddrs {
		if err := validListenAddr(a); err != nil {
			add("listeners.gtp-u-addrs[%d] %q: %v", i, a, err)
		}
	}
	for name, a := range map[string]string{
		"gtp-c-advertise-v6": l.GTPCAdvertiseV6, "gtp-u-advertise-v6": l.GTPUAdvertiseV6,
	} {
		if a == "" {
			continue
		}
		if p, err := netip.ParseAddr(a); err != nil || !p.Is6() || p.Is4In6() {
			add("listeners.%s %q must be an IPv6 address", name, a)
		}
	}

	if c.DrainTimeout < 0 {
		add("drain_timeout must be >= 0")
	}
	if c.Failover.DownFor < 0 {
		add("failover.down_for must be >= 0")
	}
	o := c.Overload
	if o.SessionUtilizationPct < 1 || o.SessionUtilizationPct > 100 {
		add("overload.session_utilization_pct must be 1-100")
	}
	if o.RateLimitReductionPct < 1 || o.RateLimitReductionPct > 100 {
		add("overload.rate_limit_reduction_pct must be 1-100")
	}
	if o.RateLimitDropsPerSec < 1 {
		add("overload.rate_limit_drops_per_sec must be >= 1")
	}
	if o.PeriodOfValidity < 0 {
		add("overload.period_of_validity must be >= 0")
	}
	g := c.GTPU
	if g.PathMTU != 0 && (g.PathMTU < minPathMTU || g.PathMTU > maxPathMTU) {
		add("gtpu.path_mtu %d must be 0 (off) or %d-%d", g.PathMTU, minPathMTU, maxPathMTU)
	}
	if g.OversizePolicy != OversizeForward && g.OversizePolicy != OversizeDrop {
		add("gtpu.oversize_policy %q invalid (want %s or %s)", g.OversizePolicy, OversizeForward, OversizeDrop)
	}
	if g.ICMPErrors && g.PathMTU == 0 {
		add("gtpu.icmp_errors requires gtpu.path_mtu")
	}
}
