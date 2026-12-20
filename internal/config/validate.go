package config

import (
	"errors"
	"fmt"
	"net"
	"net/netip"
	"net/url"
	"sort"
	"strconv"
	"strings"

	"github.com/Swift-Mobile-Solutions-Dev/gtp-proxy/internal/guard"
)

const (
	minIMSIPrefixLen = 5 // MCC (3) + 2-digit MNC
	maxIMSILen       = 15
)

// Validate performs strict semantic validation and returns all problems found.
// Nested IMSI prefixes are permitted (longest prefix wins); two routes with the
// same prefix and APN are rejected as overlapping.
func (c *Config) Validate() error {
	var errs []error
	add := func(format string, a ...any) { errs = append(errs, fmt.Errorf(format, a...)) }

	if !validMode(c.Mode) {
		add("mode %q invalid (want %s, %s or %s)", c.Mode, ModeSimple1a, ModeSimple1b, ModeFull)
	}
	c.validateListeners(add)
	c.validatePeers(add)
	backends := c.validateBackends(add)
	c.validateRoutes(backends, add)

	if c.Security.MaxSessions < 0 {
		add("security.max_sessions must be >= 0")
	}
	if c.Security.SessionIdleTTL < 0 {
		add("security.session_idle_ttl must be >= 0")
	}
	if c.Security.DefaultRateLimitPPS < 0 {
		add("security.default_rate_limit_pps must be >= 0")
	}
	for i, p := range c.Security.AllowedPLMNs {
		if !guard.ValidPLMN(p) {
			add("security.allowed_plmns[%d]: %q must be 5 or 6 digits (MCC+MNC)", i, p)
		}
	}
	c.validateReload(add)
	c.validateRoamingCore(add)

	if len(errs) == 0 {
		return nil
	}
	return fmt.Errorf("config: invalid: %w", errors.Join(errs...))
}

func validMode(m string) bool {
	return m == ModeSimple1a || m == ModeSimple1b || m == ModeFull
}

func validListenAddr(a string) error {
	_, port, err := net.SplitHostPort(a)
	if err != nil {
		return err
	}
	p, err := strconv.Atoi(port)
	if err != nil || p < 1 || p > 65535 {
		return fmt.Errorf("invalid port %q", port)
	}
	return nil
}

// needsGTPU reports whether any effective mode in the config is full.
func (c *Config) needsGTPU() bool {
	if c.Mode == ModeFull {
		return true
	}
	for _, r := range c.Routes {
		if r.Mode == ModeFull {
			return true
		}
	}
	return false
}

func (c *Config) validateListeners(add func(string, ...any)) {
	named := map[string]string{"admin": c.Listeners.Admin}
	if c.Listeners.GTPC != "" {
		named["gtp-c"] = c.Listeners.GTPC
	}
	names := make([]string, 0, len(named))
	for n := range named {
		names = append(names, n)
	}
	sort.Strings(names)
	for _, n := range names {
		if err := validListenAddr(named[n]); err != nil {
			add("listeners.%s %q: %v", n, named[n], err)
		}
	}
	c.validateCarrier(add)
	if a := c.Listeners.GTPCAdvertise; a != "" {
		if _, err := netip.ParseAddr(a); err != nil {
			add("listeners.gtp-c-advertise %q: %v", a, err)
		}
	}
	if a := c.Listeners.GTPUAdvertise; a != "" {
		if _, err := netip.ParseAddr(a); err != nil {
			add("listeners.gtp-u-advertise %q: %v", a, err)
		}
	}
	if c.Listeners.GTPU == "" {
		if c.needsGTPU() && len(c.Listeners.GTPUAddrs) == 0 {
			add("listeners.gtp-u is required when mode (or any route mode) is %s", ModeFull)
		}
	} else if err := validListenAddr(c.Listeners.GTPU); err != nil {
		add("listeners.gtp-u %q: %v", c.Listeners.GTPU, err)
	}
}

func (c *Config) validatePeers(add func(string, ...any)) {
	seen := map[string]bool{}
	for i, p := range c.Peers {
		if p.Name == "" {
			add("peers[%d]: name is required", i)
		} else if seen[p.Name] {
			add("peers[%d]: duplicate name %q", i, p.Name)
		}
		seen[p.Name] = true
		if len(p.AllowedSources) == 0 {
			add("peers[%d] (%s): at least one allowed_sources entry is required", i, p.Name)
		}
		for _, s := range p.AllowedSources {
			if _, err := parseSource(s); err != nil {
				add("peers[%d] (%s): allowed source %q: %v", i, p.Name, s, err)
			}
		}
		if p.RateLimitPPS < 0 || p.EchoInterval < 0 || p.RecoveryInterval < 0 {
			add("peers[%d] (%s): rate_limit_pps and intervals must be >= 0", i, p.Name)
		}
	}
	if c.Security.EnforcePeerAllowlist && len(c.Peers) == 0 {
		add("security.enforce_peer_allowlist requires at least one peer")
	}
}

// parseSource accepts a CIDR or a bare IP address.
func parseSource(s string) (netip.Prefix, error) {
	if strings.Contains(s, "/") {
		p, err := netip.ParsePrefix(s)
		if err != nil {
			return netip.Prefix{}, err
		}
		return p.Masked(), nil
	}
	a, err := netip.ParseAddr(s)
	if err != nil {
		return netip.Prefix{}, err
	}
	return netip.PrefixFrom(a, a.BitLen()), nil
}

func (c *Config) validateBackends(add func(string, ...any)) map[string]*Backend {
	m := make(map[string]*Backend, len(c.Backends))
	for i := range c.Backends {
		b := &c.Backends[i]
		if b.Name == "" {
			add("backends[%d]: name is required", i)
		} else if _, dup := m[b.Name]; dup {
			add("backends[%d]: duplicate name %q", i, b.Name)
		}
		m[b.Name] = b
		if _, err := netip.ParseAddrPort(b.Control); err != nil {
			add("backends[%d] (%s): control %q must be IP:port: %v", i, b.Name, b.Control, err)
		}
		if b.UserPlane != "" {
			if _, err := netip.ParseAddr(b.UserPlane); err != nil {
				add("backends[%d] (%s): user_plane %q: %v", i, b.Name, b.UserPlane, err)
			}
		}
	}
	return m
}

func validAPN(a string) bool {
	if a == "" || a == "*" {
		return true
	}
	rest := strings.TrimPrefix(a, "*")
	if rest != a && !strings.HasPrefix(rest, ".") {
		return false // wildcard must be "*" or "*.suffix"
	}
	return !strings.Contains(rest, "*") && !strings.ContainsAny(rest, " \t/")
}

func validIMSIPrefix(p string) bool {
	if len(p) < minIMSIPrefixLen || len(p) > maxIMSILen {
		return false
	}
	for i := 0; i < len(p); i++ {
		if p[i] < '0' || p[i] > '9' {
			return false
		}
	}
	return true
}

func (c *Config) validateRoutes(backends map[string]*Backend, add func(string, ...any)) {
	if len(c.Routes) == 0 {
		add("at least one route is required")
	}
	type key struct{ prefix, apn string }
	seen := map[key]int{}
	for i, r := range c.Routes {
		if !validIMSIPrefix(r.IMSIPrefix) {
			add("routes[%d]: imsi_prefix %q must be %d-%d digits", i, r.IMSIPrefix, minIMSIPrefixLen, maxIMSILen)
		}
		if !validAPN(r.APN) {
			add("routes[%d]: apn %q invalid (use exact, \"*\" or \"*.suffix\")", i, r.APN)
		}
		k := key{r.IMSIPrefix, normAPN(r.APN)}
		if j, dup := seen[k]; dup {
			add("routes[%d]: overlaps routes[%d] (same imsi_prefix %q and apn %q)", i, j, r.IMSIPrefix, r.APN)
		}
		seen[k] = i
		if r.Mode != "" && !validMode(r.Mode) {
			add("routes[%d]: mode %q invalid", i, r.Mode)
		}
		if r.Backend != "" && len(r.Backends) > 0 {
			add("routes[%d]: backend and backends are mutually exclusive", i)
			continue
		}
		if len(r.Members()) == 0 {
			add("routes[%d]: backend or backends is required", i)
			continue
		}
		members := map[string]bool{}
		for j, m := range r.Members() {
			if members[m.Name] {
				add("routes[%d].backends[%d]: duplicate backend %q", i, j, m.Name)
			}
			members[m.Name] = true
			if m.Priority < 0 || m.Weight < 0 {
				add("routes[%d].backends[%d]: priority and weight must be >= 0", i, j)
			}
			b, ok := backends[m.Name]
			if !ok {
				add("routes[%d]: unknown backend %q", i, m.Name)
				continue
			}
			if r.effectiveMode(c.Mode) == ModeFull && b.UserPlane == "" {
				add("routes[%d]: backend %q needs user_plane for full mode", i, m.Name)
			}
		}
	}
}

func (r Route) effectiveMode(global string) string {
	if r.Mode != "" {
		return r.Mode
	}
	return global
}

func (c *Config) validateReload(add func(string, ...any)) {
	r := c.Reload
	if r.URL == "" {
		if r.BearerTokenEnv != "" || r.PollInterval != 0 {
			add("reload: poll_interval/bearer_token_env set without url")
		}
		return
	}
	u, err := url.Parse(r.URL)
	if err != nil || (u.Scheme != "http" && u.Scheme != "https") || u.Host == "" {
		add("reload.url %q must be an absolute http(s) URL", r.URL)
		return
	}
	if r.PollInterval < 0 {
		add("reload.poll_interval must be >= 0")
	}
	if r.BearerTokenEnv != "" && u.Scheme != "https" && !isLoopback(u.Hostname()) {
		add("reload: bearer token requires an https url (http allowed only for loopback)")
	}
}

func isLoopback(host string) bool {
	if host == "localhost" {
		return true
	}
	a, err := netip.ParseAddr(host)
	return err == nil && a.IsLoopback()
}
