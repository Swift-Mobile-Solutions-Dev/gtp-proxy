package config

import (
	"net/netip"
	"strings"
	"testing"
	"time"
)

const carrierBase = `
mode: simple-1b
backends:
  - {name: a, control: "192.0.2.10:2123"}
  - {name: b, control: "192.0.2.20:2123"}
  - {name: c, control: "192.0.2.30:2123"}
`

func parseCarrier(t *testing.T, extra string) (*Config, error) {
	t.Helper()
	return Parse([]byte(carrierBase + extra))
}

func TestRoutePoolBackwardCompatible(t *testing.T) {
	c, err := parseCarrier(t, "routes:\n  - {imsi_prefix: '00101', backend: a}\n")
	if err != nil {
		t.Fatal(err)
	}
	m, ok := Compile(c).Matcher.Lookup("001010000000001", "x")
	if !ok || m.Backend.Name != "a" || len(m.Pool) != 1 || m.Pool[0].Weight != 1 {
		t.Fatalf("single backend must yield a pool of one: %+v", m)
	}
	if c.Routes[0].Primary() != "a" {
		t.Fatal("primary of plain route")
	}
}

func TestRoutePoolOrdering(t *testing.T) {
	c, err := parseCarrier(t, `
routes:
  - imsi_prefix: "00101"
    backends:
      - {name: c, priority: 2}
      - {name: a, priority: 1, weight: 3}
      - {name: b, priority: 1}
`)
	if err != nil {
		t.Fatal(err)
	}
	m, _ := Compile(c).Matcher.Lookup("001010000000001", "x")
	var got []string
	for _, p := range m.Pool {
		got = append(got, p.Backend.Name)
	}
	if strings.Join(got, ",") != "a,b,c" || m.Backend.Name != "a" || m.Pool[0].Weight != 3 || m.Pool[1].Weight != 1 {
		t.Fatalf("pool = %v weights %d/%d", got, m.Pool[0].Weight, m.Pool[1].Weight)
	}
	if c.Routes[0].Primary() != "a" {
		t.Fatalf("primary = %q", c.Routes[0].Primary())
	}
}

func TestRoutePoolValidation(t *testing.T) {
	for name, y := range map[string]string{
		"both":      "routes:\n  - {imsi_prefix: '00101', backend: a, backends: [{name: b}]}\n",
		"neither":   "routes:\n  - {imsi_prefix: '00101'}\n",
		"unknown":   "routes:\n  - {imsi_prefix: '00101', backends: [{name: zz}]}\n",
		"duplicate": "routes:\n  - {imsi_prefix: '00101', backends: [{name: a}, {name: a}]}\n",
		"negative":  "routes:\n  - {imsi_prefix: '00101', backends: [{name: a, weight: -1}]}\n",
	} {
		if _, err := parseCarrier(t, y); err == nil {
			t.Errorf("%s: invalid pool accepted", name)
		}
	}
}

func TestFullModePoolNeedsUserPlaneOnEveryBackend(t *testing.T) {
	y := `
mode: full
listeners: {gtp-u: ":2152"}
backends:
  - {name: a, control: "192.0.2.10:2123", user_plane: 192.0.2.11}
  - {name: b, control: "192.0.2.20:2123"}
routes:
  - {imsi_prefix: "00101", backends: [{name: a}, {name: b, priority: 1}]}
`
	if _, err := Parse([]byte(y)); err == nil || !strings.Contains(err.Error(), "needs user_plane") {
		t.Fatalf("err = %v", err)
	}
}

func TestListenerAddrs(t *testing.T) {
	c, err := parseCarrier(t, `
routes: [{imsi_prefix: "00101", backend: a}]
listeners:
  gtp-c-addrs: ["192.0.2.1:2123", "[2001:db8::1]:2123"]
  gtp-u-addrs: ["192.0.2.1:2152", "[2001:db8::1]:2152"]
  gtp-c-advertise: 192.0.2.1
  gtp-c-advertise-v6: 2001:db8::1
`)
	if err != nil {
		t.Fatal(err)
	}
	if c.Listeners.GTPC != "" {
		t.Fatalf("default gtp-c must not be applied alongside gtp-c-addrs, got %q", c.Listeners.GTPC)
	}
	if got := c.Listeners.GTPCBinds(); len(got) != 2 {
		t.Fatalf("binds = %v", got)
	}
	if len(c.Listeners.GTPUBinds()) != 2 {
		t.Fatal("gtp-u binds")
	}
	v4, _ := c.Listeners.AdvertiseC(netip.MustParseAddr("198.51.100.1"))
	v6, _ := c.Listeners.AdvertiseC(netip.MustParseAddr("2001:db8:1::1"))
	if v4.String() != "192.0.2.1" || v6.String() != "2001:db8::1" {
		t.Fatalf("advertise v4=%s v6=%s", v4, v6)
	}
	// An IPv6 peer without a -v6 setting falls back to the IPv4 advertise.
	l := c.Listeners
	l.GTPCAdvertiseV6 = ""
	if a, _ := l.AdvertiseC(netip.MustParseAddr("2001:db8:1::1")); a.String() != "192.0.2.1" {
		t.Fatalf("fallback = %s", a)
	}
	// Full-mode gtp-u requirement is satisfied by gtp-u-addrs.
	if _, err := Parse([]byte(strings.Replace(carrierBase, "simple-1b", "full", 1) + `
routes: [{imsi_prefix: "00101", backend: a}]
listeners: {gtp-u-addrs: ["192.0.2.1:2152"]}
`)); err == nil || !strings.Contains(err.Error(), "user_plane") {
		t.Fatalf("expected only the user_plane error, got %v", err)
	}
}

func TestListenerAddrsValidation(t *testing.T) {
	for name, l := range map[string]string{
		"both c":      "{gtp-c: ':2123', gtp-c-addrs: ['192.0.2.1:2123']}",
		"both u":      "{gtp-u: ':2152', gtp-u-addrs: ['192.0.2.1:2152']}",
		"bad addr":    "{gtp-c-addrs: ['nonsense']}",
		"v4 as v6":    "{gtp-c-advertise-v6: 192.0.2.1}",
		"mapped as 6": "{gtp-u-advertise-v6: '::ffff:192.0.2.1'}",
	} {
		if _, err := parseCarrier(t, "routes: [{imsi_prefix: '00101', backend: a}]\nlisteners: "+l+"\n"); err == nil {
			t.Errorf("%s accepted", name)
		}
	}
}

func TestCarrierDefaults(t *testing.T) {
	c, err := parseCarrier(t, "routes: [{imsi_prefix: '00101', backend: a}]\n")
	if err != nil {
		t.Fatal(err)
	}
	if c.DrainTimeout != 30*time.Second || c.Failover.DownFor != DefaultBackendDownFor ||
		c.Overload.SessionUtilizationPct != 80 || c.Overload.PeriodOfValidity != 10*time.Second ||
		c.Overload.EmitOCI || c.GTPU.OversizePolicy != OversizeForward || c.GTPU.PathMTU != 0 || c.GTPU.PreserveDSCP {
		t.Fatalf("defaults: %+v %+v %+v", c.Overload, c.GTPU, c.Failover)
	}
	if got := c.Listeners.GTPCBinds(); len(got) != 1 || got[0] != DefaultGTPCAddr {
		t.Fatalf("default bind = %v", got)
	}
}

func TestCarrierSectionsParseAndValidate(t *testing.T) {
	ok := `
routes: [{imsi_prefix: "00101", backend: a}]
drain_timeout: 45s
failover: {down_for: 10s}
overload: {emit_oci: true, session_utilization_pct: 70, period_of_validity: 20s}
gtpu: {path_mtu: 1400, oversize_policy: drop, icmp_errors: true, preserve_dscp: true}
`
	c, err := parseCarrier(t, ok)
	if err != nil {
		t.Fatal(err)
	}
	if c.DrainTimeout != 45*time.Second || !c.Overload.EmitOCI || c.GTPU.PathMTU != 1400 || !c.GTPU.PreserveDSCP {
		t.Fatalf("parsed: %+v", c)
	}
	for name, bad := range map[string]string{
		"drain":       "drain_timeout: -1s",
		"util":        "overload: {session_utilization_pct: 101}",
		"mtu low":     "gtpu: {path_mtu: 100}",
		"mtu high":    "gtpu: {path_mtu: 70000}",
		"policy":      "gtpu: {oversize_policy: maybe}",
		"icmp no mtu": "gtpu: {icmp_errors: true}",
		"down_for":    "failover: {down_for: -1s}",
	} {
		if _, err := parseCarrier(t, "routes: [{imsi_prefix: '00101', backend: a}]\n"+bad+"\n"); err == nil {
			t.Errorf("%s accepted", name)
		}
	}
}

func TestCompiledBackendIndex(t *testing.T) {
	c, err := parseCarrier(t, `
routes:
  - {imsi_prefix: "00101", backends: [{name: a}, {name: b, priority: 1}]}
  - {imsi_prefix: "99999", backend: c}
`)
	if err != nil {
		t.Fatal(err)
	}
	cc := Compile(c)
	if n, ok := cc.BackendName(netip.MustParseAddrPort("192.0.2.30:2123")); !ok || n != "c" {
		t.Fatal("BackendName for a single-backend route")
	}
	if _, ok := cc.PoolBackend(netip.MustParseAddr("192.0.2.30")); ok {
		t.Fatal("single-backend routes are not Echo-monitored pool members")
	}
	if n, ok := cc.PoolBackend(netip.MustParseAddr("192.0.2.20")); !ok || n != "b" {
		t.Fatal("PoolBackend")
	}
	if len(cc.PoolEndpoints()) != 2 {
		t.Fatalf("pool endpoints = %v", cc.PoolEndpoints())
	}
}
