package main

import (
	"net/netip"
	"sync"
	"time"

	"github.com/Swift-Mobile-Solutions-Dev/gtp-proxy/internal/config"
	"github.com/Swift-Mobile-Solutions-Dev/gtp-proxy/internal/gtpu"
	"github.com/Swift-Mobile-Solutions-Dev/gtp-proxy/internal/path"
	"github.com/Swift-Mobile-Solutions-Dev/gtp-proxy/internal/session"
)

// gtpuAdmit is the GTP-U peer allowlist (GSMA FS.20): when enforcement is on,
// only configured peers and backends may send user-plane traffic.
func gtpuAdmit(cur func() *config.CompiledConfig) func(netip.Addr) bool {
	return func(a netip.Addr) bool {
		c := cur()
		return c == nil || !c.Config.Security.EnforcePeerAllowlist || c.Trusted(a)
	}
}

// gtpuTargets lists the user-plane peers to probe: backend user-plane
// addresses plus the bearer endpoints of active sessions (cached, since
// enumerating sessions is not free).
type gtpuTargets struct {
	cur  func() *config.CompiledConfig
	tbl  func() *session.Table
	mu   sync.Mutex
	at   time.Time
	user []netip.Addr
}

const gtpuTargetRefresh = 10 * time.Second

func (g *gtpuTargets) list() []path.Target {
	c := g.cur()
	if c == nil {
		return nil
	}
	g.mu.Lock()
	if now := time.Now(); now.Sub(g.at) >= gtpuTargetRefresh {
		if t := g.tbl(); t != nil {
			_, g.user = t.Peers()
		}
		g.at = now
	}
	extra := g.user
	g.mu.Unlock()

	seen := map[netip.Addr]bool{}
	var out []path.Target
	add := func(a netip.Addr) {
		a = a.Unmap()
		if !a.IsValid() || seen[a] {
			return
		}
		seen[a] = true
		iv := c.Config.Security.EchoInterval
		if p, ok := c.PeerFor(a); ok && p.EchoInterval > 0 {
			iv = p.EchoInterval
		}
		out = append(out, path.Target{Addr: netip.AddrPortFrom(a, gtpu.DefaultPort), Interval: iv})
	}
	for i := range c.Config.Backends {
		if a, err := netip.ParseAddr(c.Config.Backends[i].UserPlane); err == nil {
			add(a)
		}
	}
	for _, a := range extra {
		add(a)
	}
	return out
}
