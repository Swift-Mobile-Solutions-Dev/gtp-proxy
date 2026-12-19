package gtpc

import (
	"context"
	"net/netip"
	"time"

	"github.com/Swift-Mobile-Solutions-Dev/gtp-proxy/internal/config"
	"github.com/Swift-Mobile-Solutions-Dev/gtp-proxy/internal/path"
	"github.com/wmnsk/go-gtp/gtpv2/ie"
)

const (
	protoC = "gtpc"
	// targetRefresh bounds how often session peers are enumerated.
	targetRefresh = 10 * time.Second
	// DefaultPathTick is how often path timers are evaluated.
	DefaultPathTick = time.Second
)

func (e *Engine) initPaths(o Options) {
	e.recovery = o.Recovery
	e.paths = path.New(path.Options{
		Proto:     protoC,
		SeqMask:   0xFFFFFF,
		Timeout:   o.EchoTimeout,
		MaxMissed: o.EchoMaxMissed,
		Log:       e.log,
		Targets:   e.pathTargets,
		Send: func(to netip.AddrPort, seq uint32) {
			b, err := build(msgEchoRequest, false, 0, seq, []*ie.IE{ie.NewRecovery(e.recovery)})
			if err == nil {
				e.send(b, to)
			}
		},
		OnRTT: func(_ netip.AddrPort, rtt time.Duration) { e.m.EchoRTT(protoC, rtt) },
		OnState: func(p netip.AddrPort, up bool) {
			if l := peerLabel(e.cfg(), p.Addr()); l != labelUnknown {
				e.m.PeerUp(protoC, l, up)
			}
		},
		OnRestart: e.onRestart,
	})
}

// runPaths drives Echo probing until ctx is cancelled.
func (e *Engine) runPaths(ctx context.Context) {
	e.paths.Run(ctx, e.pathTick)
}

// Paths exposes the GTPv2-C path monitor (liveness queries).
func (e *Engine) Paths() *path.Monitor { return e.paths }

// pathTargets lists peers to probe: every configured backend plus the SGW and
// PGW addresses of active sessions. Session peers are enumerated at most
// every targetRefresh.
func (e *Engine) pathTargets() []path.Target {
	cfg := e.cfg()
	if cfg == nil {
		return nil
	}
	now := time.Now()
	e.tmu.Lock()
	if now.Sub(e.tAt) >= targetRefresh {
		control, _ := e.sess.Peers()
		e.tAddrs, e.tAt = control, now
	}
	extra := e.tAddrs
	e.tmu.Unlock()

	seen := make(map[netip.AddrPort]bool, len(cfg.Config.Backends)+len(extra))
	var out []path.Target
	add := func(a netip.AddrPort) {
		a = normalize(a)
		if !a.IsValid() || seen[a] {
			return
		}
		seen[a] = true
		out = append(out, path.Target{Addr: a, Interval: echoInterval(cfg, a.Addr())})
	}
	for i := range cfg.Config.Backends {
		if ap, err := netip.ParseAddrPort(cfg.Config.Backends[i].Control); err == nil {
			add(ap)
		}
	}
	for _, a := range extra {
		add(a)
	}
	return out
}

// echoInterval resolves the probe interval of addr: the peer's echo_interval,
// else security.echo_interval.
func echoInterval(cfg *config.CompiledConfig, a netip.Addr) time.Duration {
	if p, ok := cfg.PeerFor(a); ok && p.EchoInterval > 0 {
		return p.EchoInterval
	}
	return cfg.Config.Security.EchoInterval
}

// onRestart handles a changed Recovery counter: the peer lost its state, so
// every session using it is purged and the surviving side is told to release.
func (e *Engine) onRestart(ip netip.Addr, old, cur uint8) { e.restart(protoC, ip, old, cur) }

// RestartGTPU is the GTP-U path monitor's restart callback: a peer whose
// user plane restarted lost its tunnels, so its sessions are purged too.
func (e *Engine) RestartGTPU(ip netip.Addr, old, cur uint8) { e.restart("gtpu", ip, old, cur) }

func (e *Engine) restart(proto string, ip netip.Addr, old, cur uint8) {
	now := time.Now()
	label := peerLabel(e.cfg(), ip)
	e.m.PeerRestart(proto, label)
	views := e.sess.PurgePeer(ip)
	e.m.SessionsRemoved("peer_restart", len(views))
	e.Stats.PeerRestarts.Add(1)
	e.Stats.Purged.Add(uint64(len(views)))
	e.log.Warn("peer restarted; sessions purged",
		"proto", proto, "peer", label, "addr", ip, "old_recovery", old, "new_recovery", cur, "sessions", len(views))
	for _, v := range views {
		e.teardownExcept(v, ip, now)
	}
}

// recoveryOf returns the top-level Recovery IE value, if present.
func recoveryOf(ies []*ie.IE) (uint8, bool) {
	if r := findIE(ies, ie.Recovery); r != nil && len(r.Payload) > 0 {
		return r.Payload[0], true
	}
	return 0, false
}
