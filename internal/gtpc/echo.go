package gtpc

import (
	"context"
	"net/netip"
	"time"

	"github.com/Swift-Mobile-Solutions-Dev/gtp-proxy/internal/config"
	"github.com/Swift-Mobile-Solutions-Dev/gtp-proxy/internal/metrics"
	"github.com/Swift-Mobile-Solutions-Dev/gtp-proxy/internal/session"
	"github.com/wmnsk/go-gtp/gtpv2/ie"
)

// peerPruneInterval is how often the Echo tracker forgets peers that no
// session refers to any more.
const peerPruneInterval = time.Minute

// peerName returns the configured peer owning addr, or metrics.UnknownPeer.
func (e *Engine) peerName(addr netip.Addr) string {
	if c := e.cfg(); c != nil {
		if p, ok := c.PeerFor(addr); ok {
			return p.Name
		}
	}
	return metrics.UnknownPeer
}

// echoInterval is the Echo period for addr: the matching peer's
// echo_interval, else the engine default.
func (e *Engine) echoInterval(c *config.CompiledConfig, addr netip.Addr) time.Duration {
	if c != nil {
		if p, ok := c.PeerFor(addr); ok && p.EchoInterval > 0 {
			return p.EchoInterval
		}
	}
	return e.echoIv
}

// recoveryOf returns the restart counter carried in ies.
func recoveryOf(ies []*ie.IE) (uint8, bool) {
	if i := findIE(ies, ie.Recovery); i != nil && len(i.Payload) > 0 {
		return i.Payload[0], true
	}
	return 0, false
}

// observeRecovery feeds a Recovery IE received from src into the tracker and
// purges the peer's sessions when it shows a restart.
func (e *Engine) observeRecovery(ies []*ie.IE, src netip.AddrPort, now time.Time) {
	if rc, ok := recoveryOf(ies); ok && e.rec.Observe(src.Addr(), rc) {
		e.peerRestarted(src.Addr(), now)
	}
}

// observeEchoResponse treats an Echo Response as a Recovery observation only
// when it answers an outstanding Echo Request from the proxy.
func (e *Engine) observeEchoResponse(ies []*ie.IE, seq uint32, src netip.AddrPort, now time.Time) {
	if _, ok := recoveryOf(ies); ok {
		e.m.PeerUp(e.peerName(src.Addr()), true)
		e.echoUp(e.cfg(), src.Addr())
	}
	if rc, ok := recoveryOf(ies); ok && e.rec.ObserveResponse(src, seq, rc) {
		e.peerRestarted(src.Addr(), now)
	}
}

// peerRestarted removes every session of a restarted peer and tells the
// surviving side to release its half (TS 23.007 §16.1: a restarted node has
// lost all PDN connections).
func (e *Engine) peerRestarted(addr netip.Addr, now time.Time) {
	purged := e.sess.RemoveByPeer(addr)
	peer := e.peerName(addr)
	e.m.PeerRestart(metrics.PlaneControl, peer, len(purged))
	e.log.Warn("peer restart detected", "plane", metrics.PlaneControl, "peer", peer, "addr", addr, "sessions_purged", len(purged))
	e.releasePurged(purged, now)
}

// PurgePeer handles a restart detected by another component (the GTP-U
// relay) for the peer at addr.
func (e *Engine) PurgePeer(addr netip.Addr, plane string) {
	now := time.Now()
	purged := e.sess.RemoveByPeer(addr)
	peer := e.peerName(addr)
	e.m.PeerRestart(plane, peer, len(purged))
	e.log.Warn("peer restart detected", "plane", plane, "peer", peer, "addr", addr, "sessions_purged", len(purged))
	e.releasePurged(purged, now)
}

func (e *Engine) releasePurged(purged []session.Purged, now time.Time) {
	for _, p := range purged {
		e.Stats.Purged.Add(1)
		for side := session.SGW; side <= session.PGW; side++ {
			if !p.Restarted[side] {
				e.release(p.View, side, now)
			}
		}
	}
}

// echoLoop sends Echo Requests on schedule and prunes stale peers.
func (e *Engine) echoLoop(ctx context.Context) {
	iv := e.echoIv / 4
	iv = max(5*time.Millisecond, min(iv, time.Second))
	tk := time.NewTicker(iv)
	defer tk.Stop()
	pk := time.NewTicker(peerPruneInterval)
	defer pk.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case now := <-tk.C:
			e.echoTick(now)
		case <-pk.C:
			addrs := e.sess.PeerAddrs()
			c := e.cfg()
			e.rec.Retain(func(a netip.Addr) bool {
				if _, ok := addrs[a]; ok {
					return true
				}
				if c != nil {
					_, ok := c.PoolBackend(a)
					return ok
				}
				return false
			})
		}
	}
}

func (e *Engine) echoTick(now time.Time) {
	c := e.cfg()
	if c != nil {
		// Backends of failover pools are monitored even without sessions.
		for _, ap := range c.PoolEndpoints() {
			e.rec.Track(ap, now)
		}
	}
	send, down := e.rec.Tick(now, func(a netip.Addr) time.Duration { return e.echoInterval(c, a) }, 0)
	for _, to := range send {
		seq := e.echoSeq.Add(1) & 0xffffff
		e.rec.Expect(to.Addr(), seq)
		if b, err := build(msgEchoRequest, false, 0, seq, []*ie.IE{ie.NewRecovery(e.ownRC)}); err == nil {
			e.send(b, to)
			e.m.EchoSent(metrics.PlaneControl)
		}
	}
	for _, a := range down {
		e.m.EchoTimeout(metrics.PlaneControl)
		e.m.PeerUp(e.peerName(a), false)
		e.echoDown(c, a, now)
		e.log.Warn("peer not answering echo", "plane", metrics.PlaneControl, "peer", e.peerName(a), "addr", a)
	}
}
