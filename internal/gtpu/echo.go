package gtpu

import (
	"context"
	"net/netip"
	"time"

	"github.com/Swift-Mobile-Solutions-Dev/gtp-proxy/internal/metrics"
)

// peerPruneInterval is how often peers without forwarding rules are dropped
// from the Echo tracker.
const peerPruneInterval = time.Minute

// observe feeds the Recovery IE of a received Echo message into the tracker
// and reports a restart to OnPeerRestart. Untracked peers are ignored.
func (r *Relay) observe(b []byte, h header, src netip.AddrPort) {
	rc, ok := parseRecovery(b, h)
	if !ok || !r.rec.Observe(src.Addr(), rc) {
		return
	}
	r.log.Warn("gtp-u peer restart detected", "addr", src.Addr())
	if r.opt.OnPeerRestart != nil {
		r.opt.OnPeerRestart(src.Addr().Unmap())
	}
}

func (r *Relay) echoInterval(a netip.Addr) time.Duration {
	if f := r.opt.EchoIntervalFor; f != nil {
		if d := f(a); d > 0 {
			return d
		}
	}
	return r.echoIv
}

// echoLoop sends Echo Requests to every peer with forwarding rules and prunes
// peers that no rule points at any more.
func (r *Relay) echoLoop(ctx context.Context) {
	tk := time.NewTicker(max(5*time.Millisecond, min(r.echoIv/4, time.Second)))
	defer tk.Stop()
	pk := time.NewTicker(peerPruneInterval)
	defer pk.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case now := <-tk.C:
			r.echoTick(now)
		case <-pk.C:
			dst := r.rules.dstAddrs()
			r.rec.Retain(func(a netip.Addr) bool { _, ok := dst[a]; return ok })
		}
	}
}

func (r *Relay) echoTick(now time.Time) {
	send, down := r.rec.Tick(now, r.echoInterval, 0)
	for _, to := range send {
		var out [14]byte
		n := buildEchoRequest(out[:], uint16(r.seq.Add(1)), r.opt.Recovery)
		if r.send(out[:n], to) {
			r.Stats.EchoSent.Add(1)
			r.opt.Metrics.EchoSent(metrics.PlaneUser)
		}
	}
	for _, a := range down {
		r.opt.Metrics.EchoTimeout(metrics.PlaneUser)
		r.log.Warn("gtp-u peer not answering echo", "addr", a)
	}
}
