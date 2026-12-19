package gtpu

import (
	"context"
	"encoding/binary"
	"net/netip"
	"time"

	"github.com/Swift-Mobile-Solutions-Dev/gtp-proxy/internal/metrics"
)

// peerPruneInterval is how often peers without forwarding rules are dropped
// from the Echo tracker.
const peerPruneInterval = time.Minute

// observe feeds the Recovery IE of a received Echo message into the tracker
// and reports a restart to OnPeerRestart. Untracked peers are ignored.
//
// Echo Responses count only if they answer an outstanding Echo Request of the
// proxy (matching source and sequence number); unsolicited ones are ignored.
// Residual risk: a spoofed Echo Request from a tracked peer's address with a
// new Recovery is indistinguishable from a real restart without network-level
// authentication.
func (r *Relay) observe(b []byte, h header, src netip.AddrPort) {
	rc, ok := parseRecovery(b, h)
	if !ok {
		return
	}
	var restarted bool
	if h.typ == MsgEchoResponse {
		if b[0]&flagSeq == 0 || len(b) < 10 {
			return
		}
		seq := uint32(binary.BigEndian.Uint16(b[8:10]))
		restarted = r.rec.ObserveResponse(src, seq, rc)
	} else {
		restarted = r.rec.Observe(src.Addr(), rc)
	}
	if !restarted {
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
		seq := uint16(r.seq.Add(1))
		r.rec.Expect(to.Addr(), uint32(seq))
		n := buildEchoRequest(out[:], seq, r.opt.Recovery)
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
