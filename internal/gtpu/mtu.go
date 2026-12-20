package gtpu

import (
	"net/netip"
	"time"
)

// checkSize applies the path MTU policy to a G-PDU about to be forwarded
// through e. It returns false when the packet must not be forwarded.
func (r *Relay) checkSize(p *Policy, b []byte, h header, e *entry, src netip.AddrPort, innerOff int, inner []byte) bool {
	v, maxInner := checkMTU(p, e.Dst.Addr, h.end, innerOff, inner)
	switch v {
	case mtuOK:
		return true
	case mtuFragment:
		r.Stats.OversizeFragmented.Add(1)
		return true
	}
	r.Stats.DropMTU.Add(1)
	if p.ICMPErrors && v == mtuDropNoFrag {
		r.icmpError(e, inner, maxInner)
	}
	return false
}

// icmpError returns Fragmentation Needed / Packet Too Big to the sender of
// inner through its own tunnel, within the Error Indication rate budget.
func (r *Relay) icmpError(e *entry, inner []byte, maxInner int) {
	if !e.Reverse.Valid() {
		return
	}
	sec := time.Now().Unix()
	if w := r.icmpWindow.Load(); w != sec && r.icmpWindow.CompareAndSwap(w, sec) {
		r.icmpCount.Store(0)
	}
	if r.icmpCount.Add(1) > r.maxErrors {
		r.Stats.DropRateLimited.Add(1)
		return
	}
	bp := r.pool.Get().(*[]byte)
	defer r.pool.Put(bp)
	n, v6, ok := buildICMPError(*bp, e.Reverse.TEID, inner, maxInner)
	if !ok {
		return
	}
	if r.send((*bp)[:n], netip.AddrPortFrom(e.Reverse.Addr, r.port)) {
		r.Stats.ICMPSent.Add(1)
		if v6 {
			r.opt.Metrics.ICMPError("ipv6")
		} else {
			r.opt.Metrics.ICMPError("ipv4")
		}
	}
}
