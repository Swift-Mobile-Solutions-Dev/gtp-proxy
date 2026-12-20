package gtpc

import (
	"net/netip"
	"sync"
	"sync/atomic"
	"time"

	"github.com/Swift-Mobile-Solutions-Dev/gtp-proxy/internal/config"
	"github.com/Swift-Mobile-Solutions-Dev/gtp-proxy/internal/metrics"
	"github.com/wmnsk/go-gtp/gtpv2/ie"
)

// overload tracks the proxy's own overload (session-table utilisation and
// rate-limit pressure) for OCI emission.
type overload struct {
	mu       sync.Mutex
	sec      int64 // unix second of cur
	cur, prv int   // rate-limited requests in the current / previous second

	lastMetric atomic.Uint32
	seq        atomic.Uint32
}

// noteRateLimited records a request dropped by the per-peer limiter.
func (o *overload) noteRateLimited(now time.Time) {
	o.mu.Lock()
	o.roll(now.Unix())
	o.cur++
	o.mu.Unlock()
}

func (o *overload) roll(sec int64) {
	switch {
	case sec == o.sec:
	case sec == o.sec+1:
		o.prv, o.cur, o.sec = o.cur, 0, sec
	default:
		o.prv, o.cur, o.sec = 0, 0, sec
	}
}

func (o *overload) rateLimited(now time.Time) int {
	o.mu.Lock()
	defer o.mu.Unlock()
	o.roll(now.Unix())
	return max(o.cur, o.prv)
}

// localReduction computes the overload reduction metric (0 = not overloaded)
// from session-table utilisation and rate-limit pressure.
func (e *Engine) localReduction(c *config.CompiledConfig, now time.Time) uint8 {
	cfg := c.Config.Overload
	if !cfg.EmitOCI {
		return 0
	}
	var red int
	limit := sessionLimit(c)
	if util := e.sess.Len() * 100 / limit; util >= cfg.SessionUtilizationPct {
		span := 100 - cfg.SessionUtilizationPct
		if span == 0 {
			red = 100
		} else {
			red = max(1, (util-cfg.SessionUtilizationPct)*100/span)
		}
	}
	if e.ovl.rateLimited(now) >= cfg.RateLimitDropsPerSec {
		red = max(red, cfg.RateLimitReductionPct)
	}
	return uint8(min(red, 100))
}

// localOCI returns the OCI IE to attach to Create Session responses, or nil
// when the proxy is not overloaded or OCI emission is disabled. The sequence
// number advances whenever the advertised metric changes.
func (e *Engine) localOCI(c *config.CompiledConfig, now time.Time) *ie.IE {
	red := e.localReduction(c, now)
	e.m.SetLocalOCI(red)
	if prev := uint8(e.ovl.lastMetric.Swap(uint32(red))); prev != red {
		e.ovl.seq.Add(1)
	}
	if red == 0 {
		return nil
	}
	e.m.OCISent()
	return newOCI(e.ovl.seq.Load(), red, c.Config.Overload.PeriodOfValidity)
}

// observeOCI applies an OCI received from a backend to its health record. The
// IE is always removed from the relayed message: the SGW must not throttle the
// proxy on behalf of a backend the proxy can route around.
func (e *Engine) observeOCI(c *config.CompiledConfig, ies []*ie.IE, src netip.AddrPort, now time.Time) []*ie.IE {
	ies, oci := stripOCI(ies)
	if oci == nil || c.Config.Overload.IgnoreBackendOCI {
		return ies
	}
	name, ok := c.BackendName(src)
	if !ok {
		return ies
	}
	if seq, red, validity, ok := parseOCI(oci); ok {
		e.health.ObserveOCI(name, seq, red, validity, now)
	}
	return ies
}

// BackendStates snapshots backend health for metrics.
func (e *Engine) BackendStates() []metrics.BackendState {
	c := e.cfg()
	if c == nil {
		return nil
	}
	names := make([]string, 0, len(c.Config.Backends))
	for _, b := range c.Config.Backends {
		names = append(names, b.Name)
	}
	return e.health.States(names, time.Now())
}
