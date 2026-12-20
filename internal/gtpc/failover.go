package gtpc

import (
	"net/netip"
	"time"

	"github.com/Swift-Mobile-Solutions-Dev/gtp-proxy/internal/backend"
	"github.com/Swift-Mobile-Solutions-Dev/gtp-proxy/internal/config"
	"github.com/wmnsk/go-gtp/gtpv2/message"
)

// Failover reasons (label "reason" of gtp_backend_failovers_total).
const (
	failoverSendError = "send_error"
	failoverTimeout   = "timeout"
)

// target is one backend candidate for a Create Session Request.
type target struct {
	name string
	addr netip.AddrPort
}

// Health exposes backend health (tests, diagnostics).
func (e *Engine) Health() *backend.Health { return e.health }

// SetDraining enters or leaves draining mode: new Create Session Requests are
// refused with cause No resources while everything else keeps flowing.
func (e *Engine) SetDraining(v bool) {
	e.draining.Store(v)
	e.m.SetDraining(v)
}

// Draining reports whether the engine is draining.
func (e *Engine) Draining() bool { return e.draining.Load() }

// selectTargets orders the route's backends for a new session. rejected is
// true when the request must be refused because every usable backend is
// shedding load (OCI).
func (e *Engine) selectTargets(m config.Match, now time.Time) (ts []target, allShed bool) {
	sel := e.health.Select(m.Route, m.Pool, now)
	for _, n := range sel.Shed {
		e.m.OCIShed(n)
	}
	for _, c := range sel.Candidates {
		ap, err := netip.ParseAddrPort(c.Backend.Control)
		if err != nil {
			continue
		}
		ts = append(ts, target{name: c.Backend.Name, addr: normalize(ap)})
	}
	return ts, sel.AllShed
}

func (e *Engine) downFor(c *config.CompiledConfig) time.Duration {
	if c != nil && c.Config.Failover.DownFor > 0 {
		return c.Config.Failover.DownFor
	}
	return config.DefaultBackendDownFor
}

// failoverCreate abandons the in-flight Create Session x (its backend did not
// answer) and restarts it towards the next candidate with a freshly parsed
// copy of the original request.
func (e *Engine) failoverCreate(x *txn, reason string, now time.Time) {
	cfg := e.cfg()
	e.health.MarkDown(x.backend, e.downFor(cfg), now)
	e.m.Failover(x.backend, reason)
	e.log.Warn("create session failing over", "backend", x.backend, "reason", reason, "remaining", len(x.alts))
	e.abortCreate(x)
	g, err := message.ParseGeneric(x.raw)
	if err != nil || cfg == nil {
		return
	}
	e.startCreate(g, x.raw, x.origin.peer, cfg, x.mode, x.alts, now, true)
}

// abortCreate unregisters a Create Session attempt and releases its session.
func (e *Engine) abortCreate(x *txn) {
	e.txns.expire(x)
	if x.sess != nil {
		e.sess.Remove(x.sess)
		e.discard(x.sess, x.pending)
	}
}

// backendResponded records that the backend at src answered.
func (e *Engine) backendResponded(c *config.CompiledConfig, src netip.AddrPort) {
	if n, ok := c.BackendName(src); ok {
		e.health.MarkUp(n)
	}
}

// echoDown marks pool backends at addr down (Echo timeout) until they answer.
func (e *Engine) echoDown(c *config.CompiledConfig, addr netip.Addr, now time.Time) {
	if c == nil {
		return
	}
	if n, ok := c.PoolBackend(addr); ok {
		e.health.MarkDown(n, e.downFor(c), now)
	}
}

// echoUp marks pool backends at addr up after an Echo Response.
func (e *Engine) echoUp(c *config.CompiledConfig, addr netip.Addr) {
	if c == nil {
		return
	}
	if n, ok := c.PoolBackend(addr); ok {
		e.health.MarkUp(n)
	}
}
