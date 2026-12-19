// Package gtpc implements the GTPv2-C (UDP :2123) control-plane engine for
// Simple Mode:
//
//   - Mode 1A (simple-1a): the Create Session exchange is relayed to the
//     routed backend PGW with all F-TEIDs untouched; the rest of the session
//     (and the GTP-U) flows directly between SGW and PGW.
//   - Mode 1B (simple-1b): top-level (control-plane) F-TEIDs are rewritten to
//     the proxy's S8-C address and a proxy-owned TEID for the whole session
//     lifecycle, while Bearer Context (user-plane) F-TEIDs stay untouched.
//
// and for Full Mode (full), which additionally rewrites the S5/S8-U F-TEIDs of
// every Bearer Context (Create/Modify/Delete Session, Create/Update/Delete
// Bearer, Downlink Data Notification) to proxy-owned U-TEIDs and programs a
// session.DataplaneSync with the resulting GTP-U forwarding rules. Sessions
// live in the sharded internal/session table.
package gtpc

import (
	"context"
	"errors"
	"log/slog"
	"net"
	"net/netip"
	"sync"
	"sync/atomic"
	"time"

	"github.com/Swift-Mobile-Solutions-Dev/gtp-proxy/internal/config"
	"github.com/Swift-Mobile-Solutions-Dev/gtp-proxy/internal/metrics"
	"github.com/Swift-Mobile-Solutions-Dev/gtp-proxy/internal/path"
	"github.com/Swift-Mobile-Solutions-Dev/gtp-proxy/internal/security"
	"github.com/Swift-Mobile-Solutions-Dev/gtp-proxy/internal/session"
)

// Default GTPv2 retransmission parameters (TS 29.274 §7.6: T3-RESPONSE and
// N3-REQUESTS), used for proxy-originated retransmissions.
const (
	DefaultT3 = 3 * time.Second
	DefaultN3 = 3

	// DefaultMaxSessions applies when security.max_sessions is 0.
	DefaultMaxSessions = 100000
	// DefaultMaxTransactions caps tracked transactions, bounding memory
	// under spoofed floods.
	DefaultMaxTransactions = 200000
)

// Options configure an Engine.
type Options struct {
	// Config returns the active config snapshot (e.g. config.Manager.Current).
	Config func() *config.CompiledConfig
	Log    *slog.Logger
	T3     time.Duration // retransmission interval; default DefaultT3
	N3     int           // max retransmissions; default DefaultN3
	// MaxTransactions caps tracked transactions; default DefaultMaxTransactions.
	MaxTransactions int
	// Dataplane receives GTP-U forwarding rules in Full Mode (default: none).
	Dataplane session.DataplaneSync
	// SessionSweepInterval is how often idle/pending sessions are reclaimed;
	// default DefaultSessionSweep.
	SessionSweepInterval time.Duration
	// Metrics receives Prometheus observations (optional).
	Metrics *metrics.Metrics
	// Recovery is the restart counter advertised in Echo and other messages;
	// it must change whenever the proxy restarts (TS 29.274 §8.5).
	Recovery uint8
	// EchoTimeout and EchoMaxMissed tune path failure detection (defaults
	// 5s and 3 consecutive timeouts). PathTick is how often path timers run
	// (default DefaultPathTick).
	EchoTimeout   time.Duration
	EchoMaxMissed int
	PathTick      time.Duration
}

// DefaultSessionSweep is the default session reclaim interval.
const DefaultSessionSweep = 10 * time.Second

// Stats are monotonically increasing engine counters.
type Stats struct {
	Forwarded   atomic.Uint64
	Rejected    atomic.Uint64
	Dropped     atomic.Uint64
	Duplicates  atomic.Uint64
	Retransmits atomic.Uint64
	Expired     atomic.Uint64
	// PeerRestarts counts detected peer restarts; Purged the sessions
	// removed because of them.
	PeerRestarts atomic.Uint64
	Purged       atomic.Uint64
}

// Engine is the Simple Mode GTPv2-C relay.
type Engine struct {
	conn  *net.UDPConn
	cfg   func() *config.CompiledConfig
	log   *slog.Logger
	t3    time.Duration
	n3    int
	txns  *txnTable
	sess  *session.Table
	Stats Stats

	sessSweep time.Duration
	localSeq  atomic.Uint32 // origin ids of proxy-originated transactions

	m        *metrics.Metrics
	lim      *security.Limiter
	paths    *path.Monitor
	recovery uint8
	pathTick time.Duration

	tmu    sync.Mutex // guards the cached session peer list
	tAddrs []netip.AddrPort
	tAt    time.Time
}

// New creates an Engine on an already bound UDP socket.
func New(conn *net.UDPConn, o Options) (*Engine, error) {
	if conn == nil || o.Config == nil {
		return nil, errors.New("gtpc: conn and config are required")
	}
	e := &Engine{conn: conn, cfg: o.Config, log: o.Log, t3: o.T3, n3: o.N3}
	if e.log == nil {
		e.log = slog.Default()
	}
	if e.t3 <= 0 {
		e.t3 = DefaultT3
	}
	if e.n3 <= 0 {
		e.n3 = DefaultN3
	}
	if o.MaxTransactions <= 0 {
		o.MaxTransactions = DefaultMaxTransactions
	}
	e.txns = newTxnTable(o.MaxTransactions)
	e.sess = session.New(session.Options{Dataplane: o.Dataplane})
	e.sessSweep = o.SessionSweepInterval
	if e.sessSweep <= 0 {
		e.sessSweep = DefaultSessionSweep
	}
	e.m, e.lim, e.pathTick = o.Metrics, security.NewLimiter(), o.PathTick
	if e.pathTick <= 0 {
		e.pathTick = DefaultPathTick
	}
	e.initPaths(o)
	e.m.RegisterSessions(e.sess.Len)
	return e, nil
}

// Sessions returns the number of Mode 1B / Full sessions.
func (e *Engine) Sessions() int { return e.sess.Len() }

// SessionTable exposes the session table (lookups for the GTP-U relay).
func (e *Engine) SessionTable() *session.Table { return e.sess }

// Transactions returns the number of tracked transactions.
func (e *Engine) Transactions() int { return e.txns.size() }

// Run serves until ctx is cancelled, then closes the socket.
func (e *Engine) Run(ctx context.Context) error {
	go func() {
		<-ctx.Done()
		// Session state is lost with the process: release the peers' side.
		e.teardownAll(time.Now())
		_ = e.conn.Close()
	}()
	go e.janitor(ctx)
	go e.runPaths(ctx)

	buf := make([]byte, 65535)
	for {
		n, src, err := e.conn.ReadFromUDPAddrPort(buf)
		if err != nil {
			if ctx.Err() != nil || errors.Is(err, net.ErrClosed) {
				return nil
			}
			e.log.Warn("gtp-c read failed", "error", err)
			continue
		}
		e.handle(buf[:n], normalize(src), time.Now())
	}
}

func (e *Engine) janitor(ctx context.Context) {
	iv := e.t3 / 4
	if iv < 5*time.Millisecond {
		iv = 5 * time.Millisecond
	}
	tk := time.NewTicker(iv)
	defer tk.Stop()
	sk := time.NewTicker(e.sessSweep)
	defer sk.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case now := <-tk.C:
			e.sweep(now)
		case now := <-sk.C:
			e.sweepSessions(now)
		}
	}
}

// sweep runs the transaction timers once.
func (e *Engine) sweep(now time.Time) {
	hold := e.t3*time.Duration(e.n3) + e.t3
	rs, expired := e.txns.sweep(now, e.t3, e.n3, hold)
	for _, r := range rs {
		e.Stats.Retransmits.Add(1)
		e.send(r.data, r.to)
	}
	for _, x := range expired {
		e.Stats.Expired.Add(1)
		if x.msgType == msgCreateSessionRequest && !x.internal {
			e.m.ObserveCSR(now.Sub(x.started), "timeout")
		}
		// A lost Create or Delete must not leave a session behind.
		if x.sess != nil && (x.creating || x.msgType == msgDeleteSessionReq) {
			e.sess.Remove(x.sess)
		}
		if x.sess != nil {
			e.discard(x.sess, x.pending)
		}
		e.log.Debug("gtp-c transaction expired", "peer", x.out.peer, "type", x.msgType)
	}
}

func (e *Engine) send(b []byte, to netip.AddrPort) {
	if _, err := e.conn.WriteToUDPAddrPort(b, to); err != nil {
		e.log.Warn("gtp-c write failed", "to", to, "error", err)
	}
}

// normalize unmaps v4-in-v6 so addresses compare equal regardless of socket family.
func normalize(a netip.AddrPort) netip.AddrPort {
	return netip.AddrPortFrom(a.Addr().Unmap(), a.Port())
}

// sessionLimit reads security.max_sessions from the live snapshot, applying
// DefaultMaxSessions when it is 0 so the table is never unbounded.
func sessionLimit(c *config.CompiledConfig) int {
	if n := c.Config.Security.MaxSessions; n > 0 {
		return n
	}
	return DefaultMaxSessions
}

// advertiseU returns the address written into rewritten user-plane F-TEIDs:
// listeners.gtp-u-advertise, else a specific gtp-u bind address, else the
// C-plane advertise address (a single external proxy IP).
func (e *Engine) advertiseU(c *config.CompiledConfig) (netip.Addr, bool) {
	if s := c.Config.Listeners.GTPUAdvertise; s != "" {
		if a, err := netip.ParseAddr(s); err == nil {
			return a.Unmap(), true
		}
	}
	if host, _, err := net.SplitHostPort(c.Config.Listeners.GTPU); err == nil {
		if a, err := netip.ParseAddr(host); err == nil && !a.IsUnspecified() {
			return a.Unmap(), true
		}
	}
	return e.advertise(c)
}

// advertise returns the address written into rewritten F-TEIDs.
func (e *Engine) advertise(c *config.CompiledConfig) (netip.Addr, bool) {
	if s := c.Config.Listeners.GTPCAdvertise; s != "" {
		if a, err := netip.ParseAddr(s); err == nil {
			return a.Unmap(), true
		}
	}
	if ap, ok := e.conn.LocalAddr().(*net.UDPAddr); ok {
		if a, ok := netip.AddrFromSlice(ap.IP); ok && !a.IsUnspecified() {
			return a.Unmap(), true
		}
	}
	return netip.Addr{}, false
}
