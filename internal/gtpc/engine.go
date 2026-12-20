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

	"github.com/Swift-Mobile-Solutions-Dev/gtp-proxy/internal/backend"
	"github.com/Swift-Mobile-Solutions-Dev/gtp-proxy/internal/config"
	"github.com/Swift-Mobile-Solutions-Dev/gtp-proxy/internal/guard"
	"github.com/Swift-Mobile-Solutions-Dev/gtp-proxy/internal/metrics"
	"github.com/Swift-Mobile-Solutions-Dev/gtp-proxy/internal/recovery"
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
	// Metrics receives counters and latencies (optional).
	Metrics *metrics.Metrics
	// EchoInterval is the default Echo period for peers without their own
	// echo_interval; default recovery.DefaultInterval.
	EchoInterval time.Duration
	// Recovery is the restart counter advertised in Echo messages; default
	// derived from the start time so a restarted proxy changes it.
	Recovery *uint8
	// ExtraConns are additional bound sockets (multi-IP / dual-stack); conn
	// passed to New is the primary one.
	ExtraConns []*net.UDPConn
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
	Purged      atomic.Uint64 // sessions removed after a peer restart
}

// Engine is the Simple Mode GTPv2-C relay.
type Engine struct {
	socks     []sock // bound GTPv2-C sockets (several for multi-IP / dual-stack)
	replyConn atomic.Pointer[net.UDPConn]
	hmu       sync.Mutex // serialises handle across sockets
	health    *backend.Health
	draining  atomic.Bool
	ovl       overload
	cfg       func() *config.CompiledConfig
	log       *slog.Logger
	t3        time.Duration
	n3        int
	txns      *txnTable
	sess      *session.Table
	Stats     Stats

	sessSweep time.Duration
	localSeq  atomic.Uint32 // origin ids of proxy-originated transactions

	m       *metrics.Metrics
	lim     *guard.Limiter
	rec     *recovery.Tracker
	echoIv  time.Duration
	ownRC   uint8
	echoSeq atomic.Uint32
}

// New creates an Engine on an already bound UDP socket.
func New(conn *net.UDPConn, o Options) (*Engine, error) {
	if conn == nil || o.Config == nil {
		return nil, errors.New("gtpc: conn and config are required")
	}
	e := &Engine{cfg: o.Config, log: o.Log, t3: o.T3, n3: o.N3, health: backend.NewHealth()}
	e.socks = append(e.socks, newSock(conn))
	for _, c := range o.ExtraConns {
		if c != nil {
			e.socks = append(e.socks, newSock(c))
		}
	}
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
	e.m, e.lim, e.rec = o.Metrics, guard.NewLimiter(), recovery.New(0)
	e.echoIv = o.EchoInterval
	if e.echoIv <= 0 {
		e.echoIv = recovery.DefaultInterval
	}
	e.ownRC = uint8(time.Now().Unix())
	if o.Recovery != nil {
		e.ownRC = *o.Recovery
	}
	e.sessSweep = o.SessionSweepInterval
	if e.sessSweep <= 0 {
		e.sessSweep = DefaultSessionSweep
	}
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
		for _, s := range e.socks {
			_ = s.conn.Close()
		}
	}()
	go e.janitor(ctx)
	go e.echoLoop(ctx)

	var wg sync.WaitGroup
	for _, s := range e.socks[1:] {
		wg.Add(1)
		go func() { defer wg.Done(); e.readLoop(ctx, s) }()
	}
	e.readLoop(ctx, e.socks[0])
	wg.Wait()
	return nil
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
	rs, expired, failover := e.txns.sweep(now, e.t3, e.n3, hold)
	for _, r := range rs {
		e.Stats.Retransmits.Add(1)
		e.send(r.data, r.to)
	}
	for _, x := range failover {
		e.failoverCreate(x, failoverTimeout, now)
	}
	for _, x := range expired {
		e.Stats.Expired.Add(1)
		if x.backend != "" {
			e.health.MarkDown(x.backend, e.downFor(e.cfg()), now)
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
	if err := e.trySend(b, to); err != nil {
		e.log.Warn("gtp-c write failed", "to", to, "error", err)
	}
}

// trySend is send returning the write error (used to fail over).
func (e *Engine) trySend(b []byte, to netip.AddrPort) error {
	_, err := e.connFor(to.Addr()).WriteToUDPAddrPort(b, to)
	return err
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
