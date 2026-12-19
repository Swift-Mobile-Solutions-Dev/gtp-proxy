// Package path implements GTP path management shared by the GTPv2-C and
// GTPv1-U planes (3GPP TS 29.274 §7.1, TS 29.281 §7.2): periodic Echo
// Request probing, round-trip measurement, peer liveness, and Recovery
// restart-counter tracking so a peer restart is detected exactly once.
package path

import (
	"context"
	"log/slog"
	"net/netip"
	"sync"
	"time"
)

// Defaults.
const (
	DefaultInterval = 60 * time.Second
	DefaultTimeout  = 5 * time.Second
	DefaultMaxMiss  = 3
	// MaxPeers bounds tracked peers so spoofed sources cannot grow the table.
	MaxPeers = 4096
)

// Options configure a Monitor.
type Options struct {
	// Proto labels logs and metrics ("gtpc" or "gtpu").
	Proto string
	// SeqMask limits sequence numbers to the protocol's width
	// (0xFFFFFF for GTPv2-C, 0xFFFF for GTPv1-U).
	SeqMask uint32
	// Send transmits one Echo Request with the given sequence number.
	Send func(to netip.AddrPort, seq uint32)
	// Targets returns the peers to probe and their echo interval (0 selects
	// DefaultInterval; negative disables probing of that peer).
	Targets func() []Target
	// Timeout is how long to wait for an Echo Response (default DefaultTimeout).
	Timeout time.Duration
	// MaxMissed consecutive timeouts mark a peer down (default DefaultMaxMiss).
	MaxMissed int
	// OnRestart fires when a peer's Recovery value changed (restart).
	OnRestart func(peer netip.Addr, old, cur uint8)
	// OnState fires when liveness flips; OnRTT after every answered echo.
	OnState func(peer netip.AddrPort, up bool)
	OnRTT   func(peer netip.AddrPort, rtt time.Duration)
	Log     *slog.Logger
}

// Target is a peer to probe.
type Target struct {
	Addr     netip.AddrPort
	Interval time.Duration
}

type peerState struct {
	addr         netip.AddrPort
	recovery     uint8
	haveRec      bool
	up           bool
	missed       int
	seq          uint32 // outstanding echo, valid if waiting
	waiting      bool
	sentAt       time.Time
	nextProbe    time.Time
	lastTargeted time.Time
}

// Monitor tracks peers. All methods are safe for concurrent use.
type Monitor struct {
	o     Options
	mu    sync.Mutex
	peers map[netip.AddrPort]*peerState
	seq   uint32
}

// New creates a Monitor.
func New(o Options) *Monitor {
	if o.Timeout <= 0 {
		o.Timeout = DefaultTimeout
	}
	if o.MaxMissed <= 0 {
		o.MaxMissed = DefaultMaxMiss
	}
	if o.SeqMask == 0 {
		o.SeqMask = 0xFFFFFF
	}
	if o.Log == nil {
		o.Log = slog.Default()
	}
	return &Monitor{o: o, peers: make(map[netip.AddrPort]*peerState)}
}

// Run ticks every tick interval until ctx is cancelled.
func (m *Monitor) Run(ctx context.Context, tick time.Duration) {
	if tick <= 0 {
		tick = time.Second
	}
	tk := time.NewTicker(tick)
	defer tk.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case now := <-tk.C:
			m.Tick(now)
		}
	}
}

type probe struct {
	to  netip.AddrPort
	seq uint32
}

// Tick expires outstanding echoes and sends the probes that are due.
func (m *Monitor) Tick(now time.Time) {
	var targets []Target
	if m.o.Targets != nil {
		targets = m.o.Targets()
	}
	var sends []probe
	var flips []netip.AddrPort

	m.mu.Lock()
	for _, t := range targets {
		if t.Interval < 0 {
			continue
		}
		st := m.peers[t.Addr]
		if st == nil {
			if len(m.peers) >= MaxPeers {
				continue
			}
			st = &peerState{addr: t.Addr, up: true}
			m.peers[t.Addr] = st
		}
		st.lastTargeted = now
		iv := t.Interval
		if iv == 0 {
			iv = DefaultInterval
		}
		if st.waiting || now.Before(st.nextProbe) {
			continue
		}
		m.seq = (m.seq + 1) & m.o.SeqMask
		st.seq, st.waiting, st.sentAt = m.seq, true, now
		st.nextProbe = now.Add(iv)
		sends = append(sends, probe{t.Addr, m.seq})
	}
	for addr, st := range m.peers {
		if st.waiting && now.Sub(st.sentAt) >= m.o.Timeout {
			st.waiting = false
			st.missed++
			if st.up && st.missed >= m.o.MaxMissed {
				st.up = false
				flips = append(flips, addr)
			}
			// Retry sooner than the full interval while the path looks bad.
			st.nextProbe = now.Add(m.o.Timeout)
		}
		// Forget peers that are no longer targeted (e.g. sessions gone).
		if now.Sub(st.lastTargeted) > 2*DefaultInterval && !st.waiting {
			delete(m.peers, addr)
		}
	}
	m.mu.Unlock()

	for _, p := range sends {
		m.o.Send(p.to, p.seq)
	}
	for _, a := range flips {
		m.o.Log.Warn("gtp path down", "proto", m.o.Proto, "peer", a)
		if m.o.OnState != nil {
			m.o.OnState(a, false)
		}
	}
}

// Response records an Echo Response. rec/hasRec carry the Recovery IE.
// Responses that do not match an outstanding probe are ignored.
func (m *Monitor) Response(from netip.AddrPort, seq uint32, rec uint8, hasRec bool, now time.Time) {
	m.mu.Lock()
	st := m.peers[from]
	if st == nil || !st.waiting || st.seq != seq&m.o.SeqMask {
		m.mu.Unlock()
		return
	}
	rtt := now.Sub(st.sentAt)
	st.waiting, st.missed = false, 0
	recovered := !st.up
	st.up = true
	m.mu.Unlock()

	if m.o.OnRTT != nil {
		m.o.OnRTT(from, rtt)
	}
	if recovered {
		m.o.Log.Info("gtp path up", "proto", m.o.Proto, "peer", from)
		if m.o.OnState != nil {
			m.o.OnState(from, true)
		}
	}
	if hasRec {
		m.ObserveRecovery(from, rec)
	}
}

// ObserveRecovery records a Recovery value seen from peer (in an Echo
// Response or any message carrying the IE) and reports a restart when it
// differs from the previously seen one.
func (m *Monitor) ObserveRecovery(from netip.AddrPort, rec uint8) {
	m.mu.Lock()
	st := m.peers[from]
	if st == nil {
		if len(m.peers) >= MaxPeers {
			m.mu.Unlock()
			return
		}
		st = &peerState{addr: from, up: true, lastTargeted: time.Now()}
		m.peers[from] = st
	}
	old, had := st.recovery, st.haveRec
	st.recovery, st.haveRec = rec, true
	m.mu.Unlock()

	if had && old != rec {
		m.o.Log.Warn("gtp peer restart detected", "proto", m.o.Proto, "peer", from.Addr(), "old", old, "new", rec)
		if m.o.OnRestart != nil {
			m.o.OnRestart(from.Addr(), old, rec)
		}
	}
}

// Up reports whether peer is considered alive (unknown peers are up).
func (m *Monitor) Up(peer netip.AddrPort) bool {
	m.mu.Lock()
	defer m.mu.Unlock()
	st := m.peers[peer]
	return st == nil || st.up
}
