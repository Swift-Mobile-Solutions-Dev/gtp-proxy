// Package recovery tracks GTP peer restart counters (Recovery IE) and drives
// the periodic Echo schedule shared by the GTPv2-C engine and the GTPv1-U
// relay (3GPP TS 29.274 §7.1.1, TS 29.281 §7.2).
package recovery

import (
	"net/netip"
	"sync"
	"time"
)

// DefaultInterval is the Echo interval used when none is configured.
const DefaultInterval = 60 * time.Second

// DefaultMaxMissed is the number of consecutive unanswered Echo Requests
// after which a peer is reported down.
const DefaultMaxMissed = 3

// DefaultMaxPeers bounds the tracker so spoofed traffic cannot grow it.
const DefaultMaxPeers = 100000

type state struct {
	to       netip.AddrPort
	rc       uint8
	known    bool
	lastSent time.Time
	awaiting bool
	missed   int
	down     bool
}

// Tracker records the last Recovery value of each peer address. It is safe
// for concurrent use.
type Tracker struct {
	mu    sync.Mutex
	peers map[netip.Addr]*state
	max   int
}

// New creates a Tracker holding at most maxPeers peers (<= 0: default).
func New(maxPeers int) *Tracker {
	if maxPeers <= 0 {
		maxPeers = DefaultMaxPeers
	}
	return &Tracker{peers: make(map[netip.Addr]*state), max: maxPeers}
}

// Track starts monitoring the peer reachable at to. Echo Requests are sent to
// that address. Tracking an existing peer only refreshes its address.
func (t *Tracker) Track(to netip.AddrPort, now time.Time) {
	a := to.Addr().Unmap()
	to = netip.AddrPortFrom(a, to.Port())
	t.mu.Lock()
	defer t.mu.Unlock()
	if s := t.peers[a]; s != nil {
		s.to = to
		return
	}
	if len(t.peers) >= t.max {
		return
	}
	t.peers[a] = &state{to: to, lastSent: now}
}

// Observe records a Recovery value received from addr (in an Echo, Create
// Session or other message) and reports whether it shows the peer restarted,
// i.e. differs from the previously seen value. Untracked peers are ignored,
// so unsolicited traffic cannot create state.
func (t *Tracker) Observe(addr netip.Addr, rc uint8) (restarted bool) {
	t.mu.Lock()
	defer t.mu.Unlock()
	s := t.peers[addr.Unmap()]
	if s == nil {
		return false
	}
	restarted = s.known && s.rc != rc
	s.rc, s.known = rc, true
	s.awaiting, s.missed, s.down = false, 0, false
	return restarted
}

// Tick returns the peers that are due an Echo Request (send) and those that
// just missed maxMissed consecutive Echos (down). interval returns the Echo
// interval of a peer; <= 0 disables Echo for it.
func (t *Tracker) Tick(now time.Time, interval func(netip.Addr) time.Duration, maxMissed int) (send []netip.AddrPort, down []netip.Addr) {
	if maxMissed <= 0 {
		maxMissed = DefaultMaxMissed
	}
	t.mu.Lock()
	defer t.mu.Unlock()
	for a, s := range t.peers {
		iv := interval(a)
		if iv <= 0 || now.Sub(s.lastSent) < iv {
			continue
		}
		if s.awaiting {
			s.missed++
			if s.missed >= maxMissed && !s.down {
				s.down = true
				down = append(down, a)
			}
		}
		s.awaiting, s.lastSent = true, now
		send = append(send, s.to)
	}
	return send, down
}

// Retain forgets every peer for which keep returns false.
func (t *Tracker) Retain(keep func(netip.Addr) bool) {
	t.mu.Lock()
	defer t.mu.Unlock()
	for a := range t.peers {
		if !keep(a) {
			delete(t.peers, a)
		}
	}
}

// Len returns the number of tracked peers.
func (t *Tracker) Len() int {
	t.mu.Lock()
	defer t.mu.Unlock()
	return len(t.peers)
}
