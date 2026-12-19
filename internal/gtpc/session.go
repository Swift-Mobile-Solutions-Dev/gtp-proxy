package gtpc

import (
	"math/rand/v2"
	"net/netip"
	"sync"
)

// session is the Mode 1B C-plane binding between an SGW and a PGW. The proxy
// owns two local TEIDs: sgwFacing (the TEID the SGW uses to reach the proxy)
// and pgwFacing (the TEID the PGW uses to reach the proxy).
type session struct {
	sgw     netip.AddrPort
	sgwTEID uint32 // peer C-TEID announced by the SGW
	pgw     netip.AddrPort
	pgwTEID uint32 // peer C-TEID announced by the PGW (0 until the response)

	sgwFacing uint32
	pgwFacing uint32
}

// sessionTable maps proxy-owned TEIDs to sessions. A pending session (Create
// Session Request in flight) is reachable only through pgwFacing.
type sessionTable struct {
	mu   sync.Mutex
	byID map[uint32]*session
	n    int // number of sessions (not TEID entries)
}

func newSessionTable() *sessionTable {
	return &sessionTable{byID: make(map[uint32]*session)}
}

// allocTEIDLocked returns an unused non-zero TEID.
func (t *sessionTable) allocTEIDLocked() uint32 {
	for {
		id := rand.Uint32()
		if id == 0 {
			continue
		}
		if _, used := t.byID[id]; !used {
			return id
		}
	}
}

// reserve creates a pending session and allocates its pgwFacing TEID. It
// returns false when limit sessions already exist (limit <= 0: unlimited).
func (t *sessionTable) reserve(sgw, pgw netip.AddrPort, sgwTEID uint32, limit int) (*session, bool) {
	t.mu.Lock()
	defer t.mu.Unlock()
	if limit > 0 && t.n >= limit {
		return nil, false
	}
	s := &session{sgw: sgw, sgwTEID: sgwTEID, pgw: pgw}
	s.pgwFacing = t.allocTEIDLocked()
	t.byID[s.pgwFacing] = s
	t.n++
	return s, true
}

// activate completes a pending session once the PGW answered, allocating the
// SGW-facing TEID. It returns ok=false when the session is no longer
// registered (e.g. removed by the janitor), leaving the table untouched.
func (t *sessionTable) activate(s *session, pgwTEID uint32) (uint32, bool) {
	t.mu.Lock()
	defer t.mu.Unlock()
	if t.byID[s.pgwFacing] != s || s.sgwFacing != 0 {
		return 0, false
	}
	s.pgwTEID = pgwTEID
	s.sgwFacing = t.allocTEIDLocked()
	t.byID[s.sgwFacing] = s
	return s.sgwFacing, true
}

// remove deletes the session and all of its TEID entries.
func (t *sessionTable) remove(s *session) {
	t.mu.Lock()
	defer t.mu.Unlock()
	removed := false
	for _, id := range [...]uint32{s.sgwFacing, s.pgwFacing} {
		if id != 0 && t.byID[id] == s {
			delete(t.byID, id)
			removed = true
		}
	}
	if removed {
		t.n--
	}
}

// lookup finds the session addressed by a local TEID. fromSGW reports which
// side the TEID belongs to (true: the SGW-facing TEID, i.e. the message came
// from the SGW).
func (t *sessionTable) lookup(teid uint32) (s *session, fromSGW bool) {
	t.mu.Lock()
	defer t.mu.Unlock()
	s = t.byID[teid]
	if s == nil {
		return nil, false
	}
	return s, s.sgwFacing == teid
}

// peerState is a consistent snapshot of a session's mutable fields.
type peerState struct {
	sgw, pgw         netip.AddrPort
	sgwTEID, pgwTEID uint32
	sgwFacing        uint32
	pgwFacing        uint32
}

// view returns a snapshot of s taken under the table lock.
func (t *sessionTable) view(s *session) peerState {
	t.mu.Lock()
	defer t.mu.Unlock()
	return peerState{s.sgw, s.pgw, s.sgwTEID, s.pgwTEID, s.sgwFacing, s.pgwFacing}
}

// setPeerTEID records the C-TEID announced by the SGW (sgwSide) or the PGW.
func (t *sessionTable) setPeerTEID(s *session, sgwSide bool, teid uint32) {
	t.mu.Lock()
	defer t.mu.Unlock()
	if sgwSide {
		s.sgwTEID = teid
	} else {
		s.pgwTEID = teid
	}
}

// len returns the number of sessions.
func (t *sessionTable) len() int {
	t.mu.Lock()
	defer t.mu.Unlock()
	return t.n
}
