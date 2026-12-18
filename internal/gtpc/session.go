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
	max  int // 0 = unlimited
}

func newSessionTable(max int) *sessionTable {
	return &sessionTable{byID: make(map[uint32]*session), max: max}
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
// returns false when the session limit is reached.
func (t *sessionTable) reserve(sgw, pgw netip.AddrPort, sgwTEID uint32) (*session, bool) {
	t.mu.Lock()
	defer t.mu.Unlock()
	if t.max > 0 && t.n >= t.max {
		return nil, false
	}
	s := &session{sgw: sgw, sgwTEID: sgwTEID, pgw: pgw}
	s.pgwFacing = t.allocTEIDLocked()
	t.byID[s.pgwFacing] = s
	t.n++
	return s, true
}

// activate completes a pending session once the PGW answered, allocating the
// SGW-facing TEID.
func (t *sessionTable) activate(s *session, pgwTEID uint32) uint32 {
	t.mu.Lock()
	defer t.mu.Unlock()
	s.pgwTEID = pgwTEID
	s.sgwFacing = t.allocTEIDLocked()
	t.byID[s.sgwFacing] = s
	return s.sgwFacing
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

// len returns the number of sessions.
func (t *sessionTable) len() int {
	t.mu.Lock()
	defer t.mu.Unlock()
	return t.n
}
