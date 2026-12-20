package session

import (
	"errors"
	"net/netip"
	"time"
)

// Bearer is one EPS bearer of a session and owns two proxy U-TEIDs: ProxyU(SGW)
// is the TEID the SGW stamps on uplink packets to the proxy, ProxyU(PGW) the
// TEID the PGW stamps on downlink packets. Mutable state is guarded by the
// session's shard and read through Table.View.
type Bearer struct {
	s      *Session
	proxyU [2]uint32 // immutable after allocation

	ebi       uint8       // 0 until bound (Create Bearer before the response)
	peer      [2]Endpoint // U endpoint announced by each side
	installed [2]bool     // forwarding rule keyed by proxyU[side] is installed
}

// ProxyU returns the proxy-owned U-TEID facing side.
func (b *Bearer) ProxyU(side Side) uint32 { return b.proxyU[side] }

// BearerView is a consistent snapshot of a bearer.
type BearerView struct {
	EBI    uint8
	ProxyU [2]uint32
	Peer   [2]Endpoint
}

// View is a consistent snapshot of a session.
type View struct {
	ID       uint64
	IMSI     string
	APN      string
	Full     bool
	Active   bool
	Peer     [2]netip.AddrPort
	PeerC    [2]uint32 // C-TEID announced by each side
	ProxyC   [2]uint32 // C-TEID each side uses to reach the proxy
	LBI      uint8
	Created  time.Time
	LastSeen time.Time
	Bearers  []BearerView
}

// View returns a snapshot of s.
func (t *Table) View(s *Session) View {
	s.sh.mu.Lock()
	defer s.sh.mu.Unlock()
	return s.viewLocked()
}

func (s *Session) viewLocked() View {
	v := View{
		ID: s.ID, IMSI: s.IMSI, APN: s.APN, Full: s.Full, Active: s.active,
		Peer: s.Peer, PeerC: s.peerC, ProxyC: s.proxyC, LBI: s.lbi,
		Created: s.created, LastSeen: time.Unix(0, s.last.Load()),
	}
	if len(s.bearers) > 0 {
		v.Bearers = make([]BearerView, len(s.bearers))
		for i, b := range s.bearers {
			v.Bearers[i] = BearerView{EBI: b.ebi, ProxyU: b.proxyU, Peer: b.peer}
		}
	}
	return v
}

// NewBearer allocates a bearer with fresh proxy U-TEIDs for both sides. The
// EBI may be bound later with BindEBI (Create Bearer Request carries none).
func (t *Table) NewBearer(s *Session, ebi uint8) (*Bearer, error) {
	sh := s.sh
	sh.mu.Lock()
	defer sh.mu.Unlock()
	if s.gone {
		return nil, ErrGone
	}
	if len(s.bearers) >= MaxBearers {
		return nil, ErrTooManyBearers
	}
	if ebi != 0 && s.findLocked(ebi) != nil {
		return nil, ErrDuplicateEBI
	}
	b := &Bearer{s: s, ebi: ebi}
	for _, side := range [...]Side{SGW, PGW} {
		id, ok := sh.allocU()
		if !ok {
			for _, o := range b.proxyU {
				delete(sh.byU, o)
			}
			return nil, ErrExhausted
		}
		b.proxyU[side] = id
		sh.byU[id] = b
	}
	s.bearers = append(s.bearers, b)
	return b, nil
}

func (s *Session) findLocked(ebi uint8) *Bearer {
	for _, b := range s.bearers {
		if b.ebi == ebi {
			return b
		}
	}
	return nil
}

// FindBearer returns the bearer with the given EBI, or nil.
func (t *Table) FindBearer(s *Session, ebi uint8) *Bearer {
	s.sh.mu.Lock()
	defer s.sh.mu.Unlock()
	if ebi == 0 {
		return nil
	}
	return s.findLocked(ebi)
}

// BearerPeer returns the U endpoint announced by side for b.
func (t *Table) BearerPeer(s *Session, b *Bearer, side Side) Endpoint {
	s.sh.mu.Lock()
	defer s.sh.mu.Unlock()
	return b.peer[side]
}

// BindEBI assigns the EPS bearer ID of a bearer created without one.
func (t *Table) BindEBI(s *Session, b *Bearer, ebi uint8) error {
	s.sh.mu.Lock()
	defer s.sh.mu.Unlock()
	if s.gone || b.s != s {
		return ErrGone
	}
	if o := s.findLocked(ebi); o != nil && o != b {
		return ErrDuplicateEBI
	}
	b.ebi = ebi
	return nil
}

// SetBearerPeer records the U endpoint announced by side and (re)programs the
// dataplane for every direction whose egress endpoint is now known.
func (t *Table) SetBearerPeer(s *Session, b *Bearer, side Side, ep Endpoint) error {
	s.sh.mu.Lock()
	defer s.sh.mu.Unlock()
	if s.gone || b.s != s {
		return ErrGone
	}
	b.peer[side] = ep
	return t.syncLocked(b)
}

// syncLocked reconciles both forwarding rules of b with the dataplane.
func (t *Table) syncLocked(b *Bearer) error {
	var errs []error
	for _, from := range [...]Side{SGW, PGW} {
		dst := b.peer[from.Peer()]
		if !dst.Valid() {
			if b.installed[from] {
				t.dp.Delete(b.proxyU[from])
				b.installed[from] = false
			}
			continue
		}
		f := Forward{LocalTEID: b.proxyU[from], From: from, Src: b.peer[from].Addr, Dst: dst, Reverse: b.peer[from], SessionID: b.s.ID}
		if err := t.dp.Upsert(f); err != nil {
			errs = append(errs, err)
			continue
		}
		b.installed[from] = true
	}
	return errors.Join(errs...)
}

// RemoveBearer deletes a bearer and its dataplane rules.
func (t *Table) RemoveBearer(s *Session, b *Bearer) bool {
	s.sh.mu.Lock()
	defer s.sh.mu.Unlock()
	if s.gone || b.s != s {
		return false
	}
	for i, x := range s.bearers {
		if x == b {
			s.bearers = append(s.bearers[:i], s.bearers[i+1:]...)
			t.dropBearerLocked(b)
			return true
		}
	}
	return false
}

// dropBearerLocked releases b's TEIDs and dataplane rules.
func (t *Table) dropBearerLocked(b *Bearer) {
	sh := b.s.sh
	for side, id := range b.proxyU {
		if b.installed[side] {
			t.dp.Delete(id)
			b.installed[side] = false
		}
		if sh.byU[id] == b {
			delete(sh.byU, id)
		}
	}
}
