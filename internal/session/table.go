// Package session implements the sharded Full Mode session table: fast
// lookup by proxy-owned C-TEID, U-TEID and IMSI, collision-free TEID
// allocation, TTL cleanup, and synchronisation of GTP-U forwarding rules with
// a DataplaneSync implementation.
package session

import (
	"errors"
	"net/netip"
	"sync"
	"sync/atomic"
	"time"
)

// Errors returned by table operations.
var (
	ErrLimit          = errors.New("session: table full")
	ErrGone           = errors.New("session: session removed")
	ErrExhausted      = errors.New("session: TEID space exhausted")
	ErrTooManyBearers = errors.New("session: too many bearers")
	ErrDuplicateEBI   = errors.New("session: duplicate EPS bearer ID")
)

const (
	// MaxBearers bounds bearers (including pending ones) per session.
	MaxBearers = 16
	// DefaultPendingTTL is how long a session may wait for its Create
	// Session Response before the sweeper reclaims it.
	DefaultPendingTTL = time.Minute
)

// Options configure a Table.
type Options struct {
	Dataplane  DataplaneSync // default NopDataplane
	IdleTTL    time.Duration // idle active sessions are reclaimed; 0 disables
	PendingTTL time.Duration // default DefaultPendingTTL
}

// Table is the sharded session table. All methods are safe for concurrent use.
type Table struct {
	shards [NumShards]shard
	dp     DataplaneSync
	idle   atomic.Int64 // idle TTL in ns; 0 disables
	pend   time.Duration
	n      atomic.Int64
	ids    atomic.Uint64
}

type shard struct {
	mu     sync.Mutex
	idx    uint32
	all    map[uint64]*Session
	byC    map[uint32]*Session
	byU    map[uint32]*Bearer
	byIMSI map[string][]*Session
	cGen   teidGen
	uGen   teidGen
}

// New creates an empty table.
func New(o Options) *Table {
	t := &Table{dp: o.Dataplane, pend: o.PendingTTL}
	t.idle.Store(int64(o.IdleTTL))
	if t.dp == nil {
		t.dp = NopDataplane{}
	}
	if t.pend <= 0 {
		t.pend = DefaultPendingTTL
	}
	for i := range t.shards {
		t.shards[i] = shard{
			idx:    uint32(i),
			all:    make(map[uint64]*Session),
			byC:    make(map[uint32]*Session),
			byU:    make(map[uint32]*Bearer),
			byIMSI: make(map[string][]*Session),
			cGen:   newTEIDGen(),
			uGen:   newTEIDGen(),
		}
	}
	return t
}

// Session is one S8 PDN connection. Immutable fields are exported; mutable
// state is guarded by the owning shard and read through Table.View.
type Session struct {
	ID   uint64
	IMSI string
	APN  string
	Full bool // Full Mode (U-plane anchored) rather than Mode 1B
	// Peer holds the control-plane addresses: Peer[SGW] is the SGW source
	// address, Peer[PGW] the backend PGW.
	Peer [2]netip.AddrPort

	sh      *shard
	created time.Time
	last    atomic.Int64 // unix nanos of last activity

	// Guarded by sh.mu. proxyC[X] is the C-TEID side X uses to reach the
	// proxy; peerC[X] is the C-TEID announced by side X.
	peerC, proxyC [2]uint32
	active, gone  bool
	lbi           uint8
	bearers       []*Bearer
}

// NewParams describes a session being created by a Create Session Request.
type NewParams struct {
	IMSI, APN string
	Full      bool
	SGW, PGW  netip.AddrPort
	SGWCTEID  uint32    // C-TEID announced by the SGW (0 if none)
	Limit     int       // maximum sessions; <= 0 means unlimited
	Now       time.Time // creation time
}

// Reserve creates a pending session and allocates the C-TEID the PGW will use
// to reach the proxy. The session is addressable only by that TEID (and IMSI)
// until Activate.
func (t *Table) Reserve(p NewParams) (*Session, error) {
	if n := t.n.Add(1); p.Limit > 0 && n > int64(p.Limit) {
		t.n.Add(-1)
		return nil, ErrLimit
	}
	id := t.ids.Add(1)
	h := uint32(id)
	if p.IMSI != "" {
		h = hashIMSI(p.IMSI)
	}
	sh := &t.shards[h&shardMask]
	s := &Session{ID: id, IMSI: p.IMSI, APN: p.APN, Full: p.Full, sh: sh, created: p.Now}
	s.Peer[SGW], s.Peer[PGW] = p.SGW, p.PGW
	s.peerC[SGW] = p.SGWCTEID
	s.last.Store(p.Now.UnixNano())

	sh.mu.Lock()
	defer sh.mu.Unlock()
	teid, ok := sh.allocC()
	if !ok {
		t.n.Add(-1)
		return nil, ErrExhausted
	}
	s.proxyC[PGW] = teid
	sh.byC[teid] = s
	sh.all[id] = s
	if p.IMSI != "" {
		sh.byIMSI[p.IMSI] = append(sh.byIMSI[p.IMSI], s)
	}
	return s, nil
}

// Activate completes a pending session once the PGW answered, recording its
// C-TEID and allocating the C-TEID the SGW will use. It returns ErrGone if the
// session was removed meanwhile or is already active.
func (t *Table) Activate(s *Session, pgwCTEID uint32) (sgwFacing uint32, err error) {
	s.sh.mu.Lock()
	defer s.sh.mu.Unlock()
	if s.gone || s.active {
		return 0, ErrGone
	}
	teid, ok := s.sh.allocC()
	if !ok {
		return 0, ErrExhausted
	}
	s.peerC[PGW] = pgwCTEID
	s.proxyC[SGW] = teid
	s.sh.byC[teid] = s
	s.active = true
	return teid, nil
}

// SetPeerC records the C-TEID announced by side.
func (t *Table) SetPeerC(s *Session, side Side, teid uint32) {
	s.sh.mu.Lock()
	s.peerC[side] = teid
	s.sh.mu.Unlock()
}

// SetLBI records the default (linked) EPS bearer ID.
func (t *Table) SetLBI(s *Session, ebi uint8) {
	s.sh.mu.Lock()
	s.lbi = ebi
	s.sh.mu.Unlock()
}

// SetIdleTTL changes the idle timeout (0 disables); it follows config reloads.
func (t *Table) SetIdleTTL(d time.Duration) { t.idle.Store(int64(d)) }

// Touch records activity on s.
func (t *Table) Touch(s *Session, now time.Time) { s.last.Store(now.UnixNano()) }

// TouchU records user-plane activity on the bearer owning a proxy U-TEID. The
// GTP-U relay calls it (typically sampled) so busy sessions are not reaped.
func (t *Table) TouchU(teid uint32, now time.Time) {
	sh := &t.shards[shardOf(teid)]
	sh.mu.Lock()
	b := sh.byU[teid]
	sh.mu.Unlock()
	if b != nil {
		b.s.last.Store(now.UnixNano())
	}
}

// Remove deletes s with all its index entries and dataplane rules. It
// reports whether s was still registered.
func (t *Table) Remove(s *Session) bool {
	s.sh.mu.Lock()
	defer s.sh.mu.Unlock()
	return t.removeLocked(s)
}

func (t *Table) removeLocked(s *Session) bool {
	if s.gone {
		return false
	}
	sh := s.sh
	s.gone = true
	for _, id := range s.proxyC {
		if id != 0 && sh.byC[id] == s {
			delete(sh.byC, id)
		}
	}
	for _, b := range s.bearers {
		t.dropBearerLocked(b)
	}
	s.bearers = nil
	delete(sh.all, s.ID)
	if s.IMSI != "" {
		list := sh.byIMSI[s.IMSI]
		for i, x := range list {
			if x == s {
				list[i] = list[len(list)-1]
				list = list[:len(list)-1]
				break
			}
		}
		if len(list) == 0 {
			delete(sh.byIMSI, s.IMSI)
		} else {
			sh.byIMSI[s.IMSI] = list
		}
	}
	t.n.Add(-1)
	return true
}

// LookupC finds the session addressed by a proxy-owned C-TEID. from is the
// side that used the TEID, i.e. the side the message came from.
func (t *Table) LookupC(teid uint32) (s *Session, from Side, ok bool) {
	sh := &t.shards[shardOf(teid)]
	sh.mu.Lock()
	defer sh.mu.Unlock()
	s = sh.byC[teid]
	if s == nil {
		return nil, 0, false
	}
	if s.proxyC[SGW] == teid {
		return s, SGW, true
	}
	return s, PGW, true
}

// LookupU finds the bearer addressed by a proxy-owned U-TEID. from is the
// side the packet came from.
func (t *Table) LookupU(teid uint32) (s *Session, b *Bearer, from Side, ok bool) {
	sh := &t.shards[shardOf(teid)]
	sh.mu.Lock()
	defer sh.mu.Unlock()
	b = sh.byU[teid]
	if b == nil {
		return nil, nil, 0, false
	}
	if b.proxyU[SGW] == teid {
		return b.s, b, SGW, true
	}
	return b.s, b, PGW, true
}

// LookupIMSI returns the live sessions of an IMSI.
func (t *Table) LookupIMSI(imsi string) []*Session {
	sh := &t.shards[hashIMSI(imsi)&shardMask]
	sh.mu.Lock()
	defer sh.mu.Unlock()
	return append([]*Session(nil), sh.byIMSI[imsi]...)
}

// Len returns the number of sessions (pending and active).
func (t *Table) Len() int { return int(t.n.Load()) }

// Expired describes a session reclaimed by Sweep.
type Expired struct {
	View    View
	Pending bool // true: never completed; false: idle
}

// Sweep removes pending sessions older than PendingTTL and, when IdleTTL is
// set, active sessions idle for longer than IdleTTL.
func (t *Table) Sweep(now time.Time) []Expired {
	idle := time.Duration(t.idle.Load())
	var out []Expired
	for i := range t.shards {
		sh := &t.shards[i]
		sh.mu.Lock()
		for _, s := range sh.all {
			pending := !s.active
			switch {
			case pending && now.Sub(s.created) >= t.pend:
			case !pending && idle > 0 && now.Sub(time.Unix(0, s.last.Load())) >= idle:
			default:
				continue
			}
			out = append(out, Expired{View: s.viewLocked(), Pending: pending})
			t.removeLocked(s)
		}
		sh.mu.Unlock()
	}
	return out
}

// Drain removes every session and returns their final state, for graceful
// shutdown.
func (t *Table) Drain() []View {
	var out []View
	for i := range t.shards {
		sh := &t.shards[i]
		sh.mu.Lock()
		for _, s := range sh.all {
			out = append(out, s.viewLocked())
			t.removeLocked(s)
		}
		sh.mu.Unlock()
	}
	return out
}

// allocC returns an unused non-zero C-TEID of this shard.
func (sh *shard) allocC() (uint32, bool) {
	for i := 0; i < maxAllocTries; i++ {
		id := sh.cGen.next(sh.idx)
		if _, used := sh.byC[id]; id != 0 && !used {
			return id, true
		}
	}
	return 0, false
}

// allocU returns an unused non-zero U-TEID of this shard.
func (sh *shard) allocU() (uint32, bool) {
	for i := 0; i < maxAllocTries; i++ {
		id := sh.uGen.next(sh.idx)
		if _, used := sh.byU[id]; id != 0 && !used {
			return id, true
		}
	}
	return 0, false
}
