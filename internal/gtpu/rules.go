package gtpu

import (
	"errors"
	"net/netip"
	"sync"
	"sync/atomic"
	"time"

	"github.com/Swift-Mobile-Solutions-Dev/gtp-proxy/internal/session"
)

const ruleShards = 256

// entry is an installed rule plus its activity-report timestamp.
type entry struct {
	session.Forward
	touched atomic.Int64 // unix nanos of the last activity report
}

type ruleShard struct {
	mu sync.RWMutex
	m  map[uint32]*entry
	_  [32]byte // reduce false sharing between shards
}

// ruleTable is a sharded TEID -> forwarding rule map.
type ruleTable struct {
	shards [ruleShards]ruleShard
}

func newRuleTable() *ruleTable {
	t := &ruleTable{}
	for i := range t.shards {
		t.shards[i].m = make(map[uint32]*entry)
	}
	return t
}

func (t *ruleTable) shard(teid uint32) *ruleShard {
	return &t.shards[(teid^teid>>8^teid>>16^teid>>24)%ruleShards]
}

func (t *ruleTable) get(teid uint32) (*entry, bool) {
	s := t.shard(teid)
	s.mu.RLock()
	f, ok := s.m[teid]
	s.mu.RUnlock()
	return f, ok
}

func (t *ruleTable) len() int {
	n := 0
	for i := range t.shards {
		t.shards[i].mu.RLock()
		n += len(t.shards[i].m)
		t.shards[i].mu.RUnlock()
	}
	return n
}

// Upsert implements session.DataplaneSync.
func (r *Relay) Upsert(f session.Forward) error {
	if f.LocalTEID == 0 || !f.Dst.Valid() {
		return errors.New("gtpu: invalid forwarding rule")
	}
	s := r.rules.shard(f.LocalTEID)
	s.mu.Lock()
	s.m[f.LocalTEID] = &entry{Forward: f}
	s.mu.Unlock()
	r.rec.Track(netip.AddrPortFrom(f.Dst.Addr, r.port), time.Now())
	return nil
}

// dstAddrs returns the set of egress addresses of all installed rules.
func (t *ruleTable) dstAddrs() map[netip.Addr]struct{} {
	m := make(map[netip.Addr]struct{})
	for i := range t.shards {
		s := &t.shards[i]
		s.mu.RLock()
		for _, e := range s.m {
			m[e.Dst.Addr.Unmap()] = struct{}{}
		}
		s.mu.RUnlock()
	}
	return m
}

// Delete implements session.DataplaneSync.
func (r *Relay) Delete(teid uint32) {
	s := r.rules.shard(teid)
	s.mu.Lock()
	delete(s.m, teid)
	s.mu.Unlock()
}

// Rules returns the number of installed forwarding rules.
func (r *Relay) Rules() int { return r.rules.len() }
