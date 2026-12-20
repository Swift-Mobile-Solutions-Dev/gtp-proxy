// Package backend tracks backend health and TS 29.274 Overload Control
// Information, and orders a route's backend pool for new sessions: by
// priority, weighted round-robin within a priority, skipping backends that are
// down or being shed.
package backend

import (
	"math/rand/v2"
	"sync"
	"time"

	"github.com/Swift-Mobile-Solutions-Dev/gtp-proxy/internal/config"
	"github.com/Swift-Mobile-Solutions-Dev/gtp-proxy/internal/metrics"
)

type ociState struct {
	seq       uint32
	reduction uint8
	until     time.Time
}

type rrKey struct {
	prefix, apn string // route identity, stable across config reloads
	priority    int
}

// Health is safe for concurrent use.
type Health struct {
	mu        sync.Mutex
	downUntil map[string]time.Time
	oci       map[string]ociState
	rr        map[rrKey]uint64
	rnd       func() float64 // uniform [0,1); replaceable in tests
}

// NewHealth creates an empty tracker.
func NewHealth() *Health {
	return &Health{
		downUntil: map[string]time.Time{},
		oci:       map[string]ociState{},
		rr:        map[rrKey]uint64{},
		rnd:       rand.Float64,
	}
}

// SetRand replaces the random source used for OCI shedding (tests).
func (h *Health) SetRand(f func() float64) {
	h.mu.Lock()
	h.rnd = f
	h.mu.Unlock()
}

// MarkDown skips name for d (a send failure or Create Session timeout).
func (h *Health) MarkDown(name string, d time.Duration, now time.Time) {
	h.mu.Lock()
	h.downUntil[name] = now.Add(d)
	h.mu.Unlock()
}

// MarkUp clears a down mark (the backend answered).
func (h *Health) MarkUp(name string) {
	h.mu.Lock()
	if _, ok := h.downUntil[name]; ok {
		delete(h.downUntil, name)
	}
	h.mu.Unlock()
}

// Up reports whether name is eligible for new sessions.
func (h *Health) Up(name string, now time.Time) bool {
	h.mu.Lock()
	defer h.mu.Unlock()
	return !now.Before(h.downUntil[name])
}

// seqNewer implements the serial-number comparison of TS 29.274 §12.3.5.1.
func seqNewer(a, b uint32) bool { return a != b && a-b < 1<<31 }

// ObserveOCI records an OCI received from backend name. Stale sequence numbers
// are ignored; a zero reduction or validity clears the state. It returns
// whether the information was applied.
func (h *Health) ObserveOCI(name string, seq uint32, reduction uint8, validity time.Duration, now time.Time) bool {
	if reduction > 100 {
		reduction = 100
	}
	h.mu.Lock()
	defer h.mu.Unlock()
	if old, ok := h.oci[name]; ok && now.Before(old.until) && !seqNewer(seq, old.seq) {
		return false
	}
	if reduction == 0 || validity <= 0 {
		h.oci[name] = ociState{seq: seq, until: now.Add(validity)} // remembers seq, no shedding
		return true
	}
	h.oci[name] = ociState{seq: seq, reduction: reduction, until: now.Add(validity)}
	return true
}

// Reduction returns the active overload reduction (percent) of name.
func (h *Health) Reduction(name string, now time.Time) uint8 {
	h.mu.Lock()
	defer h.mu.Unlock()
	return h.reductionLocked(name, now)
}

func (h *Health) reductionLocked(name string, now time.Time) uint8 {
	if s, ok := h.oci[name]; ok && now.Before(s.until) {
		return s.reduction
	}
	return 0
}

// States snapshots the named backends for the metrics collector.
func (h *Health) States(names []string, now time.Time) []metrics.BackendState {
	h.mu.Lock()
	defer h.mu.Unlock()
	out := make([]metrics.BackendState, 0, len(names))
	for _, n := range names {
		r := h.reductionLocked(n, now)
		out = append(out, metrics.BackendState{
			Name: n, Up: !now.Before(h.downUntil[n]), OCIActive: r > 0, OCIReduction: r,
		})
	}
	return out
}

// Selection is the outcome of Select.
type Selection struct {
	// Candidates are the backends to try, in order.
	Candidates []config.PoolMember
	// Shed lists backends skipped (this time) because of their OCI.
	Shed []string
	// AllShed is true when no candidate is left only because of OCI: the
	// request should be rejected rather than sent to an overloaded backend.
	AllShed bool
}

// Select orders route's pool for a new Create Session Request. Backends marked
// down are skipped (if every backend is down all are tried, failing open);
// backends with an active OCI are skipped with probability reduction/100 while
// alternatives remain. Candidates are sorted by priority; within a priority the
// first one rotates by weight.
func (h *Health) Select(route *config.Route, pool []config.PoolMember, now time.Time) Selection {
	h.mu.Lock()
	defer h.mu.Unlock()
	eligible := make([]config.PoolMember, 0, len(pool))
	for _, m := range pool {
		if !now.Before(h.downUntil[m.Backend.Name]) {
			eligible = append(eligible, m)
		}
	}
	if len(eligible) == 0 {
		eligible = append(eligible, pool...)
	}
	var sel Selection
	keep := eligible[:0:0]
	for _, m := range eligible {
		if r := h.reductionLocked(m.Backend.Name, now); r > 0 && h.rnd()*100 < float64(r) {
			sel.Shed = append(sel.Shed, m.Backend.Name)
			continue
		}
		keep = append(keep, m)
	}
	if len(keep) == 0 {
		sel.AllShed = len(sel.Shed) > 0
		return sel
	}
	// keep is sorted by priority (pool order); rotate each priority group.
	for i := 0; i < len(keep); {
		j := i
		for j < len(keep) && keep[j].Priority == keep[i].Priority {
			j++
		}
		sel.Candidates = append(sel.Candidates, h.rotateLocked(route, keep[i:j])...)
		i = j
	}
	return sel
}

// rotateLocked returns group starting at the member chosen by weighted
// round-robin.
func (h *Health) rotateLocked(route *config.Route, group []config.PoolMember) []config.PoolMember {
	if len(group) == 1 {
		return group
	}
	total := 0
	for _, m := range group {
		total += m.Weight
	}
	k := rrKey{route.IMSIPrefix, route.APN, group[0].Priority}
	n := h.rr[k]
	h.rr[k] = n + 1
	pos := int(n % uint64(total))
	first := 0
	for i, m := range group {
		if pos < m.Weight {
			first = i
			break
		}
		pos -= m.Weight
	}
	out := make([]config.PoolMember, 0, len(group))
	out = append(out, group[first])
	out = append(out, group[first+1:]...)
	return append(out, group[:first]...)
}
