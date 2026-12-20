package metrics

import (
	"sync"

	"github.com/Swift-Mobile-Solutions-Dev/roaming-core/pkg/telemetry"
)

// suiteProtocol is the "protocol" label value gtp-proxy uses for the shared
// roaming-core metric families.
const suiteProtocol = "gtp"

// suiteState holds the roaming-core metrics (roaming_*), registered in the
// same registry as the gtp_* series so one /metrics scrape serves both.
type suiteState struct {
	t     *telemetry.Metrics
	mu    sync.Mutex
	peers map[string]struct{} // configured peers with a peer_up series
}

// EnableSuite registers the shared roaming-core metric families alongside the
// gtp-proxy ones. It is idempotent.
func (m *Metrics) EnableSuite() error {
	if m == nil || m.suite.Load() != nil {
		return nil
	}
	t, err := telemetry.New(m.reg, "")
	if err != nil {
		return err
	}
	m.suite.Store(&suiteState{t: t, peers: map[string]struct{}{}})
	return nil
}

// ObserveReload records a config load attempt from source (file, http, sql).
// err == nil marks a success.
func (m *Metrics) ObserveReload(source string, ts float64, err error) {
	if m == nil {
		return
	}
	if s := m.suite.Load(); s != nil {
		s.t.ObserveReload(source, ts, err)
	}
}

// RoutingLookup counts a routing lookup hit or miss.
func (m *Metrics) RoutingLookup(hit bool) {
	if m == nil {
		return
	}
	if s := m.suite.Load(); s != nil {
		s.t.ObserveLookup(suiteProtocol, hit)
	}
}

// SyncPeers registers the configured peer names. New peers start Down (fail
// closed) until an Echo Response is seen; removed peers lose their series.
// Label cardinality is bounded by the config.
func (m *Metrics) SyncPeers(names []string) {
	if m == nil {
		return
	}
	s := m.suite.Load()
	if s == nil {
		return
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	want := make(map[string]struct{}, len(names))
	for _, n := range names {
		want[n] = struct{}{}
		if _, ok := s.peers[n]; !ok {
			s.t.PeerUp.WithLabelValues(suiteProtocol, n).Set(0)
			s.peers[n] = struct{}{}
		}
	}
	for n := range s.peers {
		if _, ok := want[n]; !ok {
			s.t.PeerUp.DeleteLabelValues(suiteProtocol, n)
			delete(s.peers, n)
		}
	}
}

// PeerUp records the Echo-derived liveness of a configured peer.
func (m *Metrics) PeerUp(peer string, up bool) {
	if m == nil || peer == UnknownPeer {
		return
	}
	s := m.suite.Load()
	if s == nil {
		return
	}
	s.mu.Lock()
	_, ok := s.peers[peer]
	s.mu.Unlock()
	if !ok {
		return
	}
	v := 0.0
	if up {
		v = 1
	}
	s.t.PeerUp.WithLabelValues(suiteProtocol, peer).Set(v)
}

// suiteDrop mirrors a dropped message into the suite security/rate-limit
// counters.
func (m *Metrics) suiteDrop(cause string) {
	s := m.suite.Load()
	if s == nil {
		return
	}
	switch cause {
	case CauseRateLimited:
		s.t.RateLimitDrops.WithLabelValues(suiteProtocol).Inc()
	case CauseNotAllowed, CauseSpoofed, CauseMalformed:
		s.t.SecurityDrops.WithLabelValues(suiteProtocol, cause).Inc()
	}
}

// suiteRestart mirrors a detected peer restart into roaming_peer_restarts_total.
func (m *Metrics) suiteRestart(peer string) {
	if s := m.suite.Load(); s != nil && peer != UnknownPeer {
		s.t.PeerRestarts.WithLabelValues(suiteProtocol, peer).Inc()
	}
}
