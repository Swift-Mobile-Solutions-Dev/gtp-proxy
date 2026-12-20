package metrics

import (
	"testing"
	"time"

	"github.com/Swift-Mobile-Solutions-Dev/roaming-core/pkg/testkit"
)

// TestSuiteMetricsContract checks the roaming-core metric families are exposed
// next to the gtp_* series and carry no subscriber identifiers.
func TestSuiteMetricsContract(t *testing.T) {
	m := New()
	if err := m.EnableSuite(); err != nil {
		t.Fatal(err)
	}
	m.ObserveReload("file", float64(time.Now().Unix()), nil)
	m.ObserveReload("sql", 0, errTest{})
	m.SyncPeers([]string{"roaming-partner-a", "roaming-partner-b"})
	m.PeerUp("roaming-partner-a", true)
	m.PeerUp(UnknownPeer, true) // unattributed traffic never gets a peer_up series
	m.Routed("roaming-partner-a")
	m.RoutingLookup(true)
	m.RoutingLookup(false)
	m.Drop(CauseNotAllowed, "roaming-partner-a")
	m.Drop(CauseRateLimited, "roaming-partner-a")
	m.PeerRestart(PlaneControl, "roaming-partner-a", 2)

	exp := testkit.Scrape(t, m.Handler(), "/metrics")
	testkit.AssertMetricsExposed(t, exp, testkit.SuiteMetrics...)
	testkit.AssertMetricsExposed(t, exp, "gtp_routed_packets_total", "gtp_dropped_packets_total",
		"roaming_routing_lookups_total", "roaming_security_drops_total", "roaming_ratelimit_drops_total", "roaming_peer_restarts_total")
	testkit.AssertMetricsPIIFree(t, exp)

	if v, _ := exp.Value("roaming_peer_up", map[string]string{"protocol": "gtp", "peer": "roaming-partner-a"}); v != 1 {
		t.Fatalf("peer_up a=%v", v)
	}
	if v, _ := exp.Value("roaming_peer_up", map[string]string{"protocol": "gtp", "peer": "roaming-partner-b"}); v != 0 {
		t.Fatalf("peer_up b=%v", v)
	}
	if _, ok := exp.Value("roaming_peer_up", map[string]string{"protocol": "gtp", "peer": UnknownPeer}); ok {
		t.Fatal("unknown peer must not create a series")
	}

	// Removed peers lose their series (bounded cardinality).
	m.SyncPeers([]string{"roaming-partner-b"})
	exp = testkit.Scrape(t, m.Handler(), "/metrics")
	if _, ok := exp.Value("roaming_peer_up", map[string]string{"protocol": "gtp", "peer": "roaming-partner-a"}); ok {
		t.Fatal("partner-a series must be removed")
	}
}

type errTest struct{}

func (errTest) Error() string { return "boom" }
