package metrics

import (
	"net/http/httptest"
	"strings"
	"testing"
	"time"
)

func scrape(t *testing.T, m *Metrics) string {
	t.Helper()
	rec := httptest.NewRecorder()
	m.Handler().ServeHTTP(rec, httptest.NewRequest("GET", "/metrics", nil))
	if rec.Code != 200 {
		t.Fatalf("status = %d", rec.Code)
	}
	return rec.Body.String()
}

func TestExposition(t *testing.T) {
	m := New()
	m.SetSessionsFunc(func() int { return 7 })
	m.SetGTPUSource(func() GTPUCounters {
		return GTPUCounters{RxPackets: 3, TxBytes: 99, Drops: map[string]uint64{"unknown_teid": 2}}
	})
	m.Routed("partner-a")
	m.Drop(CauseRateLimited, "partner-a")
	m.Reject(RejectInvalidIMSI, UnknownPeer)
	m.ObserveCreateSession(20 * time.Millisecond)
	m.PeerRestart(PlaneControl, "partner-a", 2)
	m.EchoSent(PlaneUser)
	m.EchoTimeout(PlaneControl)
	m.ConfigLoaded(time.Unix(1700000000, 0))

	out := scrape(t, m)
	for _, want := range []string{
		"gtp_active_sessions 7",
		`gtp_routed_packets_total{peer="partner-a"} 1`,
		`gtp_dropped_packets_total{cause="rate_limited",peer="partner-a"} 1`,
		`gtp_rejected_requests_total{cause="invalid_imsi",peer="unknown"} 1`,
		"gtp_create_session_duration_seconds_count 1",
		`gtp_peer_restarts_total{peer="partner-a",plane="gtpc"} 1`,
		`gtp_sessions_purged_total{peer="partner-a",plane="gtpc"} 2`,
		`gtp_echo_requests_sent_total{plane="gtpu"} 1`,
		`gtp_echo_timeouts_total{plane="gtpc"} 1`,
		"gtp_config_last_reload_timestamp_seconds 1.7e+09",
		`gtpu_packets_total{direction="rx"} 3`,
		`gtpu_bytes_total{direction="tx"} 99`,
		`gtpu_dropped_packets_total{cause="unknown_teid"} 2`,
	} {
		if !strings.Contains(out, want) {
			t.Errorf("missing %q in exposition", want)
		}
	}
}

func TestNilSafe(t *testing.T) {
	var m *Metrics
	m.Routed("x")
	m.Drop("x", "y")
	m.Reject("x", "y")
	m.ObserveCreateSession(time.Second)
	m.PeerRestart("x", "y", 1)
	m.EchoSent("x")
	m.EchoTimeout("x")
	m.ConfigLoaded(time.Now())
	m.SetSessionsFunc(nil)
	m.SetGTPUSource(nil)
	if m.Registry() != nil {
		t.Fatal("nil registry expected")
	}
}
