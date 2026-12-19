package admin

import (
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/Swift-Mobile-Solutions-Dev/gtp-proxy/internal/metrics"
)

func get(t *testing.T, h http.Handler, path string) (int, string) {
	t.Helper()
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, path, nil))
	b, _ := io.ReadAll(rec.Result().Body)
	return rec.Code, string(b)
}

func TestEndpoints(t *testing.T) {
	m := metrics.New()
	m.Drop("partner-a", "rate_limited")
	m.ObserveCSR(20*time.Millisecond, "accepted")
	m.ConfigLoaded(time.Now())
	m.RegisterSessions(func() int { return 7 })
	m.RegisterGTPU(func() metrics.GTPUSnapshot {
		return metrics.GTPUSnapshot{RxPackets: 3, RxBytes: 300, Drops: map[string]uint64{"malformed": 2}}
	})

	var ready error
	h := Handler(Options{Registry: m.Registry, Ready: func() error { return ready }})

	if code, _ := get(t, h, "/healthz"); code != 200 {
		t.Fatalf("/healthz = %d", code)
	}
	if code, _ := get(t, h, "/readyz"); code != 200 {
		t.Fatalf("/readyz = %d", code)
	}
	ready = errors.New("listener down")
	if code, body := get(t, h, "/readyz"); code != 503 || !strings.Contains(body, "listener down") {
		t.Fatalf("/readyz = %d %q, want 503", code, body)
	}

	code, body := get(t, h, "/metrics")
	if code != 200 {
		t.Fatalf("/metrics = %d", code)
	}
	for _, want := range []string{
		`gtpproxy_active_sessions 7`,
		`gtpproxy_gtpc_dropped_messages_total{cause="rate_limited",peer="partner-a"} 1`,
		`gtpproxy_csr_duration_seconds_count{result="accepted"} 1`,
		`gtpproxy_gtpu_packets_total{direction="rx"} 3`,
		`gtpproxy_gtpu_bytes_total{direction="rx"} 300`,
		`gtpproxy_gtpu_dropped_packets_total{cause="malformed"} 2`,
		`gtpproxy_config_last_reload_timestamp_seconds`,
	} {
		if !strings.Contains(body, want) {
			t.Errorf("/metrics missing %q", want)
		}
	}
}

func TestNilMetricsSafe(t *testing.T) {
	var m *metrics.Metrics
	m.Drop("p", "c")
	m.Routed("p")
	m.ObserveCSR(time.Second, "accepted")
	m.PeerUp("gtpc", "p", true)
	m.EchoRTT("gtpc", time.Second)
	m.PeerRestart("gtpc", "p")
	m.SessionsRemoved("peer_restart", 1)
	m.ConfigLoaded(time.Now())
	m.RegisterSessions(func() int { return 0 })
}
