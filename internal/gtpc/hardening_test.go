package gtpc

import (
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/Swift-Mobile-Solutions-Dev/gtp-proxy/internal/config"
	"github.com/Swift-Mobile-Solutions-Dev/gtp-proxy/internal/metrics"
	"github.com/wmnsk/go-gtp/gtpv2/ie"
	"github.com/wmnsk/go-gtp/gtpv2/message"
)

const fs20YAML = `
peers:
  - name: partner-a
    allowed_sources: ["127.0.0.0/8"]
    rate_limit_pps: 2
security:
  enforce_peer_allowlist: true
  strict_imsi_validation: true
  allowed_plmns: ["00101"]
`

func scrape(m *metrics.Metrics) string {
	rec := httptest.NewRecorder()
	m.Handler().ServeHTTP(rec, httptest.NewRequest("GET", "/metrics", nil))
	return rec.Body.String()
}

func TestInvalidIMSIAndPLMNRejected(t *testing.T) {
	m := metrics.New()
	r := newRigYAML(t, config.ModeSimple1a, 0, fs20YAML, func(o *Options) { o.Metrics = m })

	r.sgw.send(r.proxy, createReq(1, "00101abc"))
	if got := r.sgw.recv(); got.Header.Type != msgCreateSessionResp || causeOf(got.IEs) != causeInvalidFormat {
		t.Fatalf("invalid IMSI answer: type=%d cause=%d", got.Header.Type, causeOf(got.IEs))
	}
	r.sgw.send(r.proxy, createReq(2, "999990123456789")) // PLMN not allowed
	if got := r.sgw.recv(); causeOf(got.IEs) != causeRequestRejected {
		t.Fatalf("PLMN answer cause = %d", causeOf(got.IEs))
	}
	if _, ok := r.pgw.recvWithin(100 * time.Millisecond); ok {
		t.Fatal("rejected create was forwarded")
	}
	out := scrape(m)
	for _, want := range []string{
		`gtp_rejected_requests_total{cause="invalid_imsi",peer="partner-a"} 1`,
		`gtp_rejected_requests_total{cause="plmn_not_allowed",peer="partner-a"} 1`,
	} {
		if !strings.Contains(out, want) {
			t.Errorf("missing %q", want)
		}
	}
}

func TestPeerRateLimit(t *testing.T) {
	m := metrics.New()
	r := newRigYAML(t, config.ModeSimple1a, 0, fs20YAML, func(o *Options) { o.Metrics = m })
	for seq := uint32(1); seq <= 5; seq++ {
		r.sgw.send(r.proxy, createReq(seq, testIMSI))
	}
	// Burst of 2 passes, the rest is dropped.
	r.pgw.recv()
	r.pgw.recv()
	if _, ok := r.pgw.recvWithin(150 * time.Millisecond); ok {
		t.Fatal("request over the peer rate limit was forwarded")
	}
	waitFor(t, "rate-limit drops", func() bool { return r.eng.Stats.Dropped.Load() == 3 })
	if out := scrape(m); !strings.Contains(out, `gtp_dropped_packets_total{cause="rate_limited",peer="partner-a"} 3`) {
		t.Errorf("rate_limited drops not exported:\n%s", out)
	}
}

func TestMalformedAccounting(t *testing.T) {
	m := metrics.New()
	r := newRig(t, config.ModeSimple1a, 0, func(o *Options) { o.Metrics = m })
	if _, err := r.sgw.conn.WriteToUDPAddrPort([]byte{0x40, 0x20, 0}, r.proxy); err != nil {
		t.Fatal(err)
	}
	waitFor(t, "malformed drop", func() bool { return r.eng.Stats.Dropped.Load() == 1 })
	if out := scrape(m); !strings.Contains(out, `gtp_dropped_packets_total{cause="malformed",peer="unknown"} 1`) {
		t.Errorf("malformed drop not exported:\n%s", out)
	}
}

func TestCreateSessionLatencyAndRouted(t *testing.T) {
	m := metrics.New()
	r := newRigYAML(t, config.ModeSimple1b, 0, fs20YAML, func(o *Options) { o.Metrics = m })
	establish1b(t, r)
	out := scrape(m)
	for _, want := range []string{
		"gtp_create_session_duration_seconds_count 1",
		`gtp_routed_packets_total{peer="partner-a"} 2`, // request and response, both attributed to the SGW's peer
	} {
		if !strings.Contains(out, want) {
			t.Errorf("missing %q in:\n%s", want, out)
		}
	}
}

// establish1b completes a Mode 1B Create Session exchange.
func establish1b(t *testing.T, r *rig) {
	t.Helper()
	r.sgw.send(r.proxy, createReq(1, testIMSI))
	fwd := r.pgw.recv()
	top, _ := fteids(t, fwd)
	r.pgw.send(r.proxy, createResp(top.TEIDGREKey, fwd.Header.SequenceNumber))
	r.sgw.recv()
}

func TestEchoRecoveryPurgesSessionsOnPeerRestart(t *testing.T) {
	m := metrics.New()
	r := newRig(t, config.ModeSimple1b, 0, func(o *Options) {
		o.Metrics = m
		o.EchoInterval = 20 * time.Millisecond
		o.T3 = time.Minute
	})
	establish1b(t, r)
	if r.eng.Sessions() != 1 {
		t.Fatalf("sessions = %d, want 1", r.eng.Sessions())
	}

	// The proxy probes both peers; answer as the PGW with Recovery 7 first.
	var req *message.Generic
	for {
		g := r.pgw.recv()
		if g.Header.Type == msgEchoRequest {
			req = g
			break
		}
	}
	r.pgw.send(r.proxy, message.NewEchoResponse(req.Header.SequenceNumber, ie.NewRecovery(7)))
	waitFor(t, "echo response processed", func() bool { return r.eng.Sessions() == 1 })

	// Unsolicited / replayed responses (seq no longer outstanding or never
	// sent) with a new Recovery must not purge anything.
	r.pgw.send(r.proxy, message.NewEchoResponse(req.Header.SequenceNumber, ie.NewRecovery(9)))
	r.pgw.send(r.proxy, message.NewEchoResponse(0xabcdef, ie.NewRecovery(9)))
	time.Sleep(50 * time.Millisecond)
	if r.eng.Sessions() != 1 {
		t.Fatal("unsolicited Echo Response purged the session")
	}
	// Answer a fresh request with the same counter: still alive.
	for {
		g := r.pgw.recv()
		if g.Header.Type == msgEchoRequest {
			r.pgw.send(r.proxy, message.NewEchoResponse(g.Header.SequenceNumber, ie.NewRecovery(7)))
			break
		}
	}
	time.Sleep(50 * time.Millisecond)
	if r.eng.Sessions() != 1 {
		t.Fatal("session purged without a restart")
	}
	// A solicited response with a different counter means restart.
	for {
		g := r.pgw.recv()
		if g.Header.Type == msgEchoRequest {
			r.pgw.send(r.proxy, message.NewEchoResponse(g.Header.SequenceNumber, ie.NewRecovery(8)))
			break
		}
	}
	waitFor(t, "session purge", func() bool { return r.eng.Sessions() == 0 })

	// The surviving SGW is told to release its bearers.
	for {
		g := r.sgw.recv()
		if g.Header.Type == msgDeleteBearerReq {
			break
		}
	}
	if r.eng.Stats.Purged.Load() != 1 {
		t.Fatalf("purged = %d, want 1", r.eng.Stats.Purged.Load())
	}
	out := scrape(m)
	for _, want := range []string{
		`gtp_peer_restarts_total{peer="unknown",plane="gtpc"} 1`,
		`gtp_sessions_purged_total{peer="unknown",plane="gtpc"} 1`,
		`gtp_echo_requests_sent_total{plane="gtpc"}`,
	} {
		if !strings.Contains(out, want) {
			t.Errorf("missing %q", want)
		}
	}
}

func TestEchoRequestAdvertisesRecovery(t *testing.T) {
	rc := uint8(42)
	r := newRig(t, config.ModeSimple1a, 0, func(o *Options) { o.Recovery = &rc })
	r.sgw.send(r.proxy, message.NewEchoRequest(9, ie.NewRecovery(1)))
	got := r.sgw.recv()
	if v, ok := recoveryOf(got.IEs); got.Header.Type != msgEchoResponse || !ok || v != 42 {
		t.Fatalf("echo response: type=%d recovery=%d ok=%v", got.Header.Type, v, ok)
	}
}
