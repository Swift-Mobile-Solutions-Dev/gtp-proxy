package gtpc

import (
	"net/netip"
	"testing"
	"time"

	"github.com/Swift-Mobile-Solutions-Dev/gtp-proxy/internal/config"
	"github.com/Swift-Mobile-Solutions-Dev/gtp-proxy/internal/metrics"
	"github.com/wmnsk/go-gtp/gtpv2/ie"
	"github.com/wmnsk/go-gtp/gtpv2/message"
)

func mustCompile(t *testing.T, yml string) *config.CompiledConfig {
	t.Helper()
	c, err := config.Parse([]byte(yml))
	if err != nil {
		t.Fatal(err)
	}
	return config.Compile(c)
}

func TestAdmitAllowlistAndRateLimit(t *testing.T) {
	m := metrics.New()
	r := newRig(t, config.ModeSimple1a, 0, func(o *Options) { o.Metrics = m })
	cc := mustCompile(t, `
mode: simple-1a
peers:
  - name: partner-a
    allowed_sources: [203.0.113.0/24]
    rate_limit_pps: 2
backends:
  - name: pgw-a
    control: "192.0.2.10:2123"
routes:
  - imsi_prefix: "00101"
    backend: pgw-a
security:
  enforce_peer_allowlist: true
`)
	now := time.Now()
	stranger := netip.MustParseAddr("198.51.100.9")
	peer := netip.MustParseAddr("203.0.113.5")
	backend := netip.MustParseAddr("192.0.2.10")

	if r.eng.admit(cc, stranger, now) {
		t.Fatal("source outside the allowlist was admitted")
	}
	if r.eng.Stats.Dropped.Load() != 1 {
		t.Fatalf("dropped = %d, want 1", r.eng.Stats.Dropped.Load())
	}
	for i := 0; i < 2; i++ {
		if !r.eng.admit(cc, peer, now) {
			t.Fatalf("peer packet %d within burst was limited", i)
		}
	}
	if r.eng.admit(cc, peer, now) {
		t.Fatal("peer packet over its rate limit was admitted")
	}
	for i := 0; i < 10; i++ {
		if !r.eng.admit(cc, backend, now) {
			t.Fatal("backend responses must never be limited")
		}
	}

	mfs, err := m.Registry.Gather()
	if err != nil {
		t.Fatal(err)
	}
	found := 0
	for _, mf := range mfs {
		if mf.GetName() == "gtpproxy_gtpc_dropped_messages_total" {
			found = len(mf.GetMetric())
		}
	}
	if found != 2 { // {unknown,not_allowed} and {partner-a,rate_limited}
		t.Fatalf("drop series = %d, want 2", found)
	}
}

func causeFromReject(t *testing.T, r *rig) uint8 {
	t.Helper()
	resp := r.sgw.recv()
	if resp.Header.Type != msgCreateSessionResp {
		t.Fatalf("type = %d, want Create Session Response", resp.Header.Type)
	}
	return causeOf(resp.IEs)
}

func TestInvalidIMSIRejected(t *testing.T) {
	r := newRigYAML(t, config.ModeSimple1a, 0, "  strict_imsi_validation: true\n", nil)
	r.sgw.send(r.proxy, createReq(1, "00101")) // too short for an IMSI
	if got := causeFromReject(t, r); got != causeInvalidMsgFormat {
		t.Fatalf("cause = %d, want %d", got, causeInvalidMsgFormat)
	}
	if _, ok := r.pgw.recvWithin(100 * time.Millisecond); ok {
		t.Fatal("invalid IMSI was forwarded")
	}

	r.sgw.send(r.proxy, createReq(2, testIMSI))
	if fwd := r.pgw.recv(); fwd.Header.Type != msgCreateSessionRequest {
		t.Fatalf("valid IMSI not forwarded: %+v", fwd.Header)
	}
}

func TestPLMNAllowlist(t *testing.T) {
	r := newRigYAML(t, config.ModeSimple1a, 0, "  allowed_plmns: [\"99999\"]\n", nil)
	r.sgw.send(r.proxy, createReq(1, testIMSI))
	if got := causeFromReject(t, r); got != causeRequestRejected {
		t.Fatalf("cause = %d, want %d", got, causeRequestRejected)
	}
	if _, ok := r.pgw.recvWithin(100 * time.Millisecond); ok {
		t.Fatal("IMSI outside allowed PLMNs was forwarded")
	}
}

func TestMalformedDropAccounting(t *testing.T) {
	r := newRig(t, config.ModeSimple1a, 0, nil)
	if _, err := r.sgw.conn.WriteToUDPAddrPort([]byte{0x40, 32, 0, 1}, r.proxy); err != nil {
		t.Fatal(err)
	}
	waitFor(t, "malformed drop", func() bool { return r.eng.Stats.Dropped.Load() == 1 })
}

func answerEcho(r *rig, req *message.Generic, recovery uint8) {
	r.pgw.send(r.proxy, message.NewEchoResponse(req.Header.SequenceNumber, ie.NewRecovery(recovery)))
}

// recvSkippingEcho returns the next message of wantType on ep, answering any
// Echo Request on the way with recovery.
func recvSkippingEcho(t *testing.T, r *rig, ep *endpoint, wantType uint8, recovery uint8) *message.Generic {
	t.Helper()
	deadline := time.Now().Add(3 * time.Second)
	for time.Now().Before(deadline) {
		g, ok := ep.recvWithin(500 * time.Millisecond)
		if !ok {
			continue
		}
		switch g.Header.Type {
		case wantType:
			return g
		case msgEchoRequest:
			if ep == r.pgw {
				answerEcho(r, g, recovery)
			}
		}
	}
	t.Fatalf("timeout waiting for message type %d", wantType)
	return nil
}

func TestPeerRestartPurgesSessions(t *testing.T) {
	r := newRigHosts(t, "127.0.0.2", config.ModeSimple1b, 0, "  echo_interval: 40ms\n", func(o *Options) {
		o.PathTick = 10 * time.Millisecond
		o.EchoTimeout = time.Second
	})
	r.sgw.send(r.proxy, createReq(1, testIMSI))
	fwd := recvSkippingEcho(t, r, r.pgw, msgCreateSessionRequest, 7)
	top, _ := fteids(t, fwd)
	r.pgw.send(r.proxy, createResp(top.TEIDGREKey, fwd.Header.SequenceNumber))
	recvSkippingEcho(t, r, r.sgw, msgCreateSessionResp, 0)
	if r.eng.Sessions() != 1 {
		t.Fatalf("sessions = %d, want 1", r.eng.Sessions())
	}

	// The PGW keeps answering Echo with Recovery 7 for a while: no restart.
	end := time.Now().Add(150 * time.Millisecond)
	for time.Now().Before(end) {
		if g, ok := r.pgw.recvWithin(50 * time.Millisecond); ok && g.Header.Type == msgEchoRequest {
			answerEcho(r, g, 7)
		}
	}
	if r.eng.Sessions() != 1 || r.eng.Stats.PeerRestarts.Load() != 0 {
		t.Fatalf("stable recovery must not purge (sessions=%d restarts=%d)",
			r.eng.Sessions(), r.eng.Stats.PeerRestarts.Load())
	}

	// Recovery changes: the PGW restarted. Its sessions are purged and the
	// SGW is told to delete the bearers.
	for deadline := time.Now().Add(3 * time.Second); r.eng.Sessions() != 0 && time.Now().Before(deadline); {
		if g, ok := r.pgw.recvWithin(50 * time.Millisecond); ok && g.Header.Type == msgEchoRequest {
			answerEcho(r, g, 8)
		}
	}
	if r.eng.Sessions() != 0 || r.eng.Stats.PeerRestarts.Load() != 1 || r.eng.Stats.Purged.Load() != 1 {
		t.Fatalf("sessions=%d restarts=%d purged=%d, want 0/1/1",
			r.eng.Sessions(), r.eng.Stats.PeerRestarts.Load(), r.eng.Stats.Purged.Load())
	}
	recvSkippingEcho(t, r, r.sgw, msgDeleteBearerReq, 0)
	if g, ok := r.pgw.recvWithin(100 * time.Millisecond); ok && g.Header.Type == msgDeleteSessionReq {
		t.Fatal("restarted PGW must not be sent a Delete Session Request")
	}
}

func TestEchoRequestAnsweredWithProxyRecovery(t *testing.T) {
	r := newRig(t, config.ModeSimple1a, 0, func(o *Options) { o.Recovery = 42 })
	r.sgw.send(r.proxy, message.NewEchoRequest(5, ie.NewRecovery(1)))
	resp := r.sgw.recv()
	rec, ok := recoveryOf(resp.IEs)
	if resp.Header.Type != msgEchoResponse || !ok || rec != 42 {
		t.Fatalf("echo response %+v recovery=%d ok=%v", resp.Header, rec, ok)
	}
}
