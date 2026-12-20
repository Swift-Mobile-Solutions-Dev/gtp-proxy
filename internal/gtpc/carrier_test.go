package gtpc

import (
	"context"
	"fmt"
	"net"
	"net/netip"
	"testing"
	"time"

	"github.com/Swift-Mobile-Solutions-Dev/gtp-proxy/internal/config"
	"github.com/wmnsk/go-gtp/gtpv2"
	"github.com/wmnsk/go-gtp/gtpv2/ie"
	"github.com/wmnsk/go-gtp/gtpv2/message"
)

func TestOCIRoundTrip(t *testing.T) {
	i := newOCI(0x01020304, 75, 10*time.Second)
	b, err := i.Marshal()
	if err != nil {
		t.Fatal(err)
	}
	parsed, err := ie.Parse(b)
	if err != nil {
		t.Fatal(err)
	}
	if parsed.Type != 180 {
		t.Fatalf("OCI IE type = %d, want 180", parsed.Type)
	}
	seq, red, validity, ok := parseOCI(parsed)
	if !ok || seq != 0x01020304 || red != 75 || validity != 10*time.Second {
		t.Fatalf("seq=%#x red=%d validity=%v ok=%v", seq, red, validity, ok)
	}
	if _, _, _, ok := parseOCI(ie.NewGroupedIE(ie.OverloadControlInformation)); ok {
		t.Fatal("OCI without children accepted")
	}
	if _, red, _, _ := parseOCI(newOCI(1, 250, time.Second)); red != 100 {
		t.Fatalf("metric not capped: %d", red)
	}
}

func TestEncodeTimer(t *testing.T) {
	for d, want := range map[time.Duration]time.Duration{
		0:                0 + 2*time.Second,
		3 * time.Second:  4 * time.Second, // rounds up
		10 * time.Second: 10 * time.Second,
		62 * time.Second: 62 * time.Second,
		90 * time.Second: 2 * time.Minute,
		25 * time.Minute: 25 * time.Minute,
		35 * time.Minute: 40 * time.Minute,  // coarser unit above 31 minutes
		48 * time.Hour:   310 * time.Minute, // capped, never "infinite"
	} {
		got, err := encodeTimer(d).EPCTimer()
		if err != nil || got != want {
			t.Errorf("encodeTimer(%v) = %v (%v), want %v", d, got, err, want)
		}
	}
}

// poolRig is a proxy routing 00101 to a pool of two backends at 127.0.0.2 and 127.0.0.3.
type poolRig struct {
	*rig
	pgw2 *endpoint
}

func newPoolRig(t *testing.T, mode, extra string, opts func(*Options)) *poolRig {
	t.Helper()
	sgw, pgw1, pgw2 := newEndpointAt(t, 1), newEndpointAt(t, 2), newEndpointAt(t, 3)
	yml := fmt.Sprintf(`
mode: %s
backends:
  - {name: pgw-a, control: "%s", user_plane: 198.51.100.2}
  - {name: pgw-b, control: "%s", user_plane: 198.51.100.3}
routes:
  - imsi_prefix: "00101"
    backends: [{name: pgw-a, priority: 0}, {name: pgw-b, priority: 1}]
%s
`, mode, pgw1.addr(), pgw2.addr(), extra)
	c, err := config.Parse([]byte(yml))
	if err != nil {
		t.Fatal(err)
	}
	cc := config.Compile(c)
	conn, err := net.ListenUDP("udp", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
	if err != nil {
		t.Fatal(err)
	}
	o := Options{Config: func() *config.CompiledConfig { return cc }, T3: 50 * time.Millisecond, N3: 2}
	if opts != nil {
		opts(&o)
	}
	eng, err := New(conn, o)
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan struct{})
	go func() { _ = eng.Run(ctx); close(done) }()
	t.Cleanup(func() { cancel(); <-done })
	return &poolRig{rig: &rig{eng: eng, proxy: normalize(conn.LocalAddr().(*net.UDPAddr).AddrPort()), sgw: sgw, pgw: pgw1}, pgw2: pgw2}
}

func causeIn(t *testing.T, g *message.Generic) uint8 {
	t.Helper()
	c := causeOf(g.IEs)
	if c == 0 {
		t.Fatal("no cause in response")
	}
	return c
}

func TestFailoverOnCreateSessionTimeout(t *testing.T) {
	for _, mode := range []string{config.ModeSimple1a, config.ModeSimple1b} {
		t.Run(mode, func(t *testing.T) {
			r := newPoolRig(t, mode, "", nil)
			r.sgw.send(r.proxy, createReq(5, testIMSI))

			first := r.pgw.recv() // primary receives it first and stays silent
			if first.Header.Type != msgCreateSessionRequest {
				t.Fatal("primary did not get the Create Session Request")
			}
			second := r.pgw2.recv() // moved to the next backend after T3
			if second.Header.Type != msgCreateSessionRequest {
				t.Fatalf("failover request type %d", second.Header.Type)
			}
			if i, _ := imsiOf(second); i != testIMSI {
				t.Fatalf("failover request lost the IMSI")
			}
			top, _ := fteids(t, second)
			if mode == config.ModeSimple1b && top.TEIDGREKey == sgwCTEID {
				t.Fatal("failover request must carry freshly rewritten F-TEIDs")
			}
			if r.eng.Health().Up("pgw-a", time.Now()) {
				t.Fatal("silent backend must be marked down")
			}

			teid := sgwCTEID
			if mode == config.ModeSimple1b {
				teid = top.TEIDGREKey
			}
			r.pgw2.send(r.proxy, createResp(teid, second.Header.SequenceNumber))
			resp := r.sgw.recv()
			if resp.Header.Type != msgCreateSessionResp || resp.Header.SequenceNumber != 5 || causeIn(t, resp) != 16 {
				t.Fatalf("SGW did not get the accepted response: %+v", resp.Header)
			}
			if _, ok := r.pgw.recvWithin(150 * time.Millisecond); ok {
				t.Fatal("primary must not be retried after failing over")
			}
			if mode == config.ModeSimple1b && r.eng.Sessions() != 1 {
				t.Fatalf("sessions = %d, want exactly the failed-over one", r.eng.Sessions())
			}

			// The next session skips the backend that is marked down.
			r.sgw.send(r.proxy, createReq(6, "001010123456780"))
			if g := r.pgw2.recv(); g.Header.Type != msgCreateSessionRequest {
				t.Fatal("second session not sent to the healthy backend")
			}
			if _, ok := r.pgw.recvWithin(100 * time.Millisecond); ok {
				t.Fatal("down backend must be skipped")
			}
		})
	}
}

func imsiOf(g *message.Generic) (string, bool) {
	i, _, ok := imsiAPN(g.IEs)
	return i, ok
}

func TestFailoverRecoversWhenBackendAnswers(t *testing.T) {
	r := newPoolRig(t, config.ModeSimple1a, "", nil)
	r.eng.Health().MarkDown("pgw-a", time.Hour, time.Now())
	r.sgw.send(r.proxy, createReq(1, testIMSI))
	r.pgw2.recv()
	// Any answer from pgw-a (e.g. an Echo Response being a response to a txn,
	// here a Create Session answer through a later request) marks it up again.
	r.eng.Health().MarkUp("pgw-a")
	r.sgw.send(r.proxy, createReq(2, "001010123456781"))
	if g := r.pgw.recv(); g.Header.Type != msgCreateSessionRequest {
		t.Fatal("recovered primary not preferred again")
	}
}

func TestAllBackendsTimeOut(t *testing.T) {
	r := newPoolRig(t, config.ModeSimple1b, "", nil)
	r.sgw.send(r.proxy, createReq(5, testIMSI))
	r.pgw.recv()
	r.pgw2.recv()
	// Nothing answers: the last backend is retransmitted then the transaction
	// expires and no session is left behind.
	deadline := time.Now().Add(2 * time.Second)
	for r.eng.Transactions() != 0 || r.eng.Sessions() != 0 {
		if time.Now().After(deadline) {
			t.Fatalf("leak: txns=%d sessions=%d", r.eng.Transactions(), r.eng.Sessions())
		}
		time.Sleep(20 * time.Millisecond)
	}
	if r.eng.Health().Up("pgw-b", time.Now()) {
		t.Fatal("expired backend must be marked down")
	}
}

func TestBackendOCIShedsCreateSession(t *testing.T) {
	r := newPoolRig(t, config.ModeSimple1a, "", nil)
	// pgw-a answers with an OCI asking for a 100% reduction.
	r.sgw.send(r.proxy, createReq(1, testIMSI))
	req := r.pgw.recv()
	resp := createResp(sgwCTEID, req.Header.SequenceNumber)
	g := resp.(*message.CreateSessionResponse)
	g.AdditionalIEs = append(g.AdditionalIEs, newOCI(7, 100, time.Minute))
	r.pgw.send(r.proxy, g)
	relayed := r.sgw.recv()
	for _, i := range relayed.IEs {
		if i.Type == ie.OverloadControlInformation {
			t.Fatal("backend OCI leaked to the SGW")
		}
	}
	if r.eng.Health().Reduction("pgw-a", time.Now()) != 100 {
		t.Fatal("backend OCI not recorded")
	}

	// With pgw-a fully overloaded, new sessions go to pgw-b.
	r.eng.Health().SetRand(func() float64 { return 0 })
	r.sgw.send(r.proxy, createReq(2, "001010123456781"))
	if g := r.pgw2.recv(); g.Header.Type != msgCreateSessionRequest {
		t.Fatal("overloaded backend not bypassed")
	}
	if _, ok := r.pgw.recvWithin(100 * time.Millisecond); ok {
		t.Fatal("overloaded backend received a new session")
	}

	// If every backend sheds, the request is refused with No resources.
	r.eng.Health().ObserveOCI("pgw-b", 1, 100, time.Minute, time.Now())
	r.sgw.send(r.proxy, createReq(3, "001010123456782"))
	rej := r.sgw.recv()
	if rej.Header.Type != msgCreateSessionResp || causeIn(t, rej) != causeNoResources {
		t.Fatalf("expected cause 73, got %+v", rej.Header)
	}
}

func TestProxyEmitsOCIWhenSessionTableFull(t *testing.T) {
	r := newPoolRig(t, config.ModeSimple1b, "security:\n  max_sessions: 4\noverload:\n  emit_oci: true\n  session_utilization_pct: 50\n", nil)
	// Fill the table to 100% so every following response carries OCI.
	for i := 0; i < 4; i++ {
		imsi := fmt.Sprintf("00101012345678%d", i)
		r.sgw.send(r.proxy, createReq(uint32(10+i), imsi))
		req := r.pgw.recv()
		top, _ := fteids(t, req)
		r.pgw.send(r.proxy, createResp(top.TEIDGREKey, req.Header.SequenceNumber))
		resp := r.sgw.recv()
		var found bool
		for _, x := range resp.IEs {
			if x.Type == ie.OverloadControlInformation {
				found = true
			}
		}
		// Utilisation reaches 50% with the 2nd session (1 -> 25%, 2 -> 50%).
		if i >= 1 && !found {
			t.Fatalf("response %d lacks OCI at %d%% utilisation", i, (i+1)*25)
		}
		if i == 0 && found {
			t.Fatal("OCI emitted below the threshold")
		}
	}
	// The table is full: a further request is rejected, and says so with OCI.
	r.sgw.send(r.proxy, createReq(99, "001010123456799"))
	rej := r.sgw.recv()
	if causeIn(t, rej) != causeNoResources {
		t.Fatalf("cause = %d", causeOf(rej.IEs))
	}
	var oci *ie.IE
	for _, x := range rej.IEs {
		if x.Type == ie.OverloadControlInformation {
			oci = x
		}
	}
	if oci == nil {
		t.Fatal("reject lacks OCI")
	}
	seq, red, validity, ok := parseOCI(oci)
	if !ok || red != 100 || validity != 10*time.Second || seq == 0 {
		t.Fatalf("seq=%d reduction=%d validity=%v", seq, red, validity)
	}
}

func TestNoOCIWhenDisabled(t *testing.T) {
	r := newPoolRig(t, config.ModeSimple1b, "security:\n  max_sessions: 1\n", nil)
	r.sgw.send(r.proxy, createReq(1, testIMSI))
	req := r.pgw.recv()
	top, _ := fteids(t, req)
	r.pgw.send(r.proxy, createResp(top.TEIDGREKey, req.Header.SequenceNumber))
	for _, x := range r.sgw.recv().IEs {
		if x.Type == ie.OverloadControlInformation {
			t.Fatal("OCI emitted although overload.emit_oci is off")
		}
	}
}

func TestDrainingRejectsNewSessionsOnly(t *testing.T) {
	r := newPoolRig(t, config.ModeSimple1b, "", nil)
	r.sgw.send(r.proxy, createReq(1, testIMSI))
	req := r.pgw.recv()
	top, _ := fteids(t, req)
	r.pgw.send(r.proxy, createResp(top.TEIDGREKey, req.Header.SequenceNumber))
	established := r.sgw.recv()
	sgwFacing, _ := fteids(t, established)

	r.eng.SetDraining(true)
	if !r.eng.Draining() {
		t.Fatal("not draining")
	}
	r.sgw.send(r.proxy, createReq(2, "001010123456781"))
	rej := r.sgw.recv()
	if rej.Header.Type != msgCreateSessionResp || causeIn(t, rej) != causeNoResources || rej.Header.SequenceNumber != 2 {
		t.Fatalf("new session during drain: %+v", rej.Header)
	}
	if _, ok := r.pgw.recvWithin(100 * time.Millisecond); ok {
		t.Fatal("rejected session reached the backend")
	}

	// Mid-session signalling of the existing session still works.
	r.sgw.send(r.proxy, message.NewModifyBearerRequest(sgwFacing.TEIDGREKey, 3,
		ie.NewBearerContext(ie.NewEPSBearerID(5))))
	if mb := r.pgw.recv(); mb.Header.Type != message.MsgTypeModifyBearerRequest {
		t.Fatalf("Modify Bearer not relayed while draining: %d", mb.Header.Type)
	}
	r.sgw.send(r.proxy, message.NewDeleteSessionRequest(sgwFacing.TEIDGREKey, 4, ie.NewEPSBearerID(5)))
	del := r.pgw.recv()
	if del.Header.Type != msgDeleteSessionReq {
		t.Fatalf("Delete Session not relayed while draining: %d", del.Header.Type)
	}
	r.pgw.send(r.proxy, message.NewDeleteSessionResponse(top.TEIDGREKey, del.Header.SequenceNumber,
		ie.NewCause(gtpv2.CauseRequestAccepted, 0, 0, 0, nil)))
	r.sgw.recv()
	if r.eng.Sessions() != 0 {
		t.Fatalf("sessions after delete = %d", r.eng.Sessions())
	}
	// Echo keeps being answered.
	r.sgw.send(r.proxy, message.NewEchoRequest(9, ie.NewRecovery(1)))
	if e := r.sgw.recv(); e.Header.Type != msgEchoResponse {
		t.Fatal("no Echo Response while draining")
	}

	r.eng.SetDraining(false)
	r.sgw.send(r.proxy, createReq(5, "001010123456782"))
	if g := r.pgw.recv(); g.Header.Type != msgCreateSessionRequest {
		t.Fatal("session refused after drain cleared")
	}
}

func TestMultiSocketReplyAffinity(t *testing.T) {
	sgw := newEndpointAt(t, 1)
	cfg := mustCompile(t, "mode: simple-1a\nbackends: [{name: a, control: '127.0.0.2:2123'}]\nroutes: [{imsi_prefix: '00101', backend: a}]\n")
	c1, c2 := listenAt(t, 1), listenAt(t, 3)
	eng, err := New(c1, Options{Config: func() *config.CompiledConfig { return cfg }, ExtraConns: []*net.UDPConn{c2}})
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan struct{})
	go func() { _ = eng.Run(ctx); close(done) }()
	t.Cleanup(func() { cancel(); <-done })

	for _, c := range []*net.UDPConn{c1, c2} {
		b, _ := message.Marshal(message.NewEchoRequest(1, ie.NewRecovery(1)))
		to := c.LocalAddr().(*net.UDPAddr).AddrPort()
		if _, err := sgw.conn.WriteToUDPAddrPort(b, to); err != nil {
			t.Fatal(err)
		}
		buf := make([]byte, 512)
		_ = sgw.conn.SetReadDeadline(time.Now().Add(2 * time.Second))
		_, from, err := sgw.conn.ReadFromUDPAddrPort(buf)
		if err != nil {
			t.Fatalf("no Echo Response for %v: %v", to, err)
		}
		if from.Addr() != to.Addr() {
			t.Fatalf("reply to %v came from %v: replies must leave through the receiving socket", to, from)
		}
	}
}

func listenAt(t *testing.T, last byte) *net.UDPConn {
	t.Helper()
	c, err := net.ListenUDP("udp", &net.UDPAddr{IP: net.IPv4(127, 0, 0, last), Port: 0})
	if err != nil {
		t.Fatal(err)
	}
	return c
}

func mustCompile(t *testing.T, y string) *config.CompiledConfig {
	t.Helper()
	c, err := config.Parse([]byte(y))
	if err != nil {
		t.Fatal(err)
	}
	return config.Compile(c)
}

func TestAdvertiseFamilySelection(t *testing.T) {
	cc := mustCompile(t, `
mode: simple-1b
listeners:
  gtp-c-advertise: 192.0.2.1
  gtp-c-advertise-v6: 2001:db8::1
  gtp-u-advertise: 192.0.2.2
  gtp-u-advertise-v6: 2001:db8::2
backends: [{name: a, control: '127.0.0.2:2123'}]
routes: [{imsi_prefix: '00101', backend: a}]
`)
	conn := listenAt(t, 1)
	defer conn.Close()
	e, _ := New(conn, Options{Config: func() *config.CompiledConfig { return cc }})
	v4, v6 := netip.MustParseAddr("198.51.100.1"), netip.MustParseAddr("2001:db8:ffff::1")
	for _, c := range []struct {
		fn   func(*config.CompiledConfig, netip.Addr) (netip.Addr, bool)
		to   netip.Addr
		want string
	}{
		{e.advertise, v4, "192.0.2.1"}, {e.advertise, v6, "2001:db8::1"},
		{e.advertiseU, v4, "192.0.2.2"}, {e.advertiseU, v6, "2001:db8::2"},
	} {
		if got, ok := c.fn(cc, c.to); !ok || got.String() != c.want {
			t.Errorf("toward %v: %v %v, want %s", c.to, got, ok, c.want)
		}
	}
}
