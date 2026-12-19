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

const (
	testIMSI = "001010123456789"
	testAPN  = "internet.example"
)

// endpoint is a loopback UDP socket playing the SGW or PGW.
type endpoint struct {
	t    *testing.T
	conn *net.UDPConn
}

func newEndpoint(t *testing.T) *endpoint { return newEndpointOn(t, "127.0.0.1") }

// newEndpointOn binds the endpoint to a specific loopback address so tests can
// give the SGW and PGW different IPs.
func newEndpointOn(t *testing.T, host string) *endpoint {
	t.Helper()
	c, err := net.ListenUDP("udp", &net.UDPAddr{IP: net.ParseIP(host)})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { c.Close() })
	return &endpoint{t: t, conn: c}
}

func (e *endpoint) addr() netip.AddrPort {
	return normalize(e.conn.LocalAddr().(*net.UDPAddr).AddrPort())
}

func (e *endpoint) send(to netip.AddrPort, m message.Message) {
	e.t.Helper()
	b, err := message.Marshal(m)
	if err != nil {
		e.t.Fatal(err)
	}
	if _, err := e.conn.WriteToUDPAddrPort(b, to); err != nil {
		e.t.Fatal(err)
	}
}

func (e *endpoint) recvWithin(d time.Duration) (*message.Generic, bool) {
	e.t.Helper()
	buf := make([]byte, 4096)
	_ = e.conn.SetReadDeadline(time.Now().Add(d))
	n, _, err := e.conn.ReadFromUDPAddrPort(buf)
	if err != nil {
		return nil, false
	}
	g, err := message.ParseGeneric(buf[:n])
	if err != nil {
		e.t.Fatal(err)
	}
	return g, true
}

func (e *endpoint) recv() *message.Generic {
	e.t.Helper()
	g, ok := e.recvWithin(2 * time.Second)
	if !ok {
		e.t.Fatal("timeout waiting for message")
	}
	return g
}

type rig struct {
	eng      *Engine
	proxy    netip.AddrPort
	sgw, pgw *endpoint
}

func newRig(t *testing.T, mode string, maxSessions int, opts func(*Options)) *rig {
	t.Helper()
	return newRigYAML(t, mode, maxSessions, "", opts)
}

// newRigYAML is newRig with extra top-level YAML (e.g. a listeners block).
func newRigYAML(t *testing.T, mode string, maxSessions int, extra string, opts func(*Options)) *rig {
	t.Helper()
	return newRigHosts(t, "127.0.0.1", mode, maxSessions, extra, opts)
}

// newRigHosts is newRigYAML with the SGW bound to sgwHost.
func newRigHosts(t *testing.T, sgwHost, mode string, maxSessions int, extra string, opts func(*Options)) *rig {
	t.Helper()
	sgw, pgw := newEndpointOn(t, sgwHost), newEndpoint(t)
	yml := fmt.Sprintf(`
mode: %s
backends:
  - name: pgw-a
    control: "%s"
    user_plane: 198.51.100.2
routes:
  - imsi_prefix: "00101"
    backend: pgw-a
security:
  max_sessions: %d
%s
`, mode, pgw.addr(), maxSessions, extra)
	c, err := config.Parse([]byte(yml))
	if err != nil {
		t.Fatal(err)
	}
	cc := config.Compile(c)
	conn, err := net.ListenUDP("udp", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
	if err != nil {
		t.Fatal(err)
	}
	o := Options{Config: func() *config.CompiledConfig { return cc }}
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
	return &rig{eng: eng, proxy: normalize(conn.LocalAddr().(*net.UDPAddr).AddrPort()), sgw: sgw, pgw: pgw}
}

const (
	sgwCTEID, sgwUTEID uint32 = 0x1111, 0x2222
	pgwCTEID, pgwUTEID uint32 = 0x3333, 0x4444
)

func createReq(seq uint32, imsi string) message.Message {
	return message.NewCreateSessionRequest(0, seq,
		ie.NewIMSI(imsi),
		ie.NewAccessPointName(testAPN),
		ie.NewFullyQualifiedTEID(gtpv2.IFTypeS5S8SGWGTPC, sgwCTEID, "192.0.2.1", ""),
		ie.NewBearerContext(
			ie.NewEPSBearerID(5),
			ie.NewFullyQualifiedTEID(gtpv2.IFTypeS5S8SGWGTPU, sgwUTEID, "192.0.2.2", "").WithInstance(2),
		),
	)
}

func createResp(teid, seq uint32) message.Message {
	return message.NewCreateSessionResponse(teid, seq,
		ie.NewCause(gtpv2.CauseRequestAccepted, 0, 0, 0, nil),
		ie.NewFullyQualifiedTEID(gtpv2.IFTypeS5S8PGWGTPC, pgwCTEID, "198.51.100.1", "").WithInstance(1),
		ie.NewBearerContext(
			ie.NewEPSBearerID(5),
			ie.NewFullyQualifiedTEID(gtpv2.IFTypeS5S8PGWGTPU, pgwUTEID, "198.51.100.2", "").WithInstance(2),
		),
	)
}

// fteids returns the top-level and bearer-context F-TEIDs of a message.
func fteids(t *testing.T, g *message.Generic) (top, bearer *ie.FullyQualifiedTEIDFields) {
	t.Helper()
	for _, i := range g.IEs {
		switch i.Type {
		case ie.FullyQualifiedTEID:
			top, _ = i.FullyQualifiedTEID()
		case ie.BearerContext:
			inner, err := i.BearerContext()
			if err != nil {
				t.Fatal(err)
			}
			for _, j := range inner {
				if j.Type == ie.FullyQualifiedTEID {
					bearer, _ = j.FullyQualifiedTEID()
				}
			}
		}
	}
	return top, bearer
}

func TestMode1APassthrough(t *testing.T) {
	r := newRig(t, config.ModeSimple1a, 0, nil)
	r.sgw.send(r.proxy, createReq(77, testIMSI))

	fwd := r.pgw.recv()
	if fwd.Header.Type != msgCreateSessionRequest || fwd.Header.TEID != 0 {
		t.Fatalf("unexpected forward header: %+v", fwd.Header)
	}
	top, bearer := fteids(t, fwd)
	if top.TEIDGREKey != sgwCTEID || top.IPv4Address.String() != "192.0.2.1" {
		t.Fatalf("C F-TEID rewritten in 1A: %+v", top)
	}
	if bearer.TEIDGREKey != sgwUTEID || bearer.IPv4Address.String() != "192.0.2.2" {
		t.Fatalf("U F-TEID rewritten in 1A: %+v", bearer)
	}

	// The PGW replies to the proxy with the sequence number it received.
	r.pgw.send(r.proxy, createResp(sgwCTEID, fwd.Header.SequenceNumber))
	resp := r.sgw.recv()
	if resp.Header.Type != msgCreateSessionResp || resp.Header.TEID != sgwCTEID || resp.Header.SequenceNumber != 77 {
		t.Fatalf("unexpected response header: %+v", resp.Header)
	}
	top, bearer = fteids(t, resp)
	if top.TEIDGREKey != pgwCTEID || top.IPv4Address.String() != "198.51.100.1" ||
		bearer.TEIDGREKey != pgwUTEID || bearer.IPv4Address.String() != "198.51.100.2" {
		t.Fatalf("PGW F-TEIDs altered in 1A: %+v %+v", top, bearer)
	}
	if r.eng.Sessions() != 0 {
		t.Fatal("1A must not keep session state")
	}
}

func TestMode1BLifecycle(t *testing.T) {
	r := newRig(t, config.ModeSimple1b, 0, nil)
	r.sgw.send(r.proxy, createReq(1, testIMSI))

	fwd := r.pgw.recv()
	top, bearer := fteids(t, fwd)
	if top.IPv4Address.String() != "127.0.0.1" || top.TEIDGREKey == sgwCTEID || top.TEIDGREKey == 0 {
		t.Fatalf("C F-TEID not anchored at proxy: %+v", top)
	}
	if bearer.TEIDGREKey != sgwUTEID || bearer.IPv4Address.String() != "192.0.2.2" {
		t.Fatalf("U-plane F-TEID must stay untouched: %+v", bearer)
	}
	pgwFacing := top.TEIDGREKey

	r.pgw.send(r.proxy, createResp(pgwFacing, fwd.Header.SequenceNumber))
	resp := r.sgw.recv()
	if resp.Header.TEID != sgwCTEID || resp.Header.SequenceNumber != 1 {
		t.Fatalf("bad response header: %+v", resp.Header)
	}
	top, bearer = fteids(t, resp)
	if top.IPv4Address.String() != "127.0.0.1" || top.TEIDGREKey == pgwCTEID {
		t.Fatalf("PGW C F-TEID not anchored at proxy: %+v", top)
	}
	if bearer.TEIDGREKey != pgwUTEID || bearer.IPv4Address.String() != "198.51.100.2" {
		t.Fatalf("PGW U-plane F-TEID must stay untouched: %+v", bearer)
	}
	sgwFacing := top.TEIDGREKey
	if r.eng.Sessions() != 1 {
		t.Fatalf("sessions = %d, want 1", r.eng.Sessions())
	}

	// Modify Bearer: SGW -> proxy -> PGW.
	r.sgw.send(r.proxy, message.NewModifyBearerRequest(sgwFacing, 2,
		ie.NewFullyQualifiedTEID(gtpv2.IFTypeS5S8SGWGTPC, 0x5555, "192.0.2.1", ""),
		ie.NewBearerContext(ie.NewEPSBearerID(5),
			ie.NewFullyQualifiedTEID(gtpv2.IFTypeS5S8SGWGTPU, 0x6666, "192.0.2.3", "").WithInstance(1)),
	))
	mb := r.pgw.recv()
	if mb.Header.TEID != pgwCTEID {
		t.Fatalf("Modify Bearer TEID = %#x, want PGW C-TEID", mb.Header.TEID)
	}
	top, bearer = fteids(t, mb)
	if top.TEIDGREKey != pgwFacing || top.IPv4Address.String() != "127.0.0.1" {
		t.Fatalf("sender F-TEID not anchored: %+v", top)
	}
	if bearer.TEIDGREKey != 0x6666 || bearer.IPv4Address.String() != "192.0.2.3" {
		t.Fatalf("bearer F-TEID touched: %+v", bearer)
	}
	r.pgw.send(r.proxy, message.NewModifyBearerResponse(pgwFacing, mb.Header.SequenceNumber,
		ie.NewCause(gtpv2.CauseRequestAccepted, 0, 0, 0, nil)))
	if got := r.sgw.recv(); got.Header.TEID != 0x5555 || got.Header.SequenceNumber != 2 {
		t.Fatalf("Modify Bearer response header: %+v", got.Header)
	}

	// Delete Session removes the session after the accepted response.
	r.sgw.send(r.proxy, message.NewDeleteSessionRequest(sgwFacing, 3, ie.NewEPSBearerID(5)))
	ds := r.pgw.recv()
	if ds.Header.TEID != pgwCTEID {
		t.Fatalf("Delete Session TEID = %#x", ds.Header.TEID)
	}
	r.pgw.send(r.proxy, message.NewDeleteSessionResponse(pgwFacing, ds.Header.SequenceNumber,
		ie.NewCause(gtpv2.CauseRequestAccepted, 0, 0, 0, nil)))
	r.sgw.recv()
	if r.eng.Sessions() != 0 {
		t.Fatalf("sessions = %d after delete", r.eng.Sessions())
	}

	// A late request for the deleted session is answered locally.
	r.sgw.send(r.proxy, message.NewDeleteSessionRequest(sgwFacing, 4, ie.NewEPSBearerID(5)))
	rej := r.sgw.recv()
	if causeOf(rej.IEs) != causeContextNotFound {
		t.Fatalf("cause = %d, want context not found", causeOf(rej.IEs))
	}
}

func TestMode1BPGWInitiated(t *testing.T) {
	r := newRig(t, config.ModeSimple1b, 0, nil)
	r.sgw.send(r.proxy, createReq(1, testIMSI))
	fwd := r.pgw.recv()
	top, _ := fteids(t, fwd)
	pgwFacing := top.TEIDGREKey
	r.pgw.send(r.proxy, createResp(pgwFacing, fwd.Header.SequenceNumber))
	resp := r.sgw.recv()
	top, _ = fteids(t, resp)

	r.pgw.send(r.proxy, message.NewDeleteBearerRequest(pgwFacing, 9, ie.NewEPSBearerID(5)))
	got := r.sgw.recv()
	if got.Header.Type != message.MsgTypeDeleteBearerRequest || got.Header.TEID != sgwCTEID {
		t.Fatalf("PGW-initiated request header: %+v", got.Header)
	}
	r.sgw.send(r.proxy, message.NewDeleteBearerResponse(top.TEIDGREKey, got.Header.SequenceNumber,
		ie.NewCause(gtpv2.CauseRequestAccepted, 0, 0, 0, nil)))
	back := r.pgw.recv()
	if back.Header.TEID != pgwCTEID || back.Header.SequenceNumber != 9 {
		t.Fatalf("response to PGW: %+v", back.Header)
	}
}

func TestRejectNoRouteAndSpoof(t *testing.T) {
	r := newRig(t, config.ModeSimple1b, 0, nil)
	r.sgw.send(r.proxy, createReq(5, "999990000000001"))
	resp := r.sgw.recv()
	if causeOf(resp.IEs) != causeMissingAPN || resp.Header.TEID != sgwCTEID || resp.Header.SequenceNumber != 5 {
		t.Fatalf("no-route reject: cause=%d hdr=%+v", causeOf(resp.IEs), resp.Header)
	}

	// Establish a session, then spoof a request from a third endpoint.
	r.sgw.send(r.proxy, createReq(6, testIMSI))
	fwd := r.pgw.recv()
	top, _ := fteids(t, fwd)
	r.pgw.send(r.proxy, createResp(top.TEIDGREKey, fwd.Header.SequenceNumber))
	top, _ = fteids(t, &message.Generic{IEs: r.sgw.recv().IEs})
	evil := newEndpoint(t)
	evil.send(r.proxy, message.NewDeleteSessionRequest(top.TEIDGREKey, 1, ie.NewEPSBearerID(5)))
	if _, ok := r.pgw.recvWithin(150 * time.Millisecond); ok {
		t.Fatal("spoofed request was relayed")
	}
}

func TestSessionLimit(t *testing.T) {
	r := newRig(t, config.ModeSimple1b, 1, nil)
	r.sgw.send(r.proxy, createReq(1, testIMSI))
	r.pgw.recv()
	r.sgw.send(r.proxy, createReq(2, testIMSI))
	resp := r.sgw.recv()
	if causeOf(resp.IEs) != causeNoResources {
		t.Fatalf("cause = %d, want no resources", causeOf(resp.IEs))
	}
}

func TestRetransmissionAndExpiry(t *testing.T) {
	r := newRig(t, config.ModeSimple1b, 0, func(o *Options) { o.T3, o.N3 = 40*time.Millisecond, 2 })
	r.sgw.send(r.proxy, createReq(1, testIMSI))
	first := r.pgw.recv()
	// Proxy retransmits with the same sequence number while the PGW is silent.
	second := r.pgw.recv()
	if second.Header.SequenceNumber != first.Header.SequenceNumber {
		t.Fatal("retransmission must reuse the sequence number")
	}
	// Originator retransmission is absorbed (re-forwarded, no new transaction).
	r.sgw.send(r.proxy, createReq(1, testIMSI))
	r.pgw.recv()
	if r.eng.Stats.Duplicates.Load() == 0 {
		t.Fatal("duplicate not counted")
	}
	// After N3 retransmissions the transaction and its pending session expire.
	deadline := time.Now().Add(2 * time.Second)
	for r.eng.Transactions() != 0 || r.eng.Sessions() != 0 {
		if time.Now().After(deadline) {
			t.Fatalf("not expired: txns=%d sessions=%d", r.eng.Transactions(), r.eng.Sessions())
		}
		time.Sleep(10 * time.Millisecond)
	}
	if r.eng.Stats.Expired.Load() != 1 {
		t.Fatalf("expired = %d", r.eng.Stats.Expired.Load())
	}
}

func TestResponseReplayOnRetransmit(t *testing.T) {
	r := newRig(t, config.ModeSimple1a, 0, nil)
	r.sgw.send(r.proxy, createReq(8, testIMSI))
	fwd := r.pgw.recv()
	r.pgw.send(r.proxy, createResp(sgwCTEID, fwd.Header.SequenceNumber))
	r.sgw.recv()
	// SGW lost the response and retransmits: the cached answer is replayed
	// without bothering the PGW.
	r.sgw.send(r.proxy, createReq(8, testIMSI))
	if got := r.sgw.recv(); got.Header.Type != msgCreateSessionResp {
		t.Fatalf("expected replayed response, got type %d", got.Header.Type)
	}
	if _, ok := r.pgw.recvWithin(100 * time.Millisecond); ok {
		t.Fatal("retransmission reached the PGW")
	}
}

func TestEchoAndGarbage(t *testing.T) {
	r := newRig(t, config.ModeSimple1a, 0, nil)
	r.sgw.send(r.proxy, message.NewEchoRequest(3, ie.NewRecovery(1)))
	if got := r.sgw.recv(); got.Header.Type != msgEchoResponse || got.Header.SequenceNumber != 3 {
		t.Fatalf("echo response: %+v", got.Header)
	}
	_, _ = r.sgw.conn.WriteToUDPAddrPort([]byte{0x40, 0x20, 0x00}, r.proxy)
	if _, ok := r.sgw.recvWithin(100 * time.Millisecond); ok {
		t.Fatal("garbage must be dropped silently")
	}
}
