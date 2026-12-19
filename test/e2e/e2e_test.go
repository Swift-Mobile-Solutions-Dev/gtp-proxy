package e2e

import (
	"fmt"
	"net/netip"
	"syscall"
	"testing"
	"time"

	"github.com/wmnsk/go-gtp/gtpv2"
	"github.com/wmnsk/go-gtp/gtpv2/ie"
	"github.com/wmnsk/go-gtp/gtpv2/message"
)

const (
	sgwC, sgwU uint32 = 0x1111, 0x2222
	pgwC, pgwU uint32 = 0x3333, 0x4444

	apnInternet = "internet.example"
	apnIMS      = "ims.example"

	defaultRoutes = `
  - imsi_prefix: "00101"
    backend: pgw-a
  - imsi_prefix: "00101"
    apn: ims.example
    backend: pgw-b
  - imsi_prefix: "99999"
    backend: pgw-b
`
)

// topo is one SGW and two PGWs on loopback.
type topo struct {
	sgw, a, b *node
}

func newTopo(t *testing.T) *topo {
	t.Helper()
	return &topo{sgw: newNode(t, sgwIP), a: newNode(t, pgwAIP), b: newNode(t, pgwBIP)}
}

// yaml renders a proxy config for this topology.
func (tp *topo) yaml(pt ports, mode, routes, peers string) string {
	return fmt.Sprintf(`
mode: %s
listeners:
  gtp-c: "127.0.0.1:%d"
  gtp-u: "127.0.0.1:%d"
  admin: "127.0.0.1:%d"
backends:
  - name: pgw-a
    control: "%s"
    user_plane: %s
  - name: pgw-b
    control: "%s"
    user_plane: %s
routes:%s
peers:%s
`, mode, pt.gtpc, pt.gtpu, pt.admin, tp.a.ctl, pgwAIP, tp.b.ctl, pgwBIP, routes, peers)
}

func (tp *topo) start(t *testing.T, mode, routes, peers string) *proxy {
	t.Helper()
	return startProxy(t, func(pt ports) string { return tp.yaml(pt, mode, routes, peers) })
}

// session is one established PDN connection as seen from both sides.
type session struct {
	pgw   *node
	toPGW fteids // F-TEIDs the PGW received in the Create Session Request
	toSGW fteids // F-TEIDs the SGW received in the Create Session Response
}

type fteids struct{ c, u *ie.FullyQualifiedTEIDFields }

func parseFTEIDs(t *testing.T, g *message.Generic) fteids {
	t.Helper()
	var f fteids
	for _, i := range g.IEs {
		switch i.Type {
		case ie.FullyQualifiedTEID:
			f.c, _ = i.FullyQualifiedTEID()
		case ie.BearerContext:
			inner, err := i.BearerContext()
			if err != nil {
				t.Fatal(err)
			}
			for _, j := range inner {
				if j.Type == ie.FullyQualifiedTEID {
					f.u, _ = j.FullyQualifiedTEID()
				}
			}
		}
	}
	if f.c == nil || f.u == nil {
		t.Fatalf("message type %d lacks C/U F-TEIDs: %+v", g.Header.Type, f)
	}
	return f
}

func causeOf(g *message.Generic) uint8 {
	for _, i := range g.IEs {
		if i.Type == ie.Cause && len(i.Payload) > 0 {
			return i.Payload[0]
		}
	}
	return 0
}

// sendCreate sends a Create Session Request from the SGW.
func (tp *topo) sendCreate(p *proxy, seq uint32, imsi, apn string, c, u uint32) {
	tp.sgw.send(p.addr, message.NewCreateSessionRequest(0, seq,
		ie.NewIMSI(imsi),
		ie.NewAccessPointName(apn),
		ie.NewFullyQualifiedTEID(gtpv2.IFTypeS5S8SGWGTPC, c, sgwIP, ""),
		ie.NewBearerContext(
			ie.NewEPSBearerID(5),
			ie.NewFullyQualifiedTEID(gtpv2.IFTypeS5S8SGWGTPU, u, sgwIP, "").WithInstance(2),
		),
	))
}

// attach runs a full Create Session exchange through the proxy and checks the
// request reached want.
func (tp *topo) attach(t *testing.T, p *proxy, want *node, seq uint32, imsi, apn string, c, u uint32) *session {
	t.Helper()
	tp.sendCreate(p, seq, imsi, apn, c, u)
	fwd := want.recv()
	if fwd.Header.Type != message.MsgTypeCreateSessionRequest {
		t.Fatalf("%s got message type %d, want Create Session Request", want.ip, fwd.Header.Type)
	}
	s := &session{pgw: want, toPGW: parseFTEIDs(t, fwd)}
	want.send(p.addr, message.NewCreateSessionResponse(s.toPGW.c.TEIDGREKey, fwd.Header.SequenceNumber,
		ie.NewCause(gtpv2.CauseRequestAccepted, 0, 0, 0, nil),
		ie.NewFullyQualifiedTEID(gtpv2.IFTypeS5S8PGWGTPC, pgwC, want.ip, "").WithInstance(1),
		ie.NewBearerContext(
			ie.NewEPSBearerID(5),
			ie.NewFullyQualifiedTEID(gtpv2.IFTypeS5S8PGWGTPU, pgwU, want.ip, "").WithInstance(2),
		),
	))
	resp := tp.sgw.recv()
	if resp.Header.Type != message.MsgTypeCreateSessionResponse || resp.Header.SequenceNumber != seq ||
		resp.Header.TEID != c || causeOf(resp) != gtpv2.CauseRequestAccepted {
		t.Fatalf("bad Create Session Response: %+v cause=%d", resp.Header, causeOf(resp))
	}
	s.toSGW = parseFTEIDs(t, resp)
	return s
}

// detach deletes the session via the proxy (Modes 1B and Full).
func (tp *topo) detach(t *testing.T, p *proxy, s *session, seq uint32) {
	t.Helper()
	tp.sgw.send(p.addr, message.NewDeleteSessionRequest(s.toSGW.c.TEIDGREKey, seq, ie.NewEPSBearerID(5)))
	ds := s.pgw.recv()
	if ds.Header.Type != message.MsgTypeDeleteSessionRequest || ds.Header.TEID != pgwC {
		t.Fatalf("PGW got %+v, want Delete Session Request for its C-TEID", ds.Header)
	}
	s.pgw.send(p.addr, message.NewDeleteSessionResponse(s.toPGW.c.TEIDGREKey, ds.Header.SequenceNumber,
		ie.NewCause(gtpv2.CauseRequestAccepted, 0, 0, 0, nil)))
	if r := tp.sgw.recv(); r.Header.Type != message.MsgTypeDeleteSessionResponse || r.Header.SequenceNumber != seq {
		t.Fatalf("SGW got %+v, want Delete Session Response", r.Header)
	}
}

func (p *proxy) sessions() int { return int(p.metric("gtp_active_sessions")) }

func (p *proxy) uAddr() netip.AddrPort {
	return netip.MustParseAddrPort(fmt.Sprintf("127.0.0.1:%d", p.ports.gtpu))
}

// TestSimpleModes covers Mode 1A (C-plane passthrough) and 1B (C-plane
// anchored): IMSI/APN breakout to two PGWs and a GTP-U path that bypasses the
// proxy.
func TestSimpleModes(t *testing.T) {
	for _, mode := range []string{"simple-1a", "simple-1b"} {
		t.Run(mode, func(t *testing.T) {
			tp := newTopo(t)
			p := tp.start(t, mode, defaultRoutes, "")
			anchored := mode == "simple-1b"

			cases := []struct {
				imsi, apn string
				want      *node
			}{
				{imsiA, apnInternet, tp.a},
				{imsiA, apnIMS, tp.b}, // APN breakout within one PLMN
				{imsiB, apnInternet, tp.b},
			}
			var sessions []*session
			for i, c := range cases {
				s := tp.attach(t, p, c.want, uint32(10+i), c.imsi, c.apn, sgwC+uint32(i), sgwU)
				sessions = append(sessions, s)

				// F-TEID handling: U-plane is never anchored; C-plane only in 1B.
				if s.toPGW.u.TEIDGREKey != sgwU || s.toPGW.u.IPv4Address.String() != sgwIP ||
					s.toSGW.u.TEIDGREKey != pgwU || s.toSGW.u.IPv4Address.String() != c.want.ip {
					t.Fatalf("U-plane F-TEIDs rewritten: %+v %+v", s.toPGW.u, s.toSGW.u)
				}
				if got := s.toPGW.c.IPv4Address.String() == "127.0.0.1"; got != anchored {
					t.Fatalf("C-plane anchored=%v, want %v (%+v)", got, anchored, s.toPGW.c)
				}

				// Direct GTP-U: SGW <-> PGW without touching the proxy.
				tp.sgw.sendGPDU(c.want.uAddr(2152), pgwU, "uplink")
				if teid, pl := c.want.recvGPDU(); teid != pgwU || pl != "uplink" {
					t.Fatalf("uplink: teid=%#x payload=%q", teid, pl)
				}
				c.want.sendGPDU(tp.sgw.uAddr(2152), sgwU, "downlink")
				if teid, pl := tp.sgw.recvGPDU(); teid != sgwU || pl != "downlink" {
					t.Fatalf("downlink: teid=%#x payload=%q", teid, pl)
				}
			}

			if want := map[bool]int{false: 0, true: len(cases)}[anchored]; p.sessions() != want {
				t.Fatalf("sessions = %d, want %d", p.sessions(), want)
			}
			if anchored {
				for i, s := range sessions {
					tp.detach(t, p, s, uint32(50+i))
				}
				waitFor(t, "sessions released", func() bool { return p.sessions() == 0 })
			}
		})
	}
}

// TestFullModeTwoPGWs proxies GTPv2-C and GTPv1-U for two PGWs that sit behind
// the proxy's single address.
func TestFullModeTwoPGWs(t *testing.T) {
	tp := newTopo(t)
	p := tp.start(t, "full", defaultRoutes, "")

	sa := tp.attach(t, p, tp.a, 1, imsiA, apnInternet, 0xa001, 0xa002)
	sb := tp.attach(t, p, tp.b, 2, imsiB, apnInternet, 0xb001, 0xb002)
	if p.sessions() != 2 {
		t.Fatalf("sessions = %d, want 2", p.sessions())
	}

	for _, s := range []*session{sa, sb} {
		// Both sides see only the proxy: C-plane and U-plane are anchored.
		for _, f := range []*ie.FullyQualifiedTEIDFields{s.toPGW.c, s.toPGW.u, s.toSGW.c, s.toSGW.u} {
			if f.IPv4Address.String() != "127.0.0.1" {
				t.Fatalf("F-TEID leaks a peer address: %+v", f)
			}
		}
	}
	if sa.toSGW.u.TEIDGREKey == sb.toSGW.u.TEIDGREKey {
		t.Fatal("two sessions share one proxy U-TEID")
	}

	// GTP-U round trip through the proxy for each PGW.
	for _, s := range []*session{sa, sb} {
		sgwTEID := map[*session]uint32{sa: 0xa002, sb: 0xb002}[s]
		tp.sgw.sendGPDU(p.uAddr(), s.toSGW.u.TEIDGREKey, "uplink-"+s.pgw.ip)
		if teid, pl := s.pgw.recvGPDU(); teid != pgwU || pl != "uplink-"+s.pgw.ip {
			t.Fatalf("%s uplink: teid=%#x payload=%q", s.pgw.ip, teid, pl)
		}
		s.pgw.sendGPDU(p.uAddr(), s.toPGW.u.TEIDGREKey, "downlink-"+s.pgw.ip)
		if teid, pl := tp.sgw.recvGPDU(); teid != sgwTEID || pl != "downlink-"+s.pgw.ip {
			t.Fatalf("%s downlink: teid=%#x payload=%q", s.pgw.ip, teid, pl)
		}
	}

	tp.detach(t, p, sa, 3)
	tp.detach(t, p, sb, 4)
	waitFor(t, "sessions released", func() bool { return p.sessions() == 0 })
}

// TestSIGHUPReloadKeepsSessions swaps the routing table on a live proxy: the
// established session keeps passing traffic and new routing takes effect.
func TestSIGHUPReloadKeepsSessions(t *testing.T) {
	tp := newTopo(t)
	const newIMSI = "001020000000001" // no route until the reload
	p := tp.start(t, "full", defaultRoutes, "")

	s := tp.attach(t, p, tp.a, 1, imsiA, apnInternet, 0xa001, 0xa002)

	tp.sendCreate(p, 2, newIMSI, apnInternet, 0xc001, 0xc002)
	if r := tp.sgw.recv(); r.Header.Type != message.MsgTypeCreateSessionResponse || causeOf(r) == gtpv2.CauseRequestAccepted {
		t.Fatalf("unrouted IMSI not rejected: %+v cause=%d", r.Header, causeOf(r))
	}
	if _, ok := tp.b.recvWithin(200 * time.Millisecond); ok {
		t.Fatal("unrouted IMSI was forwarded")
	}

	p.reload(tp.yaml(p.ports, "full", defaultRoutes+`  - imsi_prefix: "00102"
    backend: pgw-b
`, ""))

	// The pre-reload session is untouched.
	if p.sessions() != 1 {
		t.Fatalf("sessions = %d after reload, want 1", p.sessions())
	}
	tp.sgw.sendGPDU(p.uAddr(), s.toSGW.u.TEIDGREKey, "after-reload")
	if teid, pl := tp.a.recvGPDU(); teid != pgwU || pl != "after-reload" {
		t.Fatalf("uplink after reload: teid=%#x payload=%q", teid, pl)
	}

	// New routing is live.
	s2 := tp.attach(t, p, tp.b, 3, newIMSI, apnInternet, 0xc001, 0xc002)

	tp.detach(t, p, s, 4)
	tp.detach(t, p, s2, 5)
	waitFor(t, "sessions released", func() bool { return p.sessions() == 0 })

	// An invalid config is rejected and the last good one stays active.
	p.writeConfig("mode: nonsense\n")
	if err := p.cmd.Process.Signal(syscall.SIGHUP); err != nil {
		t.Fatal(err)
	}
	time.Sleep(200 * time.Millisecond)
	tp.attach(t, p, tp.a, 6, imsiA, apnInternet, 0xd001, 0xd002)
}

// TestPeerRestartRecovery drives a PGW restart through Echo Recovery counters:
// only that PGW's sessions are purged and the SGW is told to release them.
func TestPeerRestartRecovery(t *testing.T) {
	tp := newTopo(t)
	peers := `
  - name: pgw-a
    allowed_sources: ["127.0.0.12/32"]
    echo_interval: 200ms`
	p := tp.start(t, "full", defaultRoutes, peers)

	sa := tp.attach(t, p, tp.a, 1, imsiA, apnInternet, 0xa001, 0xa002)
	sb := tp.attach(t, p, tp.b, 2, imsiB, apnInternet, 0xb001, 0xb002)

	// First probe: PGW-A reports Recovery 7. A repeat of the same value is not
	// a restart.
	tp.a.answerEcho(p, 7)
	tp.a.answerEcho(p, 7)
	if p.sessions() != 2 {
		t.Fatalf("sessions = %d, want 2 (no restart yet)", p.sessions())
	}

	// A changed counter is a restart.
	tp.a.answerEcho(p, 8)
	waitFor(t, "PGW-A sessions purged", func() bool { return p.sessions() == 1 })
	if got := p.metric(`gtp_peer_restarts_total{peer="pgw-a",plane="gtpc"}`); got != 1 {
		t.Fatalf("gtp_peer_restarts_total = %v, want 1", got)
	}

	// The SGW is told to drop the purged session's bearers.
	if g := tp.sgw.recv(); g.Header.Type != message.MsgTypeDeleteBearerRequest || g.Header.TEID != 0xa001 {
		t.Fatalf("SGW got %+v, want Delete Bearer Request for session A", g.Header)
	}

	// PGW-B's session is unaffected.
	tp.sgw.sendGPDU(p.uAddr(), sb.toSGW.u.TEIDGREKey, "still-up")
	if _, pl := tp.b.recvGPDU(); pl != "still-up" {
		t.Fatalf("payload = %q", pl)
	}
	tp.detach(t, p, sb, 3)
	_ = sa
}
