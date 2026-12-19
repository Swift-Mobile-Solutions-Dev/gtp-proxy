package gtpc

import (
	"fmt"
	"net/netip"
	"sync"
	"testing"
	"time"

	"github.com/Swift-Mobile-Solutions-Dev/gtp-proxy/internal/config"
	"github.com/Swift-Mobile-Solutions-Dev/gtp-proxy/internal/session"
	"github.com/wmnsk/go-gtp/gtpv2"
	"github.com/wmnsk/go-gtp/gtpv2/ie"
	"github.com/wmnsk/go-gtp/gtpv2/message"
)

const (
	fullAdvU     = "203.0.113.7"
	fullExtra    = "  session_idle_ttl: 1h\nlisteners:\n  gtp-u: \":2152\"\n  gtp-u-advertise: " + fullAdvU + "\n"
	causeAccept  = gtpv2.CauseRequestAccepted
	causeRejectB = causeRequestRejected
)

// fwdRecorder is a DataplaneSync recording the installed rules.
type fwdRecorder struct {
	mu    sync.Mutex
	rules map[uint32]session.Forward
}

func newFwdRecorder() *fwdRecorder { return &fwdRecorder{rules: map[uint32]session.Forward{}} }

func (d *fwdRecorder) Upsert(f session.Forward) error {
	d.mu.Lock()
	d.rules[f.LocalTEID] = f
	d.mu.Unlock()
	return nil
}

func (d *fwdRecorder) Delete(teid uint32) {
	d.mu.Lock()
	delete(d.rules, teid)
	d.mu.Unlock()
}

func (d *fwdRecorder) get(teid uint32) (session.Forward, bool) {
	d.mu.Lock()
	defer d.mu.Unlock()
	f, ok := d.rules[teid]
	return f, ok
}

func (d *fwdRecorder) n() int {
	d.mu.Lock()
	defer d.mu.Unlock()
	return len(d.rules)
}

func newFullRig(t *testing.T) (*rig, *fwdRecorder) {
	t.Helper()
	dp := newFwdRecorder()
	r := newRigYAML(t, config.ModeFull, 0, fullExtra, func(o *Options) { o.Dataplane = dp })
	return r, dp
}

// bearerFTEIDs returns every F-TEID nested in the message's bearer contexts.
func bearerFTEIDs(t testing.TB, g *message.Generic) []*ie.FullyQualifiedTEIDFields {
	t.Helper()
	var out []*ie.FullyQualifiedTEIDFields
	for _, i := range g.IEs {
		if i.Type != ie.BearerContext {
			continue
		}
		for _, c := range i.ChildIEs {
			if c.Type == ie.FullyQualifiedTEID {
				f, err := c.FullyQualifiedTEID()
				if err != nil {
					t.Fatal(err)
				}
				out = append(out, f)
			}
		}
	}
	return out
}

func accept() *ie.IE { return ie.NewCause(causeAccept, 0, 0, 0, nil) }

// establish runs a Create Session exchange and returns the proxy TEIDs.
type established struct {
	pgwFacing, sgwFacing uint32 // C-TEIDs used by the PGW / SGW towards the proxy
	uToPGW, uToSGW       uint32 // U-TEIDs the PGW / SGW were told to use
}

func establish(t *testing.T, r *rig) established {
	t.Helper()
	r.sgw.send(r.proxy, createReq(1, testIMSI))
	fwd := r.pgw.recv()
	top, _ := fteids(t, fwd)
	bf := bearerFTEIDs(t, fwd)
	if len(bf) != 1 || bf[0].IPv4Address.String() != fullAdvU || bf[0].TEIDGREKey == sgwUTEID || bf[0].TEIDGREKey == 0 {
		t.Fatalf("SGW U F-TEID not anchored at proxy: %+v", bf)
	}
	if top.IPv4Address.String() != "127.0.0.1" {
		t.Fatalf("C F-TEID not anchored: %+v", top)
	}
	e := established{pgwFacing: top.TEIDGREKey, uToPGW: bf[0].TEIDGREKey}

	r.pgw.send(r.proxy, createResp(e.pgwFacing, fwd.Header.SequenceNumber))
	resp := r.sgw.recv()
	top, _ = fteids(t, resp)
	bf = bearerFTEIDs(t, resp)
	if len(bf) != 1 || bf[0].IPv4Address.String() != fullAdvU || bf[0].TEIDGREKey == pgwUTEID || bf[0].TEIDGREKey == 0 {
		t.Fatalf("PGW U F-TEID not anchored at proxy: %+v", bf)
	}
	e.sgwFacing, e.uToSGW = top.TEIDGREKey, bf[0].TEIDGREKey
	return e
}

func TestFullLifecycle(t *testing.T) {
	r, dp := newFullRig(t)
	e := establish(t, r)
	if r.eng.Sessions() != 1 {
		t.Fatalf("sessions = %d", r.eng.Sessions())
	}

	// Dataplane: uplink (SGW->proxy->PGW) and downlink rules.
	up, ok := dp.get(e.uToSGW) // the SGW stamps uplink packets with uToSGW
	if !ok || up.From != session.SGW || up.Dst.TEID != pgwUTEID || up.Dst.Addr != netip.MustParseAddr("198.51.100.2") ||
		up.Src != netip.MustParseAddr("192.0.2.2") {
		t.Fatalf("uplink rule: %+v ok=%v", up, ok)
	}
	down, ok := dp.get(e.uToPGW)
	if !ok || down.From != session.PGW || down.Dst.TEID != sgwUTEID || down.Dst.Addr != netip.MustParseAddr("192.0.2.2") {
		t.Fatalf("downlink rule: %+v ok=%v", down, ok)
	}
	if got := r.eng.SessionTable().LookupIMSI(testIMSI); len(got) != 1 {
		t.Fatalf("IMSI lookup: %d", len(got))
	}

	// Modify Bearer: SGW moves its S8-U endpoint (e.g. after a handover).
	r.sgw.send(r.proxy, message.NewModifyBearerRequest(e.sgwFacing, 2,
		ie.NewBearerContext(ie.NewEPSBearerID(5),
			ie.NewFullyQualifiedTEID(gtpv2.IFTypeS5S8SGWGTPU, 0x6666, "192.0.2.3", "").WithInstance(1)),
	))
	mb := r.pgw.recv()
	bf := bearerFTEIDs(t, mb)
	if len(bf) != 1 || bf[0].TEIDGREKey != e.uToPGW || bf[0].IPv4Address.String() != fullAdvU {
		t.Fatalf("Modify Bearer F-TEID not anchored (want TEID %#x): %+v", e.uToPGW, bf)
	}
	r.pgw.send(r.proxy, message.NewModifyBearerResponse(e.pgwFacing, mb.Header.SequenceNumber, accept(),
		ie.NewBearerContext(ie.NewEPSBearerID(5), accept(),
			ie.NewFullyQualifiedTEID(gtpv2.IFTypeS5S8PGWGTPU, 0x7777, "198.51.100.9", "").WithInstance(0)),
	))
	resp := r.sgw.recv()
	bf = bearerFTEIDs(t, resp)
	if len(bf) != 1 || bf[0].TEIDGREKey != e.uToSGW || bf[0].IPv4Address.String() != fullAdvU {
		t.Fatalf("Modify Bearer response F-TEID not anchored: %+v", bf)
	}
	if f, _ := dp.get(e.uToPGW); f.Dst.TEID != 0x6666 || f.Dst.Addr != netip.MustParseAddr("192.0.2.3") {
		t.Fatalf("downlink rule not updated: %+v", f)
	}
	if f, _ := dp.get(e.uToSGW); f.Dst.TEID != 0x7777 || f.Src != netip.MustParseAddr("192.0.2.3") {
		t.Fatalf("uplink rule not updated: %+v", f)
	}

	// Delete Session releases everything.
	r.sgw.send(r.proxy, message.NewDeleteSessionRequest(e.sgwFacing, 3, ie.NewEPSBearerID(5)))
	ds := r.pgw.recv()
	r.pgw.send(r.proxy, message.NewDeleteSessionResponse(e.pgwFacing, ds.Header.SequenceNumber, accept()))
	r.sgw.recv()
	if r.eng.Sessions() != 0 || dp.n() != 0 {
		t.Fatalf("leftovers: sessions=%d rules=%d", r.eng.Sessions(), dp.n())
	}
}

func TestFullBearerLifecycle(t *testing.T) {
	r, dp := newFullRig(t)
	e := establish(t, r)

	// PGW-initiated dedicated bearer: EBI unknown until the SGW answers.
	r.pgw.send(r.proxy, message.NewCreateBearerRequest(e.pgwFacing, 10,
		ie.NewEPSBearerID(5),
		ie.NewBearerContext(ie.NewEPSBearerID(0),
			ie.NewFullyQualifiedTEID(gtpv2.IFTypeS5S8PGWGTPU, 0x8888, "198.51.100.3", "").WithInstance(1)),
	))
	cb := r.sgw.recv()
	if cb.Header.TEID != sgwCTEID {
		t.Fatalf("Create Bearer TEID = %#x", cb.Header.TEID)
	}
	bf := bearerFTEIDs(t, cb)
	if len(bf) != 1 || bf[0].IPv4Address.String() != fullAdvU || bf[0].TEIDGREKey == 0x8888 {
		t.Fatalf("Create Bearer F-TEID not anchored: %+v", bf)
	}
	uToSGW2 := bf[0].TEIDGREKey

	// SGW accepts: announces its endpoint and echoes the PGW's (rewritten) one.
	r.sgw.send(r.proxy, message.NewCreateBearerResponse(e.sgwFacing, cb.Header.SequenceNumber, accept(),
		ie.NewBearerContext(ie.NewEPSBearerID(6), accept(),
			ie.NewFullyQualifiedTEID(gtpv2.IFTypeS5S8SGWGTPU, 0x9999, "192.0.2.4", "").WithInstance(2),
			ie.NewFullyQualifiedTEID(gtpv2.IFTypeS5S8PGWGTPU, uToSGW2, fullAdvU, "").WithInstance(3)),
	))
	cbr := r.pgw.recv()
	if cbr.Header.TEID != pgwCTEID || cbr.Header.SequenceNumber != 10 {
		t.Fatalf("Create Bearer Response header: %+v", cbr.Header)
	}
	bf = bearerFTEIDs(t, cbr)
	if len(bf) != 2 {
		t.Fatalf("response F-TEIDs: %+v", bf)
	}
	if bf[0].InterfaceType != gtpv2.IFTypeS5S8SGWGTPU || bf[0].IPv4Address.String() != fullAdvU || bf[0].TEIDGREKey == 0x9999 {
		t.Fatalf("SGW U F-TEID not anchored: %+v", bf[0])
	}
	uToPGW2 := bf[0].TEIDGREKey
	if bf[1].TEIDGREKey != 0x8888 || bf[1].IPv4Address.String() != "198.51.100.3" {
		t.Fatalf("echoed PGW F-TEID not restored: %+v", bf[1])
	}
	if dp.n() != 4 {
		t.Fatalf("rules after Create Bearer = %d, want 4", dp.n())
	}
	if f, ok := dp.get(uToSGW2); !ok || f.Dst.TEID != 0x8888 {
		t.Fatalf("dedicated uplink rule: %+v", f)
	}
	if f, ok := dp.get(uToPGW2); !ok || f.Dst.TEID != 0x9999 {
		t.Fatalf("dedicated downlink rule: %+v", f)
	}

	// Update Bearer carries no U-plane state and is relayed untouched.
	r.pgw.send(r.proxy, message.NewUpdateBearerRequest(e.pgwFacing, 11,
		ie.NewBearerContext(ie.NewEPSBearerID(6))))
	ub := r.sgw.recv()
	r.sgw.send(r.proxy, message.NewUpdateBearerResponse(e.sgwFacing, ub.Header.SequenceNumber, accept()))
	if got := r.pgw.recv(); got.Header.SequenceNumber != 11 {
		t.Fatalf("Update Bearer Response: %+v", got.Header)
	}

	// Downlink Data Notification is relayed by TEID.
	r.sgw.send(r.proxy, message.NewGeneric(176, e.sgwFacing, 12, ie.NewEPSBearerID(5)))
	ddn := r.pgw.recv()
	if ddn.Header.Type != 176 || ddn.Header.TEID != pgwCTEID {
		t.Fatalf("DDN header: %+v", ddn.Header)
	}

	// Delete Bearer for the dedicated bearer only.
	r.pgw.send(r.proxy, message.NewDeleteBearerRequest(e.pgwFacing, 13, ie.NewEPSBearerID(6).WithInstance(1)))
	db := r.sgw.recv()
	r.sgw.send(r.proxy, message.NewDeleteBearerResponse(e.sgwFacing, db.Header.SequenceNumber, accept()))
	r.pgw.recv()
	if dp.n() != 2 || r.eng.Sessions() != 1 {
		t.Fatalf("after bearer delete: rules=%d sessions=%d", dp.n(), r.eng.Sessions())
	}
	if _, ok := dp.get(uToPGW2); ok {
		t.Fatal("dedicated bearer rule survived")
	}

	// Delete Bearer with the linked EBI tears the whole PDN connection down.
	r.pgw.send(r.proxy, message.NewDeleteBearerRequest(e.pgwFacing, 14, ie.NewEPSBearerID(5)))
	db = r.sgw.recv()
	r.sgw.send(r.proxy, message.NewDeleteBearerResponse(e.sgwFacing, db.Header.SequenceNumber, accept()))
	r.pgw.recv()
	if dp.n() != 0 || r.eng.Sessions() != 0 {
		t.Fatalf("after LBI delete: rules=%d sessions=%d", dp.n(), r.eng.Sessions())
	}
}

func TestFullRejectedCreateBearerReleasesPending(t *testing.T) {
	r, dp := newFullRig(t)
	e := establish(t, r)
	r.pgw.send(r.proxy, message.NewCreateBearerRequest(e.pgwFacing, 10, ie.NewEPSBearerID(5),
		ie.NewBearerContext(ie.NewEPSBearerID(0),
			ie.NewFullyQualifiedTEID(gtpv2.IFTypeS5S8PGWGTPU, 0x8888, "198.51.100.3", "").WithInstance(1))))
	cb := r.sgw.recv()
	r.sgw.send(r.proxy, message.NewCreateBearerResponse(e.sgwFacing, cb.Header.SequenceNumber,
		ie.NewCause(causeRejectB, 0, 0, 0, nil)))
	r.pgw.recv()
	if dp.n() != 2 {
		t.Fatalf("rules after rejected Create Bearer = %d, want 2", dp.n())
	}
}

func TestFullRejectedCreateSessionLeavesNothing(t *testing.T) {
	r, dp := newFullRig(t)
	r.sgw.send(r.proxy, createReq(1, testIMSI))
	fwd := r.pgw.recv()
	top, _ := fteids(t, fwd)
	r.pgw.send(r.proxy, message.NewCreateSessionResponse(top.TEIDGREKey, fwd.Header.SequenceNumber,
		ie.NewCause(causeRejectB, 0, 0, 0, nil)))
	r.sgw.recv()
	if r.eng.Sessions() != 0 || dp.n() != 0 {
		t.Fatalf("leftovers: sessions=%d rules=%d", r.eng.Sessions(), dp.n())
	}
}

func TestFullIdleTeardown(t *testing.T) {
	r, dp := newFullRig(t)
	e := establish(t, r)
	held := r.eng.Transactions() // the completed Create Session is kept for replay
	r.eng.sweepSessions(time.Now().Add(2 * time.Hour))

	ds := r.pgw.recv()
	if ds.Header.Type != msgDeleteSessionReq || ds.Header.TEID != pgwCTEID {
		t.Fatalf("PGW teardown: %+v", ds.Header)
	}
	db := r.sgw.recv()
	if db.Header.Type != msgDeleteBearerReq || db.Header.TEID != sgwCTEID {
		t.Fatalf("SGW teardown: %+v", db.Header)
	}
	if r.eng.Sessions() != 0 || dp.n() != 0 {
		t.Fatalf("leftovers: sessions=%d rules=%d", r.eng.Sessions(), dp.n())
	}
	// The answers to the proxy-originated requests are swallowed.
	r.pgw.send(r.proxy, message.NewDeleteSessionResponse(e.pgwFacing, ds.Header.SequenceNumber, accept()))
	r.sgw.send(r.proxy, message.NewDeleteBearerResponse(e.sgwFacing, db.Header.SequenceNumber, accept()))
	if _, ok := r.sgw.recvWithin(150 * time.Millisecond); ok {
		t.Fatal("teardown response was relayed")
	}
	if _, ok := r.pgw.recvWithin(50 * time.Millisecond); ok {
		t.Fatal("teardown response was relayed")
	}
	deadline := time.Now().Add(time.Second)
	for r.eng.Transactions() != held && time.Now().Before(deadline) {
		time.Sleep(5 * time.Millisecond)
	}
	if n := r.eng.Transactions(); n != held {
		t.Fatalf("transactions leaked: %d", n)
	}
}

func TestFullConcurrentSessions(t *testing.T) {
	r, dp := newFullRig(t)
	const workers, iters = 6, 10

	// A shared PGW answering Create / Modify / Delete.
	stop := make(chan struct{})
	var pgwWG sync.WaitGroup
	pgwWG.Add(1)
	go func() {
		defer pgwWG.Done()
		for {
			select {
			case <-stop:
				return
			default:
			}
			g, ok := r.pgw.recvWithin(20 * time.Millisecond)
			if !ok {
				continue
			}
			seq := g.Header.SequenceNumber
			switch g.Header.Type {
			case msgCreateSessionRequest:
				top, _ := fteids(t, g)
				r.pgw.send(r.proxy, createResp(top.TEIDGREKey, seq))
			case message.MsgTypeModifyBearerRequest:
				r.pgw.send(r.proxy, message.NewModifyBearerResponse(0, seq, accept()))
			case msgDeleteSessionReq:
				r.pgw.send(r.proxy, message.NewDeleteSessionResponse(0, seq, accept()))
			}
		}
	}()

	var wg sync.WaitGroup
	for w := 0; w < workers; w++ {
		wg.Add(1)
		sgw := newEndpoint(t)
		go func(w int) {
			defer wg.Done()
			exchange := func(m message.Message) *message.Generic {
				sgw.send(r.proxy, m)
				g, ok := sgw.recvWithin(3 * time.Second)
				if !ok {
					t.Errorf("worker %d: timeout", w)
				}
				return g
			}
			for i := 0; i < iters; i++ {
				imsi := fmt.Sprintf("0010100000%02d%03d", w, i)
				resp := exchange(createReq(uint32(i*3+1), imsi))
				if resp == nil {
					return
				}
				top, _ := fteids(t, resp)
				if top == nil {
					t.Errorf("worker %d: no F-TEID in response", w)
					return
				}
				sgwFacing := top.TEIDGREKey
				if exchange(message.NewModifyBearerRequest(sgwFacing, uint32(i*3+2),
					ie.NewBearerContext(ie.NewEPSBearerID(5),
						ie.NewFullyQualifiedTEID(gtpv2.IFTypeS5S8SGWGTPU, 0x6000+uint32(w), "192.0.2.3", "").WithInstance(1)))) == nil {
					return
				}
				if exchange(message.NewDeleteSessionRequest(sgwFacing, uint32(i*3+3), ie.NewEPSBearerID(5))) == nil {
					return
				}
			}
		}(w)
	}
	wg.Wait()
	close(stop)
	pgwWG.Wait()
	if r.eng.Sessions() != 0 || dp.n() != 0 {
		t.Fatalf("leftovers: sessions=%d rules=%d", r.eng.Sessions(), dp.n())
	}
}
