package gtpu

import (
	"net"
	"net/netip"
	"sync/atomic"
	"testing"
	"time"
)

type echoAnswer struct {
	from netip.AddrPort
	seq  uint16
	rec  uint8
	has  bool
}

func TestEchoRequestAndResponse(t *testing.T) {
	got := make(chan echoAnswer, 1)
	r, relayConn := startRelay(t, nil, Options{
		OnEchoResponse: func(from netip.AddrPort, seq uint16, rec uint8, has bool) {
			got <- echoAnswer{from, seq, rec, has}
		},
	})
	peer := listen(t)
	to := peer.LocalAddr().(*net.UDPAddr).AddrPort()
	r.SendEchoRequest(to, 0x1234)

	req := recv(t, peer)
	if req[1] != MsgEchoRequest || req[8] != 0x12 || req[9] != 0x34 {
		t.Fatalf("bad echo request % x", req)
	}
	resp := make([]byte, 14)
	n := buildEchoResponse(resp, req)
	resp[13] = 9 // Recovery value
	if _, err := peer.WriteTo(resp[:n], relayConn.LocalAddr()); err != nil {
		t.Fatal(err)
	}
	select {
	case a := <-got:
		if a.seq != 0x1234 || a.rec != 9 || !a.has || a.from != to {
			t.Fatalf("answer = %+v", a)
		}
	case <-time.After(2 * time.Second):
		t.Fatal("echo response not delivered")
	}
}

func TestAdmitFiltersSources(t *testing.T) {
	var allow atomic.Bool
	r, conn := startRelay(t, nil, Options{Admit: func(netip.Addr) bool { return allow.Load() }})
	sender := listen(t)
	sender.WriteTo(gpdu(1, []byte("x")), conn.LocalAddr())
	expectNone(t, sender)
	if r.Stats.DropNotAllowed.Load() != 1 || r.Stats.DropUnknownTEID.Load() != 0 {
		t.Fatalf("not_allowed=%d unknown_teid=%d, want 1/0", r.Stats.DropNotAllowed.Load(), r.Stats.DropUnknownTEID.Load())
	}
	allow.Store(true)
	sender.WriteTo(gpdu(1, []byte("x")), conn.LocalAddr())
	// Unknown TEID now reaches the relay, which answers with an Error Indication.
	if b := recv(t, sender); b[1] != MsgErrorIndication {
		t.Fatalf("type = %d, want Error Indication", b[1])
	}
}

func TestSnapshotCountsDrops(t *testing.T) {
	r, _ := startRelay(t, nil, Options{})
	r.Stats.DropMalformed.Add(2)
	s := r.Snapshot()
	if s.Drops["malformed"] != 2 {
		t.Fatalf("snapshot = %+v", s)
	}
}
