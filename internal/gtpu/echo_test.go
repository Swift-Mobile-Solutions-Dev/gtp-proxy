package gtpu

import (
	"net/netip"
	"sync/atomic"
	"testing"
	"time"

	"github.com/Swift-Mobile-Solutions-Dev/gtp-proxy/internal/metrics"
	"github.com/Swift-Mobile-Solutions-Dev/gtp-proxy/internal/session"
)

func echoResponse(rc uint8) []byte {
	return []byte{0x32, MsgEchoResponse, 0, 6, 0, 0, 0, 0, 0, 1, 0, 0, ieRecovery, rc}
}

func TestEchoPacketHelpers(t *testing.T) {
	var b [14]byte
	n := buildEchoRequest(b[:], 7, 9)
	h, ok := parseHeader(b[:n])
	if !ok || h.typ != MsgEchoRequest || h.end != n {
		t.Fatalf("bad echo request % x", b[:n])
	}
	if rc, ok := parseRecovery(b[:n], h); !ok || rc != 9 {
		t.Fatalf("recovery = %d ok=%v", rc, ok)
	}
	// Echo Response without the optional header fields and with a TLV first.
	pkt := []byte{0x30, MsgEchoResponse, 0, 7, 0, 0, 0, 0, 0x80, 0, 0, ieRecovery, 5}
	pkt[2], pkt[3] = 0, 5
	h, _ = parseHeader(pkt)
	if rc, ok := parseRecovery(pkt, h); !ok || rc != 5 {
		t.Fatalf("recovery after TLV = %d ok=%v", rc, ok)
	}
	if _, ok := parseRecovery([]byte{0x30, MsgEchoResponse, 0, 0, 0, 0, 0, 0}, header{hlen: 8, end: 8}); ok {
		t.Fatal("empty echo has no recovery")
	}
}

func TestEchoRequestAdvertisesRecovery(t *testing.T) {
	sender := listen(t)
	_, conn := startRelay(t, nil, Options{Recovery: 33})
	sender.WriteTo([]byte{0x32, MsgEchoRequest, 0, 4, 0, 0, 0, 0, 0, 1, 0, 0}, conn.LocalAddr())
	if got := recv(t, sender); got[12] != ieRecovery || got[13] != 33 {
		t.Fatalf("echo response % x", got)
	}
}

func TestEchoRecoveryDetectsPeerRestart(t *testing.T) {
	peer := listen(t)
	var restarted atomic.Value
	m := metrics.New()
	r, conn := startRelay(t, peer, Options{
		EchoInterval:  20 * time.Millisecond,
		Metrics:       m,
		OnPeerRestart: func(a netip.Addr) { restarted.Store(a) },
	})
	if err := r.Upsert(session.Forward{LocalTEID: 1, Dst: session.Endpoint{Addr: addrA, TEID: 5}}); err != nil {
		t.Fatal(err)
	}

	// The relay probes the peer with Echo Requests.
	req := recv(t, peer)
	if req[1] != MsgEchoRequest {
		t.Fatalf("expected echo request, got type %d", req[1])
	}
	if r.Stats.EchoSent.Load() == 0 {
		t.Fatal("echo not counted")
	}

	// answer replies to the next Echo Request with the matching sequence number.
	answer := func(rc uint8) {
		t.Helper()
		req := recv(t, peer)
		if req[1] != MsgEchoRequest {
			t.Fatalf("expected echo request, got type %d", req[1])
		}
		resp := echoResponse(rc)
		copy(resp[8:10], req[8:10])
		peer.WriteTo(resp, conn.LocalAddr())
	}
	answer(1)
	answer(1)
	time.Sleep(50 * time.Millisecond)
	if restarted.Load() != nil {
		t.Fatal("restart reported for an unchanged Recovery value")
	}
	answer(2)
	deadline := time.Now().Add(2 * time.Second)
	for restarted.Load() == nil {
		if time.Now().After(deadline) {
			t.Fatal("restart not detected")
		}
		time.Sleep(10 * time.Millisecond)
	}
	if got := restarted.Load().(netip.Addr); got != addrA {
		t.Fatalf("restarted addr = %v", got)
	}
	if r.Stats.EchoResponses.Load() != 3 {
		t.Fatalf("echo responses = %d, want 3", r.Stats.EchoResponses.Load())
	}
}

func TestUnsolicitedEchoResponseDoesNotPurge(t *testing.T) {
	peer := listen(t)
	var restarted atomic.Value
	r, conn := startRelay(t, peer, Options{
		EchoInterval:  20 * time.Millisecond,
		OnPeerRestart: func(a netip.Addr) { restarted.Store(a) },
	})
	if err := r.Upsert(session.Forward{LocalTEID: 1, Dst: session.Endpoint{Addr: addrA, TEID: 5}}); err != nil {
		t.Fatal(err)
	}
	answer := func(rc uint8, seqDelta uint8) {
		req := recv(t, peer)
		resp := echoResponse(rc)
		copy(resp[8:10], req[8:10])
		resp[9] += seqDelta
		peer.WriteTo(resp, conn.LocalAddr())
	}
	answer(1, 0) // establishes the baseline
	time.Sleep(50 * time.Millisecond)
	answer(2, 100) // mismatched sequence number with a new Recovery
	// Unsolicited response with a sequence no request ever used.
	peer.WriteTo(echoResponse(3), conn.LocalAddr())
	time.Sleep(100 * time.Millisecond)
	if restarted.Load() != nil {
		t.Fatal("unsolicited/mismatched Echo Response triggered a restart")
	}
}
