package recovery

import (
	"net/netip"
	"testing"
	"time"
)

var (
	peer = netip.MustParseAddrPort("192.0.2.10:2123")
	t0   = time.Unix(1000, 0)
)

func fixed(d time.Duration) func(netip.Addr) time.Duration {
	return func(netip.Addr) time.Duration { return d }
}

func TestObserveRestart(t *testing.T) {
	tr := New(0)
	if tr.Observe(peer.Addr(), 1) {
		t.Fatal("untracked peer must be ignored")
	}
	tr.Track(peer, t0)
	if tr.Observe(peer.Addr(), 1) {
		t.Fatal("first value is not a restart")
	}
	if tr.Observe(peer.Addr(), 1) {
		t.Fatal("same value is not a restart")
	}
	if !tr.Observe(peer.Addr(), 2) {
		t.Fatal("changed value must be a restart")
	}
	if tr.Observe(peer.Addr(), 2) {
		t.Fatal("restart reported twice")
	}
}

func TestObserveResponseRequiresOutstandingSeq(t *testing.T) {
	tr := New(0)
	tr.Track(peer, t0)
	if tr.ObserveResponse(peer, 1, 1) {
		t.Fatal("unsolicited response must be ignored")
	}
	tr.Expect(peer.Addr(), 1)
	if tr.ObserveResponse(peer, 2, 1) {
		t.Fatal("mismatched seq must be ignored")
	}
	if tr.ObserveResponse(netip.MustParseAddrPort("192.0.2.10:9999"), 1, 1) {
		t.Fatal("wrong source port must be ignored")
	}
	if tr.ObserveResponse(peer, 1, 1) {
		t.Fatal("first value is not a restart")
	}
	if tr.ObserveResponse(peer, 1, 2) {
		t.Fatal("seq must be cleared after a match")
	}
	tr.Expect(peer.Addr(), 2)
	if !tr.ObserveResponse(peer, 2, 2) {
		t.Fatal("solicited changed value must be a restart")
	}
}

func TestTickAndDown(t *testing.T) {
	tr := New(0)
	tr.Track(peer, t0)
	if s, _ := tr.Tick(t0.Add(time.Second), fixed(time.Minute), 2); len(s) != 0 {
		t.Fatal("echo sent early")
	}
	now := t0
	var sent int
	var downs [][]netip.Addr
	for i := 0; i < 3; i++ {
		now = now.Add(time.Minute)
		s, d := tr.Tick(now, fixed(time.Minute), 2)
		sent += len(s)
		downs = append(downs, d)
	}
	if sent != 3 {
		t.Fatalf("sent = %d, want 3", sent)
	}
	// Echo 1 is sent at tick 1; ticks 2 and 3 each find it/its successor
	// unanswered, so the peer is reported down once, at tick 3.
	if len(downs[0]) != 0 || len(downs[1]) != 0 || len(downs[2]) != 1 {
		t.Fatalf("down transitions = %v, want exactly one at the 2nd missed echo", downs)
	}
	tr.Observe(peer.Addr(), 7) // answered: recovers
	now = now.Add(time.Minute)
	if _, d := tr.Tick(now, fixed(time.Minute), 2); len(d) != 0 {
		t.Fatal("recovered peer reported down")
	}
	if s, _ := tr.Tick(now.Add(time.Hour), fixed(0), 2); len(s) != 0 {
		t.Fatal("interval 0 must disable echo")
	}
}

func TestBoundsAndRetain(t *testing.T) {
	tr := New(1)
	tr.Track(peer, t0)
	tr.Track(netip.MustParseAddrPort("192.0.2.11:2123"), t0)
	if tr.Len() != 1 {
		t.Fatalf("len = %d, want 1 (bounded)", tr.Len())
	}
	tr.Retain(func(netip.Addr) bool { return false })
	if tr.Len() != 0 {
		t.Fatal("retain did not drop peer")
	}
}
