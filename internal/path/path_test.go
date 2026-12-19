package path

import (
	"io"
	"log/slog"
	"net/netip"
	"sync"
	"testing"
	"time"
)

var peerA = netip.MustParseAddrPort("192.0.2.10:2123")

type rec struct {
	mu       sync.Mutex
	sent     []uint32
	restarts [][2]uint8
	states   []bool
}

func newMonitor(r *rec, iv time.Duration) *Monitor {
	return New(Options{
		Proto: "gtpc", SeqMask: 0xFFFFFF, Timeout: time.Second, MaxMissed: 2,
		Log:     slog.New(slog.NewTextHandler(io.Discard, nil)),
		Targets: func() []Target { return []Target{{Addr: peerA, Interval: iv}} },
		Send: func(_ netip.AddrPort, seq uint32) {
			r.mu.Lock()
			r.sent = append(r.sent, seq)
			r.mu.Unlock()
		},
		OnRestart: func(_ netip.Addr, old, cur uint8) {
			r.mu.Lock()
			r.restarts = append(r.restarts, [2]uint8{old, cur})
			r.mu.Unlock()
		},
		OnState: func(_ netip.AddrPort, up bool) {
			r.mu.Lock()
			r.states = append(r.states, up)
			r.mu.Unlock()
		},
	})
}

func TestProbeIntervalAndRestartDetection(t *testing.T) {
	var r rec
	m := newMonitor(&r, 10*time.Second)
	now := time.Unix(1000, 0)

	m.Tick(now)
	if len(r.sent) != 1 {
		t.Fatalf("sent = %d, want 1", len(r.sent))
	}
	m.Tick(now.Add(time.Second / 2)) // still waiting, nothing new
	if len(r.sent) != 1 {
		t.Fatalf("sent = %d while waiting, want 1", len(r.sent))
	}
	m.Response(peerA, r.sent[0], 5, true, now.Add(20*time.Millisecond))
	m.Tick(now.Add(5 * time.Second)) // interval not elapsed
	if len(r.sent) != 1 {
		t.Fatalf("probe sent before interval: %d", len(r.sent))
	}
	m.Tick(now.Add(11 * time.Second))
	if len(r.sent) != 2 {
		t.Fatalf("sent = %d, want 2", len(r.sent))
	}
	m.Response(peerA, r.sent[1], 5, true, now.Add(11*time.Second))
	if len(r.restarts) != 0 {
		t.Fatalf("unchanged recovery reported as restart: %v", r.restarts)
	}
	m.Tick(now.Add(22 * time.Second))
	m.Response(peerA, r.sent[2], 6, true, now.Add(22*time.Second))
	if len(r.restarts) != 1 || r.restarts[0] != [2]uint8{5, 6} {
		t.Fatalf("restarts = %v, want [[5 6]]", r.restarts)
	}
}

func TestIgnoresUnmatchedResponse(t *testing.T) {
	var r rec
	m := newMonitor(&r, time.Second)
	now := time.Unix(1000, 0)
	m.Tick(now)
	m.Response(peerA, r.sent[0]+1, 1, true, now) // wrong sequence
	m.Response(netip.MustParseAddrPort("192.0.2.99:2123"), r.sent[0], 1, true, now)
	m.Tick(now.Add(2 * time.Second)) // times out: the bogus answers did not count
	m.Tick(now.Add(4 * time.Second))
	m.Tick(now.Add(6 * time.Second))
	if m.Up(peerA) {
		t.Fatal("peer should be down after consecutive timeouts")
	}
}

func TestDownAndRecovered(t *testing.T) {
	var r rec
	m := newMonitor(&r, time.Second)
	now := time.Unix(1000, 0)
	m.Tick(now)                              // probe 1
	m.Tick(now.Add(1100 * time.Millisecond)) // timeout 1, retry scheduled at +timeout
	m.Tick(now.Add(2200 * time.Millisecond)) // probe 2
	m.Tick(now.Add(3300 * time.Millisecond)) // timeout 2 -> down
	if m.Up(peerA) || len(r.states) != 1 || r.states[0] {
		t.Fatalf("up=%v states=%v, want down once", m.Up(peerA), r.states)
	}
	m.Tick(now.Add(5 * time.Second))
	last := r.sent[len(r.sent)-1]
	m.Response(peerA, last, 1, true, now.Add(5*time.Second+time.Millisecond))
	if !m.Up(peerA) || len(r.states) != 2 || !r.states[1] {
		t.Fatalf("up=%v states=%v, want recovered", m.Up(peerA), r.states)
	}
}

func TestObserveRecoveryFirstValueIsBaseline(t *testing.T) {
	var r rec
	m := newMonitor(&r, time.Second)
	m.ObserveRecovery(peerA, 3)
	m.ObserveRecovery(peerA, 3)
	if len(r.restarts) != 0 {
		t.Fatalf("restarts = %v", r.restarts)
	}
	m.ObserveRecovery(peerA, 4)
	if len(r.restarts) != 1 {
		t.Fatalf("restarts = %v, want one", r.restarts)
	}
}
