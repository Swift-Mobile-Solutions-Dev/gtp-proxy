package main

import (
	"io"
	"log/slog"
	"sync/atomic"
	"testing"
	"time"
)

type fakeEngine struct {
	draining atomic.Bool
	sessions atomic.Int64
}

func (f *fakeEngine) SetDraining(v bool) { f.draining.Store(v) }
func (f *fakeEngine) Sessions() int      { return int(f.sessions.Load()) }

func quiet() *slog.Logger { return slog.New(slog.NewTextHandler(io.Discard, nil)) }

func TestDrainWaitsForSessions(t *testing.T) {
	f := &fakeEngine{}
	f.sessions.Store(3)
	var ready atomic.Bool
	ready.Store(true)
	go func() {
		time.Sleep(250 * time.Millisecond)
		f.sessions.Store(0)
	}()
	start := time.Now()
	left := drain(f, ready.Store, 5*time.Second, quiet())
	if left != 0 {
		t.Fatalf("sessions left: %d", left)
	}
	if time.Since(start) < 200*time.Millisecond || time.Since(start) > 3*time.Second {
		t.Fatalf("drain returned after %v", time.Since(start))
	}
	if ready.Load() || !f.draining.Load() {
		t.Fatal("drain must mark the proxy unready and draining")
	}
}

func TestDrainTimeout(t *testing.T) {
	f := &fakeEngine{}
	f.sessions.Store(2)
	start := time.Now()
	if left := drain(f, func(bool) {}, 300*time.Millisecond, quiet()); left != 2 {
		t.Fatalf("sessions left = %d, want 2", left)
	}
	if d := time.Since(start); d < 250*time.Millisecond || d > 3*time.Second {
		t.Fatalf("timeout honoured after %v", d)
	}
}

func TestDrainNoSessionsReturnsImmediately(t *testing.T) {
	f := &fakeEngine{}
	start := time.Now()
	if drain(f, func(bool) {}, time.Minute, quiet()) != 0 || time.Since(start) > time.Second {
		t.Fatal("empty proxy must drain at once")
	}
	if !f.draining.Load() {
		t.Fatal("not draining")
	}
}

func TestListenUDPClosesOnFailure(t *testing.T) {
	conns, err := listenUDP([]string{"127.0.0.1:0", "127.0.0.1:0"})
	if err != nil || len(conns) != 2 {
		t.Fatalf("%v %d", err, len(conns))
	}
	taken := conns[0].LocalAddr().String()
	for _, c := range conns {
		c.Close()
	}
	a, _ := listenUDP([]string{taken})
	if len(a) != 1 {
		t.Fatal("rebind")
	}
	defer a[0].Close()
	if _, err := listenUDP([]string{"127.0.0.1:0", a[0].LocalAddr().String()}); err == nil {
		t.Fatal("bind clash not reported")
	}
}
