package gtpc

import (
	"net/netip"
	"sync"
	"testing"
	"time"
)

func newClaimTxn(t *testing.T, tb *txnTable, now time.Time) *txn {
	t.Helper()
	x := &txn{
		origin: txnKey{netip.MustParseAddrPort("192.0.2.1:2123"), 7},
		alts:   []target{{name: "b"}},
	}
	dest := netip.MustParseAddrPort("192.0.2.2:2123")
	if err := tb.add(x, dest, now, func(uint32) ([]byte, error) { return []byte{1}, nil }); err != nil {
		t.Fatal(err)
	}
	return x
}

// A response processed before the sweep claims the txn keeps it out of failover.
func TestSweepSkipsCompletedCreate(t *testing.T) {
	tb := newTxnTable(0)
	now := time.Now()
	x := newClaimTxn(t, tb, now)
	if ok, dup := tb.claimResponse(x); !ok || dup {
		t.Fatal("claimResponse failed on a pending txn")
	}
	_, _, fo := tb.sweep(now.Add(time.Second), 50*time.Millisecond, 2, time.Minute)
	if len(fo) != 0 {
		t.Fatal("responding txn must not fail over")
	}
	tb.complete(x, []byte{2}, now)
	_, _, fo = tb.sweep(now.Add(time.Second), 50*time.Millisecond, 2, time.Minute)
	if len(fo) != 0 {
		t.Fatal("completed txn must not fail over")
	}
	if tb.claimFailover(x) {
		t.Fatal("completed txn must not be claimable")
	}
}

// A response arriving between the sweep and the failover is stale.
func TestResponseAfterSweepClaim(t *testing.T) {
	tb := newTxnTable(0)
	now := time.Now()
	x := newClaimTxn(t, tb, now)
	_, _, fo := tb.sweep(now.Add(time.Second), 50*time.Millisecond, 2, time.Minute)
	if len(fo) != 1 || fo[0] != x {
		t.Fatalf("failover = %v", fo)
	}
	if tb.byOutbound(x.out) != nil {
		t.Fatal("claimed txn must not match late responses")
	}
	if ok, dup := tb.claimResponse(x); ok || dup {
		t.Fatal("late response must be rejected")
	}
	if tb.claimFailover(x) {
		t.Fatal("txn claimed twice")
	}
	if _, _, fo = tb.sweep(now.Add(2*time.Second), 50*time.Millisecond, 2, time.Minute); len(fo) != 0 {
		t.Fatal("claimed txn swept twice")
	}
}

// Concurrent sweep and response: exactly one side wins.
func TestSweepResponseRace(t *testing.T) {
	for i := 0; i < 200; i++ {
		tb := newTxnTable(0)
		now := time.Now()
		x := newClaimTxn(t, tb, now)
		var wg sync.WaitGroup
		var won, failed bool
		wg.Add(2)
		go func() { defer wg.Done(); won, _ = tb.claimResponse(x) }()
		go func() {
			defer wg.Done()
			_, _, fo := tb.sweep(now.Add(time.Second), 50*time.Millisecond, 2, time.Minute)
			failed = len(fo) == 1
		}()
		wg.Wait()
		if won == failed {
			t.Fatalf("iteration %d: response won=%v failover=%v", i, won, failed)
		}
	}
}
