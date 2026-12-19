package session

import (
	"fmt"
	"net/netip"
	"sync"
	"testing"
	"time"
)

var (
	sgwAP = netip.MustParseAddrPort("192.0.2.1:2123")
	pgwAP = netip.MustParseAddrPort("192.0.2.10:2123")
	sgwU  = netip.MustParseAddr("192.0.2.2")
	pgwU  = netip.MustParseAddr("192.0.2.11")
	t0    = time.Unix(1_700_000_000, 0)
)

// recDP is a recording DataplaneSync.
type recDP struct {
	mu    sync.Mutex
	rules map[uint32]Forward
}

func newRecDP() *recDP { return &recDP{rules: map[uint32]Forward{}} }

func (d *recDP) Upsert(f Forward) error {
	d.mu.Lock()
	d.rules[f.LocalTEID] = f
	d.mu.Unlock()
	return nil
}

func (d *recDP) Delete(teid uint32) {
	d.mu.Lock()
	delete(d.rules, teid)
	d.mu.Unlock()
}

func (d *recDP) n() int {
	d.mu.Lock()
	defer d.mu.Unlock()
	return len(d.rules)
}

func newSession(t *testing.T, tb *Table, imsi string) *Session {
	t.Helper()
	s, err := tb.Reserve(NewParams{IMSI: imsi, APN: "internet.example", Full: true, SGW: sgwAP, PGW: pgwAP, SGWCTEID: 0x100, Now: t0})
	if err != nil {
		t.Fatal(err)
	}
	return s
}

func TestLifecycleAndLookups(t *testing.T) {
	dp := newRecDP()
	tb := New(Options{Dataplane: dp})
	s := newSession(t, tb, "001010000000001")

	v := tb.View(s)
	if v.Active || v.ProxyC[PGW] == 0 || v.ProxyC[SGW] != 0 {
		t.Fatalf("pending view: %+v", v)
	}
	got, from, ok := tb.LookupC(v.ProxyC[PGW])
	if !ok || got != s || from != PGW {
		t.Fatalf("LookupC pgw-facing: %v %v %v", got, from, ok)
	}
	sgwC, err := tb.Activate(s, 0x200)
	if err != nil {
		t.Fatal(err)
	}
	if got, from, ok := tb.LookupC(sgwC); !ok || got != s || from != SGW {
		t.Fatalf("LookupC sgw-facing: %v %v %v", got, from, ok)
	}
	if _, err := tb.Activate(s, 0x300); err == nil {
		t.Fatal("double activate must fail")
	}
	if l := tb.LookupIMSI("001010000000001"); len(l) != 1 || l[0] != s {
		t.Fatalf("LookupIMSI: %v", l)
	}

	b, err := tb.NewBearer(s, 5)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := tb.NewBearer(s, 5); err != ErrDuplicateEBI {
		t.Fatalf("duplicate EBI: %v", err)
	}
	if err := tb.SetBearerPeer(s, b, SGW, Endpoint{sgwU, 0xaa}); err != nil {
		t.Fatal(err)
	}
	if dp.n() != 1 { // only downlink (PGW->SGW) target known
		t.Fatalf("rules after SGW peer = %d", dp.n())
	}
	if err := tb.SetBearerPeer(s, b, PGW, Endpoint{pgwU, 0xbb}); err != nil {
		t.Fatal(err)
	}
	if dp.n() != 2 {
		t.Fatalf("rules after both peers = %d", dp.n())
	}
	up := dp.rules[b.ProxyU(SGW)] // uplink: from SGW, to PGW
	if up.From != SGW || up.Dst != (Endpoint{pgwU, 0xbb}) || up.Src != sgwU {
		t.Fatalf("uplink rule: %+v", up)
	}
	down := dp.rules[b.ProxyU(PGW)]
	if down.From != PGW || down.Dst != (Endpoint{sgwU, 0xaa}) || down.Src != pgwU {
		t.Fatalf("downlink rule: %+v", down)
	}
	if _, gb, from, ok := tb.LookupU(b.ProxyU(PGW)); !ok || gb != b || from != PGW {
		t.Fatal("LookupU")
	}
	if tb.FindBearer(s, 5) != b {
		t.Fatal("FindBearer")
	}

	// Modify: SGW moved to a new U endpoint.
	if err := tb.SetBearerPeer(s, b, SGW, Endpoint{sgwU, 0xcc}); err != nil {
		t.Fatal(err)
	}
	if dp.rules[b.ProxyU(PGW)].Dst.TEID != 0xcc {
		t.Fatal("downlink rule not updated")
	}

	if !tb.RemoveBearer(s, b) || dp.n() != 0 {
		t.Fatalf("RemoveBearer left %d rules", dp.n())
	}
	if _, _, _, ok := tb.LookupU(b.ProxyU(SGW)); ok {
		t.Fatal("bearer U-TEID still indexed")
	}

	b2, _ := tb.NewBearer(s, 6)
	_ = tb.SetBearerPeer(s, b2, SGW, Endpoint{sgwU, 1})
	_ = tb.SetBearerPeer(s, b2, PGW, Endpoint{pgwU, 2})
	if !tb.Remove(s) || tb.Remove(s) {
		t.Fatal("Remove must succeed exactly once")
	}
	if dp.n() != 0 || tb.Len() != 0 {
		t.Fatalf("leftover: rules=%d len=%d", dp.n(), tb.Len())
	}
	if _, _, ok := tb.LookupC(sgwC); ok {
		t.Fatal("C-TEID still indexed")
	}
	if len(tb.LookupIMSI("001010000000001")) != 0 {
		t.Fatal("IMSI still indexed")
	}
	if err := tb.SetBearerPeer(s, b2, SGW, Endpoint{sgwU, 3}); err != ErrGone {
		t.Fatalf("SetBearerPeer on removed session: %v", err)
	}
}

func TestBindEBIAndPendingBearer(t *testing.T) {
	tb := New(Options{})
	s := newSession(t, tb, "001010000000002")
	b, _ := tb.NewBearer(s, 0)
	if tb.FindBearer(s, 0) != nil {
		t.Fatal("EBI 0 must never match")
	}
	_, _ = tb.NewBearer(s, 5)
	if err := tb.BindEBI(s, b, 5); err != ErrDuplicateEBI {
		t.Fatalf("BindEBI dup: %v", err)
	}
	if err := tb.BindEBI(s, b, 6); err != nil || tb.FindBearer(s, 6) != b {
		t.Fatalf("BindEBI: %v", err)
	}
}

func TestLimitAndBearerCap(t *testing.T) {
	tb := New(Options{})
	var ss []*Session
	for i := 0; i < 3; i++ {
		s, err := tb.Reserve(NewParams{IMSI: fmt.Sprintf("00101000000010%d", i), SGW: sgwAP, PGW: pgwAP, Limit: 3, Now: t0})
		if err != nil {
			t.Fatal(err)
		}
		ss = append(ss, s)
	}
	if _, err := tb.Reserve(NewParams{IMSI: "001010000000199", SGW: sgwAP, PGW: pgwAP, Limit: 3, Now: t0}); err != ErrLimit {
		t.Fatalf("want ErrLimit, got %v", err)
	}
	tb.Remove(ss[0])
	if _, err := tb.Reserve(NewParams{IMSI: "001010000000199", SGW: sgwAP, PGW: pgwAP, Limit: 3, Now: t0}); err != nil {
		t.Fatalf("slot not released: %v", err)
	}
	for i := 0; i < MaxBearers; i++ {
		if _, err := tb.NewBearer(ss[1], 0); err != nil {
			t.Fatal(err)
		}
	}
	if _, err := tb.NewBearer(ss[1], 0); err != ErrTooManyBearers {
		t.Fatalf("want ErrTooManyBearers, got %v", err)
	}
}

func TestSweepAndDrain(t *testing.T) {
	dp := newRecDP()
	tb := New(Options{Dataplane: dp, IdleTTL: time.Hour, PendingTTL: time.Minute})
	pending := newSession(t, tb, "001010000000010")
	idle := newSession(t, tb, "001010000000011")
	busy := newSession(t, tb, "001010000000012")
	for _, s := range []*Session{idle, busy} {
		if _, err := tb.Activate(s, 9); err != nil {
			t.Fatal(err)
		}
	}
	b, _ := tb.NewBearer(idle, 5)
	_ = tb.SetBearerPeer(idle, b, SGW, Endpoint{sgwU, 1})
	_ = tb.SetBearerPeer(idle, b, PGW, Endpoint{pgwU, 2})

	if ex := tb.Sweep(t0.Add(30 * time.Second)); len(ex) != 0 {
		t.Fatalf("premature expiry: %v", ex)
	}
	ex := tb.Sweep(t0.Add(2 * time.Minute))
	if len(ex) != 1 || !ex[0].Pending || ex[0].View.ID != pending.ID {
		t.Fatalf("pending sweep: %+v", ex)
	}
	// User-plane activity keeps a session alive.
	tb.Touch(busy, t0.Add(59*time.Minute))
	tb.TouchU(0xdeadbeef, t0) // unknown TEID is ignored
	ex = tb.Sweep(t0.Add(90 * time.Minute))
	if len(ex) != 1 || ex[0].Pending || ex[0].View.ID != idle.ID || len(ex[0].View.Bearers) != 1 {
		t.Fatalf("idle sweep: %+v", ex)
	}
	if dp.n() != 0 {
		t.Fatalf("idle session left %d dataplane rules", dp.n())
	}
	views := tb.Drain()
	if len(views) != 1 || views[0].ID != busy.ID || tb.Len() != 0 {
		t.Fatalf("drain: %+v len=%d", views, tb.Len())
	}
}

func TestTEIDsUniqueAndShardEncoded(t *testing.T) {
	tb := New(Options{})
	seen := map[uint32]bool{}
	for i := 0; i < 2000; i++ {
		s, err := tb.Reserve(NewParams{IMSI: fmt.Sprintf("0010100%08d", i), SGW: sgwAP, PGW: pgwAP, Now: t0})
		if err != nil {
			t.Fatal(err)
		}
		sgwC, _ := tb.Activate(s, 1)
		b, _ := tb.NewBearer(s, 5)
		for _, id := range []uint32{s.proxyC[PGW], sgwC} {
			if id == 0 || seen[id] || shardOf(id) != s.sh.idx {
				t.Fatalf("bad C-TEID %#x", id)
			}
			seen[id] = true
		}
		for _, id := range b.proxyU {
			if id == 0 || shardOf(id) != s.sh.idx {
				t.Fatalf("bad U-TEID %#x", id)
			}
		}
	}
	// C- and U-TEIDs are separate namespaces, but U-TEIDs must be unique
	// among themselves.
	seenU := map[uint32]bool{}
	for i := range tb.shards {
		for id := range tb.shards[i].byU {
			if seenU[id] {
				t.Fatalf("duplicate U-TEID %#x", id)
			}
			seenU[id] = true
		}
	}
	if len(seenU) != 4000 {
		t.Fatalf("U-TEIDs = %d, want 4000", len(seenU))
	}
}

func TestTEIDGenIsBijective(t *testing.T) {
	g := newTEIDGen()
	seen := make(map[uint32]struct{}, 1<<16)
	for i := 0; i < 1<<16; i++ {
		id := g.next(3)
		if _, dup := seen[id]; dup {
			t.Fatalf("collision after %d allocations", i)
		}
		seen[id] = struct{}{}
	}
}

func TestConcurrentLifecycles(t *testing.T) {
	dp := newRecDP()
	tb := New(Options{Dataplane: dp, IdleTTL: time.Hour})
	const workers, iters = 16, 200
	var wg sync.WaitGroup
	for w := 0; w < workers; w++ {
		wg.Add(1)
		go func(w int) {
			defer wg.Done()
			for i := 0; i < iters; i++ {
				imsi := fmt.Sprintf("0010100%04d%04d", w, i%20)
				s, err := tb.Reserve(NewParams{IMSI: imsi, Full: true, SGW: sgwAP, PGW: pgwAP, Limit: 1000, Now: t0})
				if err != nil {
					t.Errorf("reserve: %v", err)
					return
				}
				sgwC, err := tb.Activate(s, uint32(i+1))
				if err != nil {
					t.Errorf("activate: %v", err)
					return
				}
				for e := uint8(5); e < 8; e++ {
					b, err := tb.NewBearer(s, e)
					if err != nil {
						t.Errorf("bearer: %v", err)
						return
					}
					_ = tb.SetBearerPeer(s, b, SGW, Endpoint{sgwU, 1})
					_ = tb.SetBearerPeer(s, b, PGW, Endpoint{pgwU, 2})
					if _, gb, _, ok := tb.LookupU(b.ProxyU(SGW)); !ok || gb != b {
						t.Errorf("LookupU lost bearer")
					}
					if e == 7 {
						tb.RemoveBearer(s, b)
					}
				}
				if got, _, ok := tb.LookupC(sgwC); !ok || got != s {
					t.Errorf("LookupC lost session")
				}
				_ = tb.LookupIMSI(imsi)
				tb.Touch(s, t0)
				tb.Sweep(t0)
				if i%2 == 0 {
					tb.Remove(s)
				} else {
					tb.Remove(s)
					tb.Remove(s)
				}
			}
		}(w)
	}
	wg.Wait()
	if tb.Len() != 0 || dp.n() != 0 {
		t.Fatalf("leak: len=%d rules=%d", tb.Len(), dp.n())
	}
	for i := range tb.shards {
		sh := &tb.shards[i]
		if len(sh.all)+len(sh.byC)+len(sh.byU)+len(sh.byIMSI) != 0 {
			t.Fatalf("shard %d not empty", i)
		}
	}
}
