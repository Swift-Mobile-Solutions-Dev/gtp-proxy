package session

import (
	"net/netip"
	"testing"
)

func TestRemoveByPeer(t *testing.T) {
	dp := newRecDP()
	tb := New(Options{Dataplane: dp})
	other := netip.MustParseAddrPort("192.0.2.99:2123")

	s, err := tb.Reserve(NewParams{IMSI: "001010000000001", Full: true, SGW: sgwAP, PGW: pgwAP, Now: t0})
	if err != nil {
		t.Fatal(err)
	}
	b, _ := tb.NewBearer(s, 5)
	_ = tb.SetBearerPeer(s, b, SGW, Endpoint{sgwU, 0xaa})
	_ = tb.SetBearerPeer(s, b, PGW, Endpoint{pgwU, 0xbb})
	keep, _ := tb.Reserve(NewParams{IMSI: "001010000000002", SGW: other, PGW: other, Now: t0})

	addrs := tb.PeerAddrs()
	for _, a := range []netip.Addr{sgwAP.Addr(), pgwAP.Addr(), sgwU, pgwU} {
		if _, ok := addrs[a]; !ok {
			t.Errorf("PeerAddrs missing %v", a)
		}
	}

	// A user-plane address match purges the session and marks the SGW side.
	got := tb.RemoveByPeer(sgwU)
	if len(got) != 1 || got[0].View.ID != s.ID || !got[0].Restarted[SGW] || got[0].Restarted[PGW] {
		t.Fatalf("RemoveByPeer(sgwU) = %+v", got)
	}
	if tb.Len() != 1 || dp.n() != 0 {
		t.Fatalf("len=%d rules=%d, want 1 session and no rules", tb.Len(), dp.n())
	}
	if _, _, ok := tb.LookupC(tb.View(keep).ProxyC[PGW]); !ok {
		t.Fatal("unrelated session must survive")
	}
	if got := tb.RemoveByPeer(pgwAP.Addr()); len(got) != 0 {
		t.Fatalf("second purge removed %d sessions", len(got))
	}
}
