package gtpc

import (
	"net/netip"
	"testing"
)

func TestActivateRemovedSession(t *testing.T) {
	sgw := netip.MustParseAddrPort("192.0.2.1:2123")
	pgw := netip.MustParseAddrPort("192.0.2.2:2123")
	st := newSessionTable()
	s, ok := st.reserve(sgw, pgw, 1, 10)
	if !ok {
		t.Fatal("reserve failed")
	}
	st.remove(s)
	if _, ok := st.activate(s, 7); ok {
		t.Fatal("activate succeeded on removed session")
	}
	if st.len() != 0 || len(st.byID) != 0 {
		t.Fatalf("inconsistent table: n=%d byID=%d", st.len(), len(st.byID))
	}
	s2, _ := st.reserve(sgw, pgw, 1, 10)
	if _, ok := st.activate(s2, 7); !ok || st.len() != 1 || len(st.byID) != 2 {
		t.Fatalf("activate live session: n=%d byID=%d", st.len(), len(st.byID))
	}
}
