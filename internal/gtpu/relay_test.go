package gtpu

import (
	"context"
	"encoding/binary"
	"net"
	"net/netip"
	"sync/atomic"
	"testing"
	"time"

	"github.com/Swift-Mobile-Solutions-Dev/gtp-proxy/internal/session"
)

var (
	addrA = netip.MustParseAddr("127.0.0.1")
	addrB = netip.MustParseAddr("192.0.2.10")
)

func listen(t testing.TB) *net.UDPConn {
	t.Helper()
	c, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { c.Close() })
	return c
}

func port(c *net.UDPConn) uint16 { return uint16(c.LocalAddr().(*net.UDPAddr).Port) }

// gpdu builds a G-PDU with the given TEID and payload.
func gpdu(teid uint32, payload []byte) []byte {
	b := make([]byte, 8+len(payload))
	b[0], b[1] = 0x30, MsgGPDU
	binary.BigEndian.PutUint16(b[2:4], uint16(len(payload)))
	binary.BigEndian.PutUint32(b[4:8], teid)
	copy(b[8:], payload)
	return b
}

func startRelay(t *testing.T, peer *net.UDPConn, o Options) (*Relay, *net.UDPConn) {
	t.Helper()
	conn := listen(t)
	o.Workers = 2
	if peer != nil {
		o.PeerPort = port(peer)
	}
	r, err := New(conn, o)
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan struct{})
	go func() { r.Run(ctx); close(done) }()
	t.Cleanup(func() { cancel(); <-done })
	return r, conn
}

func recv(t *testing.T, c *net.UDPConn) []byte {
	t.Helper()
	buf := make([]byte, 2048)
	c.SetReadDeadline(time.Now().Add(2 * time.Second))
	n, err := c.Read(buf)
	if err != nil {
		t.Fatalf("read: %v", err)
	}
	return buf[:n]
}

func expectNone(t *testing.T, c *net.UDPConn) {
	t.Helper()
	c.SetReadDeadline(time.Now().Add(100 * time.Millisecond))
	if n, err := c.Read(make([]byte, 2048)); err == nil {
		t.Fatalf("unexpected packet (%d bytes)", n)
	}
}

func TestForwardRewritesTEID(t *testing.T) {
	peer, sender := listen(t), listen(t)
	var touched atomic.Uint32
	r, conn := startRelay(t, peer, Options{OnActivity: func(teid uint32, _ time.Time) { touched.Store(teid) }})
	err := r.Upsert(session.Forward{LocalTEID: 0x100, From: session.SGW, Src: addrA,
		Dst: session.Endpoint{Addr: addrA, TEID: 0x200}})
	if err != nil {
		t.Fatal(err)
	}
	sender.WriteTo(gpdu(0x100, []byte("hello")), conn.LocalAddr())
	got := recv(t, peer)
	if binary.BigEndian.Uint32(got[4:8]) != 0x200 || string(got[8:]) != "hello" {
		t.Fatalf("bad forwarded packet % x", got)
	}
	// Counters and the activity hook run right after the send returns, which
	// can be after the datagram has been received here.
	deadline := time.Now().Add(time.Second)
	for (r.Stats.TxPackets.Load() != 1 || touched.Load() != 0x100) && time.Now().Before(deadline) {
		time.Sleep(time.Millisecond)
	}
	if r.Stats.TxPackets.Load() != 1 || r.Stats.RxPackets.Load() != 1 || touched.Load() != 0x100 {
		t.Fatalf("stats/touch: tx=%d rx=%d touched=%x", r.Stats.TxPackets.Load(), r.Stats.RxPackets.Load(), touched.Load())
	}
	r.Delete(0x100)
	if r.Rules() != 0 {
		t.Fatal("rule not deleted")
	}
}

func TestSourceMismatchDropped(t *testing.T) {
	peer, sender := listen(t), listen(t)
	r, conn := startRelay(t, peer, Options{})
	r.Upsert(session.Forward{LocalTEID: 1, Src: addrB, Dst: session.Endpoint{Addr: addrA, TEID: 2}})
	sender.WriteTo(gpdu(1, []byte("x")), conn.LocalAddr())
	expectNone(t, peer)
	if r.Stats.DropSrcMismatch.Load() != 1 {
		t.Fatal("source mismatch not counted")
	}
}

func TestUnknownTEIDErrorIndication(t *testing.T) {
	sender := listen(t)
	r, conn := startRelay(t, nil, Options{})
	sender.WriteTo(gpdu(0xdead, nil), conn.LocalAddr())
	got := recv(t, sender)
	h, ok := parseHeader(got)
	if !ok || h.typ != MsgErrorIndication {
		t.Fatalf("not an error indication: % x", got)
	}
	if teid, ok := parseErrorIndication(got, h); !ok || teid != 0xdead {
		t.Fatalf("teid = %x ok=%v", teid, ok)
	}
	// The counter is bumped right after the send returns, which can be after
	// the datagram has been received here.
	deadline := time.Now().Add(time.Second)
	for r.Stats.ErrIndSent.Load() != 1 && time.Now().Before(deadline) {
		time.Sleep(time.Millisecond)
	}
	if r.Stats.DropUnknownTEID.Load() != 1 || r.Stats.ErrIndSent.Load() != 1 {
		t.Fatalf("stats: unknown_teid=%d err_ind_sent=%d", r.Stats.DropUnknownTEID.Load(), r.Stats.ErrIndSent.Load())
	}
}

func TestErrorIndicationRateLimit(t *testing.T) {
	sender := listen(t)
	r, _ := startRelay(t, nil, Options{MaxErrorsPerSec: 2})
	for i := 0; i < 10; i++ {
		r.Handle(gpdu(0xbeef, nil), netip.MustParseAddrPort(sender.LocalAddr().String()))
	}
	if got := r.Stats.ErrIndSent.Load(); got > 4 { // allow a window rollover
		t.Fatalf("sent %d error indications", got)
	}
	if r.Stats.DropRateLimited.Load() == 0 {
		t.Fatal("expected rate limiting")
	}
}

func TestEchoRequest(t *testing.T) {
	sender := listen(t)
	r, conn := startRelay(t, nil, Options{})
	req := []byte{0x32, MsgEchoRequest, 0, 4, 0, 0, 0, 0, 0x12, 0x34, 0, 0}
	sender.WriteTo(req, conn.LocalAddr())
	got := recv(t, sender)
	if got[1] != MsgEchoResponse || got[8] != 0x12 || got[9] != 0x34 || got[12] != ieRecovery {
		t.Fatalf("bad echo response % x", got)
	}
	if h, ok := parseHeader(got); !ok || h.end != len(got) {
		t.Fatal("echo response length invalid")
	}
	if r.Stats.EchoRequests.Load() != 1 {
		t.Fatal("echo not counted")
	}
}

func TestReceivedErrorIndication(t *testing.T) {
	sender := listen(t)
	var gotTEID atomic.Uint32
	r, conn := startRelay(t, nil, Options{OnErrorIndication: func(teid uint32, _ netip.AddrPort) { gotTEID.Store(teid) }})
	var b [40]byte
	n := buildErrorIndication(b[:], 0x4242, addrB, 1)
	sender.WriteTo(b[:n], conn.LocalAddr())
	deadline := time.Now().Add(2 * time.Second)
	for gotTEID.Load() == 0 && time.Now().Before(deadline) {
		time.Sleep(5 * time.Millisecond)
	}
	if gotTEID.Load() != 0x4242 || r.Stats.ErrIndRecv.Load() != 1 {
		t.Fatalf("teid=%x", gotTEID.Load())
	}
}

func TestMalformedAndUnsupported(t *testing.T) {
	r, _ := startRelay(t, nil, Options{})
	src := netip.MustParseAddrPort("127.0.0.1:9")
	for _, b := range [][]byte{
		{},                                      // empty
		{0x30, MsgGPDU, 0, 0},                   // short
		{0x50, MsgGPDU, 0, 0, 0, 0, 0, 1},       // version 2
		{0x20, MsgGPDU, 0, 0, 0, 0, 0, 1},       // PT=0 (GTP')
		{0x30, MsgGPDU, 0, 9, 0, 0, 0, 1},       // length beyond datagram
		{0x32, MsgGPDU, 0, 2, 0, 0, 0, 1, 0, 0}, // options flagged, too short
	} {
		r.Handle(b, src)
	}
	if got := r.Stats.DropMalformed.Load(); got != 6 {
		t.Fatalf("malformed = %d", got)
	}
	r.Handle([]byte{0x30, 99, 0, 0, 0, 0, 0, 1}, src)
	if r.Stats.DropUnsupported.Load() != 1 {
		t.Fatal("unsupported not counted")
	}
}

func TestUpsertValidation(t *testing.T) {
	r, _ := startRelay(t, nil, Options{})
	if r.Upsert(session.Forward{LocalTEID: 0, Dst: session.Endpoint{Addr: addrA, TEID: 1}}) == nil ||
		r.Upsert(session.Forward{LocalTEID: 1}) == nil {
		t.Fatal("invalid rules must be rejected")
	}
}

// The relay hot path (parse, lookup, rewrite, send) must not allocate.
func TestHandleZeroAlloc(t *testing.T) {
	peer := listen(t)
	r, _ := startRelay(t, peer, Options{})
	r.Upsert(session.Forward{LocalTEID: 7, Src: addrA, Dst: session.Endpoint{Addr: addrA, TEID: 8}})
	src := netip.AddrPortFrom(addrA, 40000)
	pkt := gpdu(7, make([]byte, 1000))
	allocs := testing.AllocsPerRun(200, func() {
		binary.BigEndian.PutUint32(pkt[4:8], 7) // undo the previous rewrite
		r.Handle(pkt, src)
	})
	if allocs != 0 {
		t.Fatalf("allocs/op = %v, want 0", allocs)
	}
	if r.Stats.DropUnknownTEID.Load() != 0 || r.Stats.TxPackets.Load() < 200 {
		t.Fatalf("packets did not take the forward path: %+v", &r.Stats)
	}
}

func BenchmarkLookupRewrite(b *testing.B) {
	r, _ := New(listen(b), Options{})
	r.Upsert(session.Forward{LocalTEID: 7, Dst: session.Endpoint{Addr: addrA, TEID: 8}})
	pkt := gpdu(7, make([]byte, 1400))
	b.ReportAllocs()
	b.SetBytes(int64(len(pkt)))
	b.RunParallel(func(pb *testing.PB) {
		p := append([]byte(nil), pkt...)
		for pb.Next() {
			binary.BigEndian.PutUint32(p[4:8], 7) // undo the previous rewrite
			h, _ := parseHeader(p)
			e, _ := r.rules.get(h.teid)
			binary.BigEndian.PutUint32(p[4:8], e.Dst.TEID)
		}
	})
}

func BenchmarkHandle(b *testing.B) {
	sink := listen(b)
	r, _ := New(listen(b), Options{PeerPort: port(sink)})
	r.Upsert(session.Forward{LocalTEID: 7, Src: addrA, Dst: session.Endpoint{Addr: addrA, TEID: 8}})
	src := netip.AddrPortFrom(addrA, 40000)
	pkt := gpdu(7, make([]byte, 1400))
	b.ReportAllocs()
	b.SetBytes(int64(len(pkt)))
	b.RunParallel(func(pb *testing.PB) {
		p := append([]byte(nil), pkt...)
		for pb.Next() {
			binary.BigEndian.PutUint32(p[4:8], 7) // undo the previous rewrite
			r.Handle(p, src)
		}
	})
}
