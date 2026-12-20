package gtpu

import (
	"encoding/binary"
	"net/netip"
	"testing"

	"github.com/Swift-Mobile-Solutions-Dev/gtp-proxy/internal/session"
)

// ipv4 builds an IPv4 packet of total bytes (header 20) with the given DF flag and TOS.
func ipv4(total int, df bool, tos uint8, proto uint8) []byte {
	p := make([]byte, total)
	p[0], p[1] = 0x45, tos
	binary.BigEndian.PutUint16(p[2:4], uint16(total))
	if df {
		p[6] = 0x40
	}
	p[8], p[9] = 64, proto
	copy(p[12:16], []byte{192, 0, 2, 1})    // source
	copy(p[16:20], []byte{198, 51, 100, 9}) // destination
	return p
}

func ipv6(total int, tc uint8) []byte {
	p := make([]byte, total)
	p[0], p[1] = 0x60|tc>>4, tc<<4
	binary.BigEndian.PutUint16(p[4:6], uint16(total-40))
	p[6], p[7] = 17, 64
	copy(p[8:24], netip.MustParseAddr("2001:db8::1").AsSlice())
	copy(p[24:40], netip.MustParseAddr("2001:db8::2").AsSlice())
	return p
}

func TestCheckMTU(t *testing.T) {
	dst4, dst6 := netip.MustParseAddr("192.0.2.9"), netip.MustParseAddr("2001:db8::9")
	pol := &Policy{PathMTU: 1400}
	// Outer IPv4 overhead 28, GTP header 8: inner up to 1364 fits.
	cases := []struct {
		name  string
		dst   netip.Addr
		inner []byte
		pol   *Policy
		want  mtuVerdict
	}{
		{"fits exactly", dst4, ipv4(1364, true, 0, 17), pol, mtuOK},
		{"df oversize", dst4, ipv4(1365, true, 0, 17), pol, mtuDropNoFrag},
		{"fragmentable forward", dst4, ipv4(1500, false, 0, 17), pol, mtuFragment},
		{"fragmentable drop", dst4, ipv4(1500, false, 0, 17), &Policy{PathMTU: 1400, DropFragmentable: true}, mtuDropFrag},
		{"ipv6 never fragmentable", dst4, ipv6(1500, 0), pol, mtuDropNoFrag},
		{"ipv6 outer has larger overhead", dst6, ipv4(1356, true, 0, 17), pol, mtuDropNoFrag}, // 48+8+1356 > 1400
		{"ipv6 outer fits", dst6, ipv4(1344, true, 0, 17), pol, mtuOK},
	}
	for _, c := range cases {
		got, _ := checkMTU(c.pol, c.dst, 8+len(c.inner), 8, c.inner)
		if got != c.want {
			t.Errorf("%s: verdict %d, want %d", c.name, got, c.want)
		}
	}
	if _, max := checkMTU(pol, dst4, 8+1500, 8, ipv4(1500, true, 0, 17)); max != 1364 {
		t.Errorf("max inner = %d, want 1364", max)
	}
}

func TestPayloadOffsetExtensionHeaders(t *testing.T) {
	// E flag with one 4-byte extension header (PDU session container-like).
	b := []byte{0x34, MsgGPDU, 0, 0, 0, 0, 0, 1, 0, 0, 0, 0x85, 0x01, 0xAA, 0xBB, 0x00, 0x45, 0x00, 0x00, 0x14}
	binary.BigEndian.PutUint16(b[2:4], uint16(len(b)-8))
	h, ok := parseHeader(b)
	if !ok {
		t.Fatal("header rejected")
	}
	off, ok := payloadOffset(b, h)
	if !ok || off != 16 || b[off] != 0x45 {
		t.Fatalf("offset = %d ok=%v", off, ok)
	}
	// Extension length running past the message is rejected.
	b[12] = 9
	if _, ok := payloadOffset(b, h); ok {
		t.Fatal("overlong extension header accepted")
	}
}

func TestInnerTOS(t *testing.T) {
	if got := innerTOS(ipv4(40, false, 0xb8|0x01, 17)); got != 0xb8 { // EF + ECN stripped
		t.Errorf("v4 tos = %#x", got)
	}
	if got := innerTOS(ipv6(60, 0x2e<<2)); got != 0xb8 {
		t.Errorf("v6 tc = %#x", got)
	}
	if innerTOS([]byte{0x10, 0xff}) != 0 || innerTOS(nil) != 0 {
		t.Error("non-IP payload must give 0")
	}
}

func verify(b []byte, acc uint32) bool { return checksum(b, acc) == 0 }

func TestICMPFragNeededV4(t *testing.T) {
	inner := ipv4(1500, true, 0, 17)
	buf := make([]byte, 2048)
	n, v6, ok := buildICMPError(buf, 0x300, inner, 1364)
	if !ok || v6 {
		t.Fatal("no ICMPv4 error generated")
	}
	if buf[1] != MsgGPDU || binary.BigEndian.Uint32(buf[4:8]) != 0x300 || int(binary.BigEndian.Uint16(buf[2:4])) != n-8 {
		t.Fatalf("bad G-PDU header % x", buf[:8])
	}
	ip := buf[8:n]
	if ip[9] != 1 || !verify(ip[:20], 0) || !verify(ip[20:], 0) {
		t.Fatal("bad IP/ICMP checksum or protocol")
	}
	if ip[20] != 3 || ip[21] != 4 || binary.BigEndian.Uint16(ip[26:28]) != 1364 {
		t.Fatalf("bad ICMP header % x", ip[20:28])
	}
	if netip.AddrFrom4([4]byte(ip[16:20])).String() != "192.0.2.1" || netip.AddrFrom4([4]byte(ip[12:16])).String() != "198.51.100.9" {
		t.Fatal("ICMP must be addressed to the original sender")
	}
	if len(ip) != 20+8+28 { // original header + 8 bytes
		t.Fatalf("quoted length = %d", len(ip)-28)
	}
}

func TestICMPPacketTooBigV6(t *testing.T) {
	inner := ipv6(1500, 0)
	buf := make([]byte, 2048)
	n, v6, ok := buildICMPError(buf, 7, inner, 1300)
	if !ok || !v6 {
		t.Fatal("no ICMPv6 error generated")
	}
	ip := buf[8:n]
	if ip[0]>>4 != 6 || ip[6] != 58 || ip[40] != 2 || binary.BigEndian.Uint32(ip[44:48]) != 1300 {
		t.Fatalf("bad ICMPv6 packet % x", ip[:48])
	}
	if len(ip) != 1280 {
		t.Fatalf("ICMPv6 error must be capped at 1280 bytes, got %d", len(ip))
	}
	var ph [40]byte
	copy(ph[0:32], ip[8:40])
	binary.BigEndian.PutUint32(ph[32:36], uint32(len(ip)-40))
	ph[39] = 58
	if !verify(ip[40:], sum(ph[:], 0)) {
		t.Fatal("bad ICMPv6 checksum")
	}
	// The advertised MTU never drops below the IPv6 minimum.
	buildICMPError(buf, 7, inner, 900)
	if binary.BigEndian.Uint32(buf[8+44:8+48]) != 1280 {
		t.Fatal("PTB MTU below 1280")
	}
}

func TestICMPSuppressed(t *testing.T) {
	buf := make([]byte, 2048)
	icmpErr := ipv4(100, true, 0, 1)
	icmpErr[20] = 3 // Destination Unreachable
	frag := ipv4(1500, true, 0, 17)
	frag[7] = 0x10 // non-zero fragment offset
	mcast := ipv4(1500, true, 0, 17)
	copy(mcast[12:16], []byte{224, 0, 0, 1})
	for name, p := range map[string][]byte{"icmp error": icmpErr, "fragment": frag, "multicast source": mcast, "short": {0x45}, "empty": nil} {
		if _, _, ok := buildICMPError(buf, 1, p, 1300); ok {
			t.Errorf("%s: ICMP error generated", name)
		}
	}
	echo := ipv4(1500, true, 0, 1) // ICMP echo request (type 0 payload byte = 0 -> echo reply)
	echo[20] = 8
	if _, _, ok := buildICMPError(buf, 1, echo, 1300); !ok {
		t.Error("ICMP echo must be answerable")
	}
}

func TestRelayDropsOversizeDF(t *testing.T) {
	peer, sender := listen(t), listen(t)
	r, conn := startRelay(t, peer, Options{Policy: &Policy{PathMTU: 1400, ICMPErrors: true}})
	if err := r.Upsert(session.Forward{LocalTEID: 0x100, Src: addrA,
		Dst:     session.Endpoint{Addr: addrA, TEID: 0x200},
		Reverse: session.Endpoint{Addr: addrA, TEID: 0x300}}); err != nil {
		t.Fatal(err)
	}
	sender.WriteTo(gpdu(0x100, ipv4(1500, true, 0, 17)), conn.LocalAddr())
	icmp := recv(t, peer) // goes through the reverse tunnel
	if binary.BigEndian.Uint32(icmp[4:8]) != 0x300 || icmp[8+20] != 3 || icmp[8+21] != 4 {
		t.Fatalf("expected Fragmentation Needed via reverse TEID, got % x", icmp[:32])
	}
	expectNone(t, peer)
	if r.Stats.DropMTU.Load() != 1 || r.Stats.ICMPSent.Load() != 1 {
		t.Fatalf("stats: mtu=%d icmp=%d", r.Stats.DropMTU.Load(), r.Stats.ICMPSent.Load())
	}

	// A packet that fits is forwarded untouched.
	sender.WriteTo(gpdu(0x100, ipv4(1300, true, 0, 17)), conn.LocalAddr())
	if got := recv(t, peer); binary.BigEndian.Uint32(got[4:8]) != 0x200 {
		t.Fatalf("fitting packet not forwarded: % x", got[:8])
	}
}

func TestRelayOversizePolicies(t *testing.T) {
	peer, sender := listen(t), listen(t)
	r, conn := startRelay(t, peer, Options{Policy: &Policy{PathMTU: 1400}})
	r.Upsert(session.Forward{LocalTEID: 1, Src: addrA, Dst: session.Endpoint{Addr: addrA, TEID: 2}})

	// Fragmentable (no DF): forwarded by default...
	sender.WriteTo(gpdu(1, ipv4(1500, false, 0, 17)), conn.LocalAddr())
	recv(t, peer)
	if r.Stats.OversizeFragmented.Load() != 1 || r.Stats.DropMTU.Load() != 0 {
		t.Fatal("fragmentable oversize packet should be forwarded")
	}
	// ...and dropped once the policy is reloaded; no ICMP without a reverse tunnel.
	r.SetPolicy(Policy{PathMTU: 1400, DropFragmentable: true, ICMPErrors: true})
	sender.WriteTo(gpdu(1, ipv4(1500, false, 0, 17)), conn.LocalAddr())
	expectNone(t, peer)
	if r.Stats.DropMTU.Load() != 1 {
		t.Fatal("fragmentable oversize packet should be dropped by policy")
	}
	// Policy off: everything passes.
	r.SetPolicy(Policy{})
	sender.WriteTo(gpdu(1, ipv4(3000, true, 0, 17)), conn.LocalAddr())
	recv(t, peer)
}

func TestRelayMalformedExtensionDropped(t *testing.T) {
	peer, sender := listen(t), listen(t)
	r, conn := startRelay(t, peer, Options{Policy: &Policy{PathMTU: 1400}})
	r.Upsert(session.Forward{LocalTEID: 1, Src: addrA, Dst: session.Endpoint{Addr: addrA, TEID: 2}})
	pkt := []byte{0x34, MsgGPDU, 0, 6, 0, 0, 0, 1, 0, 0, 0, 0x85, 0x00, 0, 0, 0} // zero-length extension
	binary.BigEndian.PutUint16(pkt[2:4], uint16(len(pkt)-8))
	sender.WriteTo(pkt, conn.LocalAddr())
	expectNone(t, peer)
	if r.Stats.DropMalformed.Load() != 1 {
		t.Fatal("malformed extension chain not counted")
	}
}
