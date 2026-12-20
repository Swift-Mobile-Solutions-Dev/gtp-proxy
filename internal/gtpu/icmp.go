package gtpu

import (
	"encoding/binary"
	"net/netip"
)

const (
	icmp4Unreach     = 3
	icmp4FragNeeded  = 4
	icmp6PacketBig   = 2
	ipv6MinMTU       = 1280
	maxICMP6Original = ipv6MinMTU - 40 - 8
)

// buildICMPError writes a G-PDU (stamped with teid) into dst carrying the ICMP
// error answering the oversize inner packet: Destination Unreachable /
// Fragmentation Needed (RFC 792, RFC 1191) for IPv4, Packet Too Big (RFC 4443)
// for IPv6. The error appears to come from the inner packet's destination, as
// the relay has no inner IP address of its own. It returns the length written,
// the IP family and false when no error must be generated (RFC 1122 §3.2.2:
// never in reply to ICMP errors, fragments or non-unicast packets).
func buildICMPError(dst []byte, teid uint32, inner []byte, mtu int) (n int, v6 bool, ok bool) {
	if len(inner) < 1 {
		return 0, false, false
	}
	const gtp = 8
	var payload int
	switch inner[0] >> 4 {
	case 4:
		payload, ok = icmp4Frag(dst[gtp:], inner, mtu)
	case 6:
		payload, ok = icmp6TooBig(dst[gtp:], inner, mtu)
		v6 = true
	}
	if !ok {
		return 0, false, false
	}
	dst[0], dst[1] = flagV1PT, MsgGPDU
	binary.BigEndian.PutUint16(dst[2:4], uint16(payload))
	binary.BigEndian.PutUint32(dst[4:8], teid)
	return gtp + payload, v6, true
}

func icmp4Frag(dst, inner []byte, mtu int) (int, bool) {
	if len(inner) < 20 {
		return 0, false
	}
	ihl := int(inner[0]&0x0f) * 4
	if ihl < 20 || len(inner) < ihl {
		return 0, false
	}
	if binary.BigEndian.Uint16(inner[6:8])&0x1fff != 0 { // not the first fragment
		return 0, false
	}
	src, _ := netip.AddrFromSlice(inner[12:16])
	if src.IsUnspecified() || src.IsMulticast() || inner[12] >= 240 || src == netip.AddrFrom4([4]byte{255, 255, 255, 255}) {
		return 0, false
	}
	if inner[9] == 1 && (len(inner) <= ihl || (inner[ihl] != 0 && inner[ihl] != 8)) {
		return 0, false // ICMP error in reply to an ICMP error
	}
	orig := inner[:min(len(inner), ihl+8)]
	total := 20 + 8 + len(orig)
	if len(dst) < total {
		return 0, false
	}
	ip, icmp := dst[:20], dst[20:total]
	ip[0], ip[1] = 0x45, 0xc0 // version 4, IHL 5, DSCP CS6
	binary.BigEndian.PutUint16(ip[2:4], uint16(total))
	binary.BigEndian.PutUint16(ip[4:8], 0)
	ip[8], ip[9] = 64, 1
	ip[10], ip[11] = 0, 0
	copy(ip[12:16], inner[16:20]) // from the original destination
	copy(ip[16:20], inner[12:16]) // to the original source
	binary.BigEndian.PutUint16(ip[10:12], checksum(ip, 0))
	icmp[0], icmp[1] = icmp4Unreach, icmp4FragNeeded
	icmp[2], icmp[3] = 0, 0
	icmp[4], icmp[5] = 0, 0
	binary.BigEndian.PutUint16(icmp[6:8], uint16(min(max(mtu, 68), 65535)))
	copy(icmp[8:], orig)
	binary.BigEndian.PutUint16(icmp[2:4], checksum(icmp, 0))
	return total, true
}

func icmp6TooBig(dst, inner []byte, mtu int) (int, bool) {
	if len(inner) < 40 {
		return 0, false
	}
	src, _ := netip.AddrFromSlice(inner[8:24])
	if src.IsUnspecified() || src.IsMulticast() {
		return 0, false
	}
	if inner[6] == 58 && (len(inner) < 41 || inner[40] < 128) {
		return 0, false // ICMPv6 error in reply to an ICMPv6 error
	}
	orig := inner[:min(len(inner), maxICMP6Original)]
	total := 40 + 8 + len(orig)
	if len(dst) < total {
		return 0, false
	}
	ip, icmp := dst[:40], dst[40:total]
	ip[0], ip[1], ip[2], ip[3] = 0x60, 0, 0, 0
	binary.BigEndian.PutUint16(ip[4:6], uint16(8+len(orig)))
	ip[6], ip[7] = 58, 64
	copy(ip[8:24], inner[24:40]) // from the original destination
	copy(ip[24:40], inner[8:24]) // to the original source
	icmp[0], icmp[1] = icmp6PacketBig, 0
	icmp[2], icmp[3] = 0, 0
	// An IPv6 path never has an MTU below 1280 (RFC 8200 §5).
	binary.BigEndian.PutUint32(icmp[4:8], uint32(max(mtu, ipv6MinMTU)))
	copy(icmp[8:], orig)
	// Checksum over the IPv6 pseudo-header (RFC 4443 §2.3).
	var ph [40]byte
	copy(ph[0:32], ip[8:40])
	binary.BigEndian.PutUint32(ph[32:36], uint32(len(icmp)))
	ph[39] = 58
	binary.BigEndian.PutUint16(icmp[2:4], checksum(icmp, sum(ph[:], 0)))
	return total, true
}

// sum adds b to the running 16-bit ones'-complement sum.
func sum(b []byte, acc uint32) uint32 {
	for len(b) >= 2 {
		acc += uint32(b[0])<<8 | uint32(b[1])
		b = b[2:]
	}
	if len(b) == 1 {
		acc += uint32(b[0]) << 8
	}
	return acc
}

// checksum returns the Internet checksum of b starting from acc.
func checksum(b []byte, acc uint32) uint16 {
	acc = sum(b, acc)
	for acc>>16 != 0 {
		acc = acc&0xffff + acc>>16
	}
	return ^uint16(acc)
}
