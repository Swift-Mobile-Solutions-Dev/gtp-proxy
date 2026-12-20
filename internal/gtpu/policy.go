package gtpu

import (
	"net/netip"

	"github.com/Swift-Mobile-Solutions-Dev/gtp-proxy/internal/config"
)

// Policy is the hot-reloadable path MTU / QoS behaviour of the relay.
type Policy struct {
	// PathMTU is the IP MTU of the egress path (0 = no check).
	PathMTU int
	// DropFragmentable drops oversize packets that the outer IP layer could
	// fragment (IPv4 without DF); otherwise they are forwarded and fragmented.
	DropFragmentable bool
	// ICMPErrors answers dropped oversize packets with ICMP Fragmentation
	// Needed / Packet Too Big through the reverse tunnel.
	ICMPErrors bool
	// PreserveDSCP copies the inner DSCP onto the outbound UDP packet.
	PreserveDSCP bool
}

// PolicyFromConfig converts the gtpu config section.
func PolicyFromConfig(g config.GTPU) Policy {
	return Policy{
		PathMTU:          g.PathMTU,
		DropFragmentable: g.OversizePolicy == config.OversizeDrop,
		ICMPErrors:       g.ICMPErrors,
		PreserveDSCP:     g.PreserveDSCP,
	}
}

// SetPolicy atomically replaces the relay policy.
func (r *Relay) SetPolicy(p Policy) { r.policy.Store(&p) }

// outerOverhead is the IP + UDP header size of a GTP-U packet sent to dst.
func outerOverhead(dst netip.Addr) int {
	if dst.Unmap().Is4() {
		return 20 + 8
	}
	return 40 + 8
}

// payloadOffset returns where the inner (T-PDU) packet starts in a G-PDU,
// walking any extension headers.
func payloadOffset(b []byte, h header) (int, bool) {
	off := h.hlen
	if b[0]&0x04 == 0 { // E flag: no extension headers
		return off, off <= h.end
	}
	if h.hlen < 12 {
		return 0, false
	}
	next := b[11]
	for next != 0 {
		if off >= h.end {
			return 0, false
		}
		l := int(b[off]) * 4
		if l == 0 || off+l > h.end {
			return 0, false
		}
		next = b[off+l-1]
		off += l
	}
	return off, true
}

// innerTOS returns the DSCP bits (as an IPv4 TOS / IPv6 Traffic Class byte
// with ECN cleared) of an inner IP packet, 0 if it is not IP.
func innerTOS(p []byte) uint8 {
	if len(p) < 2 {
		return 0
	}
	switch p[0] >> 4 {
	case 4:
		return p[1] & 0xfc
	case 6:
		return (p[0]<<4 | p[1]>>4) & 0xfc
	}
	return 0
}

// mtuVerdict classifies a G-PDU against the path MTU.
type mtuVerdict uint8

const (
	mtuOK         mtuVerdict = iota
	mtuFragment              // oversize but fragmentable and policy allows it
	mtuDropFrag              // oversize, fragmentable, policy says drop
	mtuDropNoFrag            // oversize and cannot be fragmented (DF / IPv6)
)

// checkMTU compares the outer packet size with the path MTU. maxInner is the
// largest inner packet that fits.
func checkMTU(p *Policy, dst netip.Addr, msgLen, innerOff int, inner []byte) (v mtuVerdict, maxInner int) {
	overhead := outerOverhead(dst)
	maxInner = p.PathMTU - overhead - innerOff
	if overhead+msgLen <= p.PathMTU {
		return mtuOK, maxInner
	}
	if len(inner) > 0 {
		switch inner[0] >> 4 {
		case 6:
			return mtuDropNoFrag, maxInner
		case 4:
			if len(inner) >= 8 && inner[6]&0x40 != 0 {
				return mtuDropNoFrag, maxInner
			}
		}
	}
	if p.DropFragmentable {
		return mtuDropFrag, maxInner
	}
	return mtuFragment, maxInner
}
