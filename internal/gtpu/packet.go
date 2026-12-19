// Package gtpu implements the GTPv1-U (3GPP TS 29.281) userspace relay used
// by Full Mode.
package gtpu

import (
	"encoding/binary"
	"net/netip"
)

// GTPv1-U message types (TS 29.281 §6.1).
const (
	MsgEchoRequest     = 1
	MsgEchoResponse    = 2
	MsgErrorIndication = 26
	MsgEndMarker       = 254
	MsgGPDU            = 255
)

// Information element types.
const (
	ieRecovery  = 14
	ieTEIDDataI = 16
	iePeerAddr  = 133
)

const (
	minHeader  = 8
	flagMask   = 0xF0 // version + PT
	flagV1PT   = 0x30
	flagOpt    = 0x07 // E, S, PN
	flagSeq    = 0x02
	optHdrSize = 4
)

// header is a parsed GTPv1-U mandatory header.
type header struct {
	typ  uint8
	teid uint32
	hlen int // bytes up to the start of the payload / IEs
	end  int // end of the message as given by the length field
}

// parseHeader validates the mandatory header and the length field.
func parseHeader(b []byte) (h header, ok bool) {
	if len(b) < minHeader || b[0]&flagMask != flagV1PT {
		return h, false
	}
	n := int(binary.BigEndian.Uint16(b[2:4]))
	if minHeader+n > len(b) {
		return h, false
	}
	h.hlen = minHeader
	if b[0]&flagOpt != 0 {
		if n < optHdrSize {
			return h, false
		}
		h.hlen += optHdrSize
	}
	h.typ = b[1]
	h.teid = binary.BigEndian.Uint32(b[4:8])
	h.end = minHeader + n
	return h, true
}

// buildEchoResponse writes an Echo Response (with Recovery IE) answering req
// into dst and returns its length. dst must hold at least 14 bytes.
func buildEchoResponse(dst, req []byte) int {
	dst[0] = 0x32 // v1, PT, S
	dst[1] = MsgEchoResponse
	binary.BigEndian.PutUint16(dst[2:4], 6)
	binary.BigEndian.PutUint32(dst[4:8], 0)
	dst[8], dst[9] = 0, 0
	if len(req) >= 10 && req[0]&flagSeq != 0 {
		copy(dst[8:10], req[8:10])
	}
	dst[10], dst[11] = 0, 0
	dst[12], dst[13] = ieRecovery, 0
	return 14
}

// buildErrorIndication writes an Error Indication for teid, naming local as
// the GTP-U peer address, and returns its length. dst needs at least 36 bytes.
func buildErrorIndication(dst []byte, teid uint32, local netip.Addr, seq uint16) int {
	a := local.AsSlice()
	dst[0] = 0x32
	dst[1] = MsgErrorIndication
	binary.BigEndian.PutUint16(dst[2:4], uint16(4+5+3+len(a)))
	binary.BigEndian.PutUint32(dst[4:8], 0)
	binary.BigEndian.PutUint16(dst[8:10], seq)
	dst[10], dst[11] = 0, 0
	dst[12] = ieTEIDDataI
	binary.BigEndian.PutUint32(dst[13:17], teid)
	dst[17] = iePeerAddr
	binary.BigEndian.PutUint16(dst[18:20], uint16(len(a)))
	copy(dst[20:], a)
	return 20 + len(a)
}

// parseErrorIndication extracts the TEID Data I from an Error Indication.
func parseErrorIndication(b []byte, h header) (teid uint32, ok bool) {
	ies := b[h.hlen:h.end]
	for len(ies) > 0 {
		switch t := ies[0]; {
		case t == ieTEIDDataI:
			if len(ies) < 5 {
				return 0, false
			}
			return binary.BigEndian.Uint32(ies[1:5]), true
		case t == ieRecovery:
			if len(ies) < 2 {
				return 0, false
			}
			ies = ies[2:]
		case t&0x80 != 0: // TLV
			if len(ies) < 3 {
				return 0, false
			}
			n := 3 + int(binary.BigEndian.Uint16(ies[1:3]))
			if n > len(ies) {
				return 0, false
			}
			ies = ies[n:]
		default:
			return 0, false // unknown TV element: length not derivable
		}
	}
	return 0, false
}

// buildEchoRequest writes an Echo Request carrying seq into dst and returns
// its length (TS 29.281 §7.2.1). dst must hold at least 12 bytes.
func buildEchoRequest(dst []byte, seq uint16) int {
	dst[0] = 0x32 // v1, PT, S
	dst[1] = MsgEchoRequest
	binary.BigEndian.PutUint16(dst[2:4], 4)
	binary.BigEndian.PutUint32(dst[4:8], 0)
	binary.BigEndian.PutUint16(dst[8:10], seq)
	dst[10], dst[11] = 0, 0
	return 12
}

// parseEchoResponse extracts the sequence number and the Recovery IE of an
// Echo Response. ok is false when the sequence number is absent.
func parseEchoResponse(b []byte, h header) (seq uint16, rec uint8, hasRec, ok bool) {
	if b[0]&flagSeq == 0 || h.hlen > len(b) || h.hlen < minHeader+optHdrSize {
		return 0, 0, false, false
	}
	seq = binary.BigEndian.Uint16(b[8:10])
	ies := b[h.hlen:h.end]
	for len(ies) > 0 {
		switch t := ies[0]; {
		case t == ieRecovery:
			if len(ies) < 2 {
				return seq, 0, false, true
			}
			return seq, ies[1], true, true
		case t&0x80 != 0: // TLV
			if len(ies) < 3 {
				return seq, 0, false, true
			}
			n := 3 + int(binary.BigEndian.Uint16(ies[1:3]))
			if n > len(ies) {
				return seq, 0, false, true
			}
			ies = ies[n:]
		default:
			return seq, 0, false, true
		}
	}
	return seq, 0, false, true
}
