package gtpc

import (
	"net"
	"net/netip"

	"github.com/wmnsk/go-gtp/gtpv2/ie"
	"github.com/wmnsk/go-gtp/gtpv2/message"
)

// GTPv2 message types handled by the engine (3GPP TS 29.274 table 6.1-1).
const (
	msgEchoRequest          = message.MsgTypeEchoRequest
	msgEchoResponse         = message.MsgTypeEchoResponse
	msgCreateSessionRequest = message.MsgTypeCreateSessionRequest
	msgCreateSessionResp    = message.MsgTypeCreateSessionResponse
	msgDeleteSessionReq     = message.MsgTypeDeleteSessionRequest
	msgDeleteSessionResp    = message.MsgTypeDeleteSessionResponse
	msgCreateBearerReq      = message.MsgTypeCreateBearerRequest
	msgDeleteBearerReq      = message.MsgTypeDeleteBearerRequest
)

// Cause values (TS 29.274 table 8.4-1).
const (
	causeRequestAccepted  = 16
	causeContextNotFound  = 64
	causeInvalidMsgFormat = 68
	causeNoResources      = 73
	causeMissingAPN       = 78
	causeRequestRejected  = 94
	causeAcceptedMaxValue = 63
)

// relayed lists the session-management message types the proxy forwards.
// true = request, false = response (TS 29.274 table 6.1-1).
var relayed = map[uint8]bool{
	32: true, 33: false, // Create Session
	34: true, 35: false, // Modify Bearer
	36: true, 37: false, // Delete Session
	38: true, 39: false, // Change Notification
	95: true, 96: false, // Create Bearer
	97: true, 98: false, // Update Bearer
	99: true, 100: false, // Delete Bearer
	176: true, 177: false, // Downlink Data Notification / Acknowledge
}

// toAddr converts a net.IP to a netip.Addr.
func toAddr(ip net.IP) (netip.Addr, bool) {
	a, ok := netip.AddrFromSlice(ip)
	return a.Unmap(), ok
}

// findIE returns the first top-level IE of the given type.
func findIE(ies []*ie.IE, t uint8) *ie.IE {
	for _, i := range ies {
		if i != nil && i.Type == t {
			return i
		}
	}
	return nil
}

// imsiAPN extracts the IMSI and APN of a Create Session Request.
func imsiAPN(ies []*ie.IE) (imsi, apn string, ok bool) {
	i := findIE(ies, ie.IMSI)
	a := findIE(ies, ie.AccessPointName)
	if i == nil || a == nil {
		return "", "", false
	}
	imsi, err1 := i.IMSI()
	apn, err2 := a.AccessPointName()
	if err1 != nil || err2 != nil {
		return "", "", false
	}
	return imsi, apn, true
}

// causeOf returns the Cause value of a response, or 0 when absent.
func causeOf(ies []*ie.IE) uint8 {
	if c := findIE(ies, ie.Cause); c != nil && len(c.Payload) > 0 {
		return c.Payload[0]
	}
	return 0
}

func accepted(cause uint8) bool {
	return cause >= causeRequestAccepted && cause <= causeAcceptedMaxValue
}

// rewriteFTEIDs replaces every top-level F-TEID IE (Bearer Context
// F-TEIDs, i.e. the user plane, are nested and therefore untouched) with one
// pointing at local:teid. It returns the first original F-TEID found.
func rewriteFTEIDs(ies []*ie.IE, local netip.Addr, teid uint32) (orig *ie.FullyQualifiedTEIDFields, n int) {
	for idx, i := range ies {
		if i == nil || i.Type != ie.FullyQualifiedTEID {
			continue
		}
		f, err := i.FullyQualifiedTEID()
		if err != nil {
			continue
		}
		if orig == nil {
			orig = f
		}
		nf := newFTEID(f.InterfaceType, i.Instance(), local, teid)
		if nf == nil {
			continue
		}
		ies[idx] = nf
		n++
	}
	return orig, n
}

// senderFTEID returns the first top-level F-TEID of the message.
func senderFTEID(ies []*ie.IE) *ie.FullyQualifiedTEIDFields {
	for _, i := range ies {
		if i != nil && i.Type == ie.FullyQualifiedTEID {
			if f, err := i.FullyQualifiedTEID(); err == nil {
				return f
			}
		}
	}
	return nil
}

// build marshals a message with the given header fields and IEs.
func build(mtype uint8, hasTEID bool, teid, seq uint32, ies []*ie.IE) ([]byte, error) {
	var g *message.Generic
	if hasTEID {
		g = message.NewGeneric(mtype, teid, seq, ies...)
	} else {
		g = message.NewGenericWithoutTEID(mtype, teid, seq, ies...)
		g.SetLength()
	}
	return g.Marshal()
}
