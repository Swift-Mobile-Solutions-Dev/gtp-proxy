package gtpc

import (
	"encoding/binary"
	"time"

	"github.com/wmnsk/go-gtp/gtpv2/ie"
)

// Overload Control Information (3GPP TS 29.274 §8.120): a grouped IE of type
// 180 (ie.OverloadControlInformation) carrying a Sequence Number (type 183),
// an Overload Reduction Metric (type 182, 0-100 %) and a Period of Validity
// (an EPC Timer, type 156).

const maxBackendOCIValidity = time.Hour // bound on a backend-advertised validity

// encodeTimer encodes d as an EPC Timer value, rounding up and never
// producing the "infinite" or "stopped" encodings.
func encodeTimer(d time.Duration) *ie.IE {
	const maxVal = 31
	switch {
	case d <= 0:
		return ie.NewEPCTimerRaw(0x01) // 2 s
	case d <= maxVal*2*time.Second:
		return ie.NewEPCTimerRaw(uint8((d + 2*time.Second - 1) / (2 * time.Second)))
	case d <= maxVal*time.Minute:
		return ie.NewEPCTimerRaw(0x20 | uint8((d+time.Minute-1)/time.Minute))
	default:
		v := (d + 10*time.Minute - 1) / (10 * time.Minute)
		return ie.NewEPCTimerRaw(0x40 | uint8(min(v, maxVal)))
	}
}

// newOCI builds an Overload Control Information IE.
func newOCI(seq uint32, reduction uint8, validity time.Duration) *ie.IE {
	var s [4]byte
	binary.BigEndian.PutUint32(s[:], seq)
	return ie.NewGroupedIE(ie.OverloadControlInformation,
		ie.New(ie.SequenceNumber, 0, s[:]),
		ie.New(ie.Metric, 0, []byte{min(reduction, 100)}),
		encodeTimer(validity))
}

// parseOCI decodes an OCI IE. ok is false when a mandatory child is missing.
func parseOCI(i *ie.IE) (seq uint32, reduction uint8, validity time.Duration, ok bool) {
	children := i.ChildIEs
	if len(children) == 0 {
		var err error
		if children, err = ie.ParseMultiIEs(i.Payload); err != nil {
			return 0, 0, 0, false
		}
	}
	var gotSeq, gotMetric, gotTimer bool
	for _, c := range children {
		if c == nil {
			continue
		}
		switch c.Type {
		case ie.SequenceNumber:
			if len(c.Payload) >= 4 {
				seq, gotSeq = binary.BigEndian.Uint32(c.Payload), true
			}
		case ie.Metric:
			if len(c.Payload) >= 1 {
				reduction, gotMetric = c.Payload[0], true
			}
		case ie.EPCTimer:
			if d, err := c.EPCTimer(); err == nil {
				validity, gotTimer = min(d, maxBackendOCIValidity), true
			}
		}
	}
	return seq, reduction, validity, gotSeq && gotMetric && gotTimer
}

// stripOCI removes top-level OCI IEs from ies and returns the first one.
func stripOCI(ies []*ie.IE) (out []*ie.IE, oci *ie.IE) {
	out = ies[:0]
	for _, i := range ies {
		if i != nil && i.Type == ie.OverloadControlInformation {
			if oci == nil {
				oci = i
			}
			continue
		}
		out = append(out, i)
	}
	return out, oci
}
