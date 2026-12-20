package session

import "net/netip"

// Side identifies one side of the proxy in a back-to-back S8 session.
type Side uint8

// The two sides of the proxy.
const (
	SGW Side = iota // visited network (serving gateway)
	PGW             // home network (packet gateway)
)

// Peer returns the opposite side.
func (s Side) Peer() Side { return s ^ 1 }

func (s Side) String() string {
	if s == SGW {
		return "sgw"
	}
	return "pgw"
}

// Endpoint is a GTP tunnel endpoint: an address plus the TEID to stamp.
type Endpoint struct {
	Addr netip.Addr
	TEID uint32
}

// Valid reports whether the endpoint is fully known.
func (e Endpoint) Valid() bool { return e.Addr.IsValid() && e.TEID != 0 }

// Forward is one unidirectional GTP-U forwarding rule. A packet received with
// TEID LocalTEID from side From is re-stamped with Dst.TEID and sent to
// Dst.Addr. Every bearer yields up to two rules (uplink and downlink).
type Forward struct {
	LocalTEID uint32     // proxy-owned U-TEID carried by the incoming packet
	From      Side       // side the packet is received from
	Src       netip.Addr // expected source address; invalid means "any"
	Dst       Endpoint   // egress tunnel endpoint
	// Reverse is the sender's own tunnel endpoint (where it receives the
	// opposite direction). It lets the relay return ICMP errors; may be invalid.
	Reverse   Endpoint
	SessionID uint64
}

// DataplaneSync is the contract between the control plane and any GTP-U
// implementation (userspace relay, later eBPF/XDP offload). The session table
// calls it while holding a shard lock, which guarantees per-TEID ordering;
// implementations must therefore be fast and must not call back into the
// table.
type DataplaneSync interface {
	// Upsert installs or replaces the rule keyed by f.LocalTEID.
	Upsert(f Forward) error
	// Delete removes the rule keyed by localTEID. Unknown TEIDs are ignored.
	Delete(localTEID uint32)
}

// NopDataplane ignores all updates (C-plane only operation).
type NopDataplane struct{}

// Upsert implements DataplaneSync.
func (NopDataplane) Upsert(Forward) error { return nil }

// Delete implements DataplaneSync.
func (NopDataplane) Delete(uint32) {}
