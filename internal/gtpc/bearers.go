package gtpc

import (
	"errors"
	"net"
	"net/netip"

	"github.com/Swift-Mobile-Solutions-Dev/gtp-proxy/internal/session"
	"github.com/wmnsk/go-gtp/gtpv2/ie"
)

// S5/S8 user-plane F-TEID interface types (TS 29.274 table 8.22-1).
const (
	ifS8SGWU = 4
	ifS8PGWU = 5
)

// errNoBearer is returned when a Bearer Context cannot be tied to a bearer.
var errNoBearer = errors.New("gtpc: bearer context does not match a bearer")

// bearerMode selects how Bearer Contexts are tied to session bearers.
type bearerMode uint8

const (
	bmExisting bearerMode = iota // match by EBI; unknown contexts are left alone
	bmCreated                    // Create Session Response: like bmExisting, rejected contexts drop their bearer
	bmCreate                     // Create Session Request: allocate one bearer per context
	bmPending                    // Create Bearer Request: allocate unbound bearers
	bmBind                       // Create Bearer Response: bind EBIs positionally to pending bearers
)

// peerSet is a deferred "side announced this U endpoint" update.
type peerSet struct {
	b    *session.Bearer
	side session.Side
	ep   session.Endpoint
}

// bearerPlan collects the table changes caused by rewriting one message. The
// IEs are rewritten immediately; table updates that make state visible to the
// dataplane are applied only once the message is actually forwarded.
type bearerPlan struct {
	sets    []peerSet
	pending []*session.Bearer // allocated by bmPending
	drop    []*session.Bearer // bearers whose context was rejected
	bound   []*session.Bearer // confirmed by bmBind
	lbi     uint8             // first EBI seen in bmCreate
}

func (p *bearerPlan) has(b *session.Bearer) bool {
	for _, x := range p.bound {
		if x == b {
			return true
		}
	}
	return false
}

// ownIface returns the interface type of the U endpoint announced by side.
func ownIface(side session.Side) uint8 {
	if side == session.SGW {
		return ifS8SGWU
	}
	return ifS8PGWU
}

// newFTEID builds an F-TEID IE for addr/teid.
func newFTEID(ifType, instance uint8, addr netip.Addr, teid uint32) *ie.IE {
	var v4, v6 net.IP
	if addr.Is4() {
		v4 = net.IP(addr.AsSlice())
	} else {
		v6 = net.IP(addr.AsSlice())
	}
	nf := ie.NewFullyQualifiedTEIDNetIP(ifType, teid, v4, v6)
	if nf != nil {
		nf.SetInstance(instance)
	}
	return nf
}

// fteidEndpoint extracts the address and TEID of a parsed F-TEID.
func fteidEndpoint(f *ie.FullyQualifiedTEIDFields) (session.Endpoint, bool) {
	var a netip.Addr
	var ok bool
	if f.IPv4Address != nil {
		a, ok = toAddr(f.IPv4Address)
	}
	if !ok && f.IPv6Address != nil {
		a, ok = toAddr(f.IPv6Address)
	}
	return session.Endpoint{Addr: a, TEID: f.TEIDGREKey}, ok
}

// planBearers rewrites the user-plane F-TEIDs inside the Bearer Contexts of a
// message sent by side from, replacing each announced endpoint with the
// proxy's address and the U-TEID facing the opposite side. pending is only
// used by bmBind.
func (e *Engine) planBearers(s *session.Session, from session.Side, ies []*ie.IE, uadv netip.Addr, mode bearerMode, pending []*session.Bearer) (*bearerPlan, error) {
	p := &bearerPlan{}
	n := 0
	for idx, ctx := range ies {
		if ctx == nil || ctx.Type != ie.BearerContext || ctx.Instance() != 0 {
			continue
		}
		pos := n
		n++
		var ebi uint8
		if i := findIE(ctx.ChildIEs, ie.EPSBearerID); i != nil {
			ebi, _ = i.EPSBearerID()
		}
		cause := causeOf(ctx.ChildIEs)
		rejected := cause != 0 && !accepted(cause)

		var b *session.Bearer
		var err error
		switch mode {
		case bmCreate:
			if ebi == 0 {
				return nil, errNoBearer
			}
			if b, err = e.sess.NewBearer(s, ebi); err != nil {
				return nil, err
			}
			if p.lbi == 0 {
				p.lbi = ebi
			}
		case bmPending:
			if b, err = e.sess.NewBearer(s, 0); err != nil {
				return p, err
			}
			p.pending = append(p.pending, b)
		case bmBind:
			if pos >= len(pending) {
				return p, errNoBearer
			}
			b = pending[pos]
			if rejected {
				p.drop = append(p.drop, b)
				continue
			}
			if err = e.sess.BindEBI(s, b, ebi); err != nil {
				return p, err
			}
			p.bound = append(p.bound, b)
		default:
			b = e.sess.FindBearer(s, ebi)
			if b != nil && rejected && mode == bmCreated {
				p.drop = append(p.drop, b)
			}
		}
		if b == nil {
			continue
		}
		if nc := e.rewriteContext(s, b, from, ctx, uadv, p); nc != nil {
			ies[idx] = nc
		}
	}
	return p, nil
}

// rewriteContext rewrites the S5/S8-U F-TEIDs of one Bearer Context. It
// returns the replacement context, or nil when nothing changed.
func (e *Engine) rewriteContext(s *session.Session, b *session.Bearer, from session.Side, ctx *ie.IE, uadv netip.Addr, p *bearerPlan) *ie.IE {
	children := make([]*ie.IE, len(ctx.ChildIEs))
	copy(children, ctx.ChildIEs)
	changed := false
	for i, ch := range children {
		if ch == nil || ch.Type != ie.FullyQualifiedTEID {
			continue
		}
		f, err := ch.FullyQualifiedTEID()
		if err != nil {
			continue
		}
		switch f.InterfaceType {
		case ownIface(from):
			// The sender announces its own tunnel endpoint: remember it and
			// advertise the proxy's U-TEID facing the receiver instead.
			ep, ok := fteidEndpoint(f)
			if !ok {
				continue
			}
			p.sets = append(p.sets, peerSet{b: b, side: from, ep: ep})
			if nf := newFTEID(f.InterfaceType, ch.Instance(), uadv, b.ProxyU(from.Peer())); nf != nil {
				children[i], changed = nf, true
			}
		case ownIface(from.Peer()):
			// The sender echoes the receiver's endpoint (as it saw it, i.e.
			// rewritten); give the receiver back its own real endpoint.
			ep := e.sess.BearerPeer(s, b, from.Peer())
			if !ep.Valid() {
				continue
			}
			if nf := newFTEID(f.InterfaceType, ch.Instance(), ep.Addr, ep.TEID); nf != nil {
				children[i], changed = nf, true
			}
		}
	}
	if !changed {
		return nil
	}
	nc := ie.NewGroupedIE(ie.BearerContext, children...)
	if nc == nil {
		return nil
	}
	nc.SetInstance(ctx.Instance())
	return nc
}

// apply commits the deferred table updates of a plan.
func (e *Engine) apply(s *session.Session, p *bearerPlan) {
	for _, ps := range p.sets {
		if err := e.sess.SetBearerPeer(s, ps.b, ps.side, ps.ep); err != nil {
			e.log.Warn("dataplane sync failed", "side", ps.side, "error", err)
		}
	}
	for _, b := range p.drop {
		e.sess.RemoveBearer(s, b)
	}
}

// discard releases bearers allocated by a plan that will not be used.
func (e *Engine) discard(s *session.Session, bs []*session.Bearer) {
	for _, b := range bs {
		e.sess.RemoveBearer(s, b)
	}
}

// parseDeleteBearer extracts the Linked EPS Bearer ID (instance 0, whole PDN
// connection) and the EPS Bearer IDs (instance 1) of a Delete Bearer Request.
func parseDeleteBearer(ies []*ie.IE) (lbi uint8, ebis []uint8) {
	for _, i := range ies {
		if i == nil || i.Type != ie.EPSBearerID {
			continue
		}
		v, err := i.EPSBearerID()
		if err != nil {
			continue
		}
		switch i.Instance() {
		case 0:
			lbi = v
		case 1:
			ebis = append(ebis, v)
		}
	}
	return lbi, ebis
}
