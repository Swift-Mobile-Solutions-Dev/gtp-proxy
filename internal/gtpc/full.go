package gtpc

import (
	"github.com/Swift-Mobile-Solutions-Dev/gtp-proxy/internal/config"
	"github.com/Swift-Mobile-Solutions-Dev/gtp-proxy/internal/session"
	"github.com/wmnsk/go-gtp/gtpv2/message"
)

// planFullRequest prepares the user-plane side of an in-session request of a
// Full Mode session sent by side from. It returns false when the request must
// be rejected. Bearers allocated for a Create Bearer Request are recorded in
// x.pending so the response (or a timeout) can bind or release them.
func (e *Engine) planFullRequest(g *message.Generic, x *txn, from session.Side, cfg *config.CompiledConfig) (*bearerPlan, bool) {
	s := x.sess
	switch x.msgType {
	case msgDeleteBearerReq:
		x.delLBI, x.delEBIs = parseDeleteBearer(g.IEs)
		return nil, true
	}
	uadv, ok := e.advertiseU(cfg, e.sess.View(s).Peer[from.Peer()].Addr())
	if !ok {
		return nil, false
	}
	mode := bmExisting
	if x.msgType == msgCreateBearerReq {
		mode = bmPending
	}
	p, err := e.planBearers(s, from, g.IEs, uadv, mode, nil)
	if p != nil {
		x.pending = p.pending
	}
	if err != nil {
		if p != nil {
			e.discard(s, p.pending)
		}
		return nil, false
	}
	return p, true
}

// fullResponse applies the user-plane side of a response of a Full Mode
// session sent by side responder. It returns false when the response cannot
// be relayed safely (no S8-U address to advertise).
func (e *Engine) fullResponse(g *message.Generic, x *txn, cause uint8, responder session.Side, mode bearerMode) bool {
	s := x.sess
	switch x.msgType {
	case msgDeleteBearerReq:
		if !accepted(cause) {
			return true
		}
		if x.delLBI != 0 {
			e.sess.Remove(s)
			return true
		}
		for _, ebi := range x.delEBIs {
			if b := e.sess.FindBearer(s, ebi); b != nil {
				e.sess.RemoveBearer(s, b)
			}
		}
		return true
	case msgCreateBearerReq:
		mode = bmBind
		if !accepted(cause) {
			e.discard(s, x.pending)
			return true
		}
	}
	uadv, ok := e.advertiseU(e.cfg(), x.origin.peer.Addr())
	if !ok {
		e.discard(s, x.pending)
		return false
	}
	p, err := e.planBearers(s, responder, g.IEs, uadv, mode, x.pending)
	if err != nil {
		e.log.Warn("bearer context mismatch in response", "type", x.msgType, "error", err)
	}
	if p != nil {
		e.apply(s, p)
	}
	if mode == bmBind {
		// Pending bearers the response did not confirm are released.
		for _, b := range x.pending {
			if p == nil || !p.has(b) {
				e.sess.RemoveBearer(s, b)
			}
		}
	}
	return true
}
