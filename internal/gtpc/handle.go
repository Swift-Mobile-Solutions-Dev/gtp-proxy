package gtpc

import (
	"errors"
	"net/netip"
	"time"

	"github.com/Swift-Mobile-Solutions-Dev/gtp-proxy/internal/config"
	"github.com/wmnsk/go-gtp/gtpv2/ie"
	"github.com/wmnsk/go-gtp/gtpv2/message"
)

const causeMandatoryIEMissing = 70

// handle processes one datagram. buf is only valid for the duration of the call.
func (e *Engine) handle(buf []byte, src netip.AddrPort, now time.Time) {
	g, err := message.ParseGeneric(buf)
	if err != nil || g.Header.Version() != 2 || g.Header.IsPiggybacking() {
		e.Stats.Dropped.Add(1)
		return
	}
	cfg := e.cfg()
	if cfg == nil {
		e.Stats.Dropped.Add(1)
		return
	}
	t := g.Header.Type
	switch {
	case t == msgEchoRequest:
		e.echo(g, src)
	case t == msgEchoResponse:
	default:
		isReq, known := relayed[t]
		switch {
		case !known:
			e.Stats.Dropped.Add(1)
		case isReq:
			e.handleRequest(g, src, cfg, now)
		default:
			e.handleResponse(g, src, now)
		}
	}
}

func (e *Engine) echo(g *message.Generic, src netip.AddrPort) {
	b, err := build(msgEchoResponse, false, 0, g.Header.SequenceNumber, []*ie.IE{ie.NewRecovery(0)})
	if err == nil {
		e.send(b, src)
	}
}

// reject answers a request locally with the given cause.
func (e *Engine) reject(src netip.AddrPort, reqType uint8, teid, seq uint32, cause uint8) {
	e.Stats.Rejected.Add(1)
	b, err := build(reqType+1, true, teid, seq, []*ie.IE{ie.NewCause(cause, 0, 0, 0, nil)})
	if err == nil {
		e.send(b, src)
	}
}

func (e *Engine) handleRequest(g *message.Generic, src netip.AddrPort, cfg *config.CompiledConfig, now time.Time) {
	origin := txnKey{src, g.Header.SequenceNumber}
	if x := e.txns.byOrigin(origin, g.Header.Type); x != nil {
		// Originator retransmission: replay the answer or re-forward.
		e.Stats.Duplicates.Add(1)
		if r := e.txns.cached(x); r != nil {
			e.send(r, src)
		} else {
			e.send(x.fwd, x.out.peer)
		}
		return
	}
	if g.Header.Type == msgCreateSessionRequest {
		e.handleCreate(g, src, cfg, now)
		return
	}
	e.handleSessionRequest(g, src, cfg, now)
}

// handleCreate routes a Create Session Request by IMSI prefix and APN.
func (e *Engine) handleCreate(g *message.Generic, src netip.AddrPort, cfg *config.CompiledConfig, now time.Time) {
	seq := g.Header.SequenceNumber
	sender := senderFTEID(g.IEs)
	var peerTEID uint32
	if sender != nil {
		peerTEID = sender.TEIDGREKey
	}
	if cfg.Config.Security.EnforcePeerAllowlist {
		if _, ok := cfg.PeerFor(src.Addr()); !ok {
			e.Stats.Dropped.Add(1)
			e.log.Warn("create session from peer outside allowlist", "src", src)
			return
		}
	}
	imsi, apn, ok := imsiAPN(g.IEs)
	if !ok || sender == nil {
		e.reject(src, msgCreateSessionRequest, peerTEID, seq, causeMandatoryIEMissing)
		return
	}
	m, ok := cfg.Matcher.Lookup(imsi, apn)
	if !ok || m.Backend == nil {
		e.reject(src, msgCreateSessionRequest, peerTEID, seq, causeMissingAPN)
		return
	}
	pgw, err := netip.ParseAddrPort(m.Backend.Control)
	if err != nil || (m.Mode != config.ModeSimple1a && m.Mode != config.ModeSimple1b) {
		e.reject(src, msgCreateSessionRequest, peerTEID, seq, causeRequestRejected)
		return
	}
	pgw = normalize(pgw)

	x := &txn{origin: txnKey{src, seq}, msgType: msgCreateSessionRequest, respTEID: peerTEID, fromSGW: true}
	ies := g.IEs
	if m.Mode == config.ModeSimple1b {
		adv, ok := e.advertise(cfg)
		if !ok {
			e.log.Error("simple-1b requires listeners.gtp-c-advertise or a specific gtp-c bind address")
			e.reject(src, msgCreateSessionRequest, peerTEID, seq, causeRequestRejected)
			return
		}
		s, ok := e.sess.reserve(src, pgw, peerTEID, sessionLimit(cfg))
		if !ok {
			e.reject(src, msgCreateSessionRequest, peerTEID, seq, causeNoResources)
			return
		}
		x.sess, x.creating = s, true
		rewriteFTEIDs(ies, adv, s.pgwFacing)
	}
	teid := g.Header.TEID
	err = e.txns.add(x, pgw, now, func(seq uint32) ([]byte, error) {
		return build(msgCreateSessionRequest, true, teid, seq, ies)
	})
	if err != nil {
		if x.sess != nil {
			e.sess.remove(x.sess)
		}
		if errors.Is(err, errTxnTableFull) {
			// Drop rather than answer: replying to a possibly spoofed source
			// would turn the proxy into a reflector.
			e.Stats.Dropped.Add(1)
			e.log.Warn("transaction table full, dropping create session", "src", src)
			return
		}
		e.reject(src, msgCreateSessionRequest, peerTEID, seq, causeRequestRejected)
		return
	}
	e.Stats.Forwarded.Add(1)
	e.send(x.fwd, pgw)
}

// handleSessionRequest relays an in-session request (Mode 1B only; in Mode 1A
// these never reach the proxy).
func (e *Engine) handleSessionRequest(g *message.Generic, src netip.AddrPort, cfg *config.CompiledConfig, now time.Time) {
	seq, t := g.Header.SequenceNumber, g.Header.Type
	s, fromSGW := e.sess.lookup(g.Header.TEID)
	if s == nil || !g.Header.HasTEID() {
		e.reject(src, t, 0, seq, causeContextNotFound)
		return
	}
	v := e.sess.view(s)
	peer, peerTEID, dest, destTEID, local := v.sgw, v.sgwTEID, v.pgw, v.pgwTEID, v.pgwFacing
	if !fromSGW {
		peer, peerTEID, dest, destTEID, local = v.pgw, v.pgwTEID, v.sgw, v.sgwTEID, v.sgwFacing
	}
	if peer != src {
		e.Stats.Dropped.Add(1)
		e.log.Warn("session request from unexpected source", "src", src, "expected", peer)
		return
	}
	adv, ok := e.advertise(cfg)
	if !ok {
		e.reject(src, t, peerTEID, seq, causeRequestRejected)
		return
	}
	newTEID, changed := uint32(0), false
	if f, n := rewriteFTEIDs(g.IEs, adv, local); n > 0 && f != nil {
		// The requester announced a new C-TEID; applied once the forward is registered.
		peerTEID, newTEID, changed = f.TEIDGREKey, f.TEIDGREKey, true
	}
	x := &txn{origin: txnKey{src, seq}, msgType: t, respTEID: peerTEID, sess: s, fromSGW: fromSGW}
	ies := g.IEs
	if err := e.txns.add(x, dest, now, func(seq uint32) ([]byte, error) {
		return build(t, true, destTEID, seq, ies)
	}); err != nil {
		if errors.Is(err, errTxnTableFull) {
			e.Stats.Dropped.Add(1)
			e.log.Warn("transaction table full, dropping session request", "src", src)
			return
		}
		e.reject(src, t, peerTEID, seq, causeRequestRejected)
		return
	}
	if changed {
		e.sess.setPeerTEID(s, fromSGW, newTEID)
	}
	e.Stats.Forwarded.Add(1)
	e.send(x.fwd, dest)
}

// handleResponse maps a response back to the requester that caused it.
func (e *Engine) handleResponse(g *message.Generic, src netip.AddrPort, now time.Time) {
	x := e.txns.byOutbound(txnKey{src, g.Header.SequenceNumber})
	if x == nil || g.Header.Type != x.msgType+1 {
		e.Stats.Dropped.Add(1)
		return
	}
	if e.txns.cached(x) != nil {
		e.Stats.Duplicates.Add(1)
		return
	}
	cause := causeOf(g.IEs)
	teid := g.Header.TEID
	if s := x.sess; s != nil {
		teid = x.respTEID
		if !e.rewriteResponse(g, x, cause) {
			e.Stats.Dropped.Add(1)
			return
		}
	}
	b, err := build(g.Header.Type, g.Header.HasTEID(), teid, x.origin.seq, g.IEs)
	if err != nil {
		e.Stats.Dropped.Add(1)
		return
	}
	e.txns.complete(x, b, now)
	e.Stats.Forwarded.Add(1)
	e.send(b, x.origin.peer)
}

// rewriteResponse applies Mode 1B session logic to a response in place. It
// returns false when the response must not be relayed (session already gone).
func (e *Engine) rewriteResponse(g *message.Generic, x *txn, cause uint8) bool {
	s := x.sess
	if x.creating {
		sender := senderFTEID(g.IEs)
		if !accepted(cause) || sender == nil {
			e.sess.remove(s)
			return true
		}
		sgwFacing, ok := e.sess.activate(s, sender.TEIDGREKey)
		if !ok {
			return false
		}
		if adv, ok := e.advertise(e.cfg()); ok {
			rewriteFTEIDs(g.IEs, adv, sgwFacing)
		}
		return true
	}
	// Responder is the PGW for SGW-originated requests, and vice versa; the
	// F-TEID it announces must point at the proxy-owned TEID facing the
	// original requester.
	v := e.sess.view(s)
	local := v.pgwFacing
	if x.fromSGW {
		local = v.sgwFacing
	}
	if adv, ok := e.advertise(e.cfg()); ok {
		if f, n := rewriteFTEIDs(g.IEs, adv, local); n > 0 && f != nil {
			// The responder is on the opposite side of the requester.
			e.sess.setPeerTEID(s, !x.fromSGW, f.TEIDGREKey)
		}
	}
	if g.Header.Type == msgDeleteSessionResp && (accepted(cause) || cause == causeContextNotFound) {
		e.sess.remove(s)
	}
	return true
}
