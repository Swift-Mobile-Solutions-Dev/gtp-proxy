package gtpc

import (
	"errors"
	"net/netip"
	"time"

	"github.com/Swift-Mobile-Solutions-Dev/gtp-proxy/internal/config"
	"github.com/Swift-Mobile-Solutions-Dev/gtp-proxy/internal/security"
	"github.com/Swift-Mobile-Solutions-Dev/gtp-proxy/internal/session"
	"github.com/wmnsk/go-gtp/gtpv2/ie"
	"github.com/wmnsk/go-gtp/gtpv2/message"
)

const causeMandatoryIEMissing = 70

// handle processes one datagram. buf is only valid for the duration of the call.
func (e *Engine) handle(buf []byte, src netip.AddrPort, now time.Time) {
	g, err := message.ParseGeneric(buf)
	if err != nil || g.Header.Version() != 2 || g.Header.IsPiggybacking() {
		e.drop(src.Addr(), dropMalformed)
		return
	}
	cfg := e.cfg()
	if cfg == nil {
		e.drop(src.Addr(), dropNoConfig)
		return
	}
	if !e.admit(cfg, src.Addr(), now) {
		return
	}
	t := g.Header.Type
	switch {
	case t == msgEchoRequest:
		e.echo(g, src)
	case t == msgEchoResponse:
		rec, has := recoveryOf(g.IEs)
		e.paths.Response(src, g.Header.SequenceNumber, rec, has, now)
	default:
		isReq, known := relayed[t]
		switch {
		case !known:
			e.drop(src.Addr(), dropUnsupported)
		case isReq:
			e.handleRequest(g, src, cfg, now)
		default:
			e.handleResponse(g, src, now)
		}
	}
}

func (e *Engine) echo(g *message.Generic, src netip.AddrPort) {
	b, err := build(msgEchoResponse, false, 0, g.Header.SequenceNumber, []*ie.IE{ie.NewRecovery(e.recovery)})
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
	if rec, ok := recoveryOf(g.IEs); ok && cfg.Trusted(src.Addr()) {
		e.paths.ObserveRecovery(src, rec)
	}
	imsi, apn, ok := imsiAPN(g.IEs)
	if !ok || sender == nil {
		e.reject(src, msgCreateSessionRequest, peerTEID, seq, causeMandatoryIEMissing)
		return
	}
	sec := &cfg.Config.Security
	if sec.StrictIMSIValidation && !security.ValidIMSI(imsi) {
		e.rejectFor(dropInvalidIMSI, src, msgCreateSessionRequest, peerTEID, seq, causeInvalidMsgFormat)
		return
	}
	if !security.PLMNAllowed(imsi, sec.AllowedPLMNs) {
		e.rejectFor(dropPLMNNotListed, src, msgCreateSessionRequest, peerTEID, seq, causeRequestRejected)
		return
	}
	m, ok := cfg.Matcher.Lookup(imsi, apn)
	if !ok || m.Backend == nil {
		e.reject(src, msgCreateSessionRequest, peerTEID, seq, causeMissingAPN)
		return
	}
	pgw, err := netip.ParseAddrPort(m.Backend.Control)
	if err != nil || (m.Mode != config.ModeSimple1a && m.Mode != config.ModeSimple1b && m.Mode != config.ModeFull) {
		e.reject(src, msgCreateSessionRequest, peerTEID, seq, causeRequestRejected)
		return
	}
	pgw = normalize(pgw)

	x := &txn{origin: txnKey{src, seq}, msgType: msgCreateSessionRequest, respTEID: peerTEID, fromSGW: true, started: now}
	ies := g.IEs
	var plan *bearerPlan
	if m.Mode != config.ModeSimple1a {
		full := m.Mode == config.ModeFull
		adv, ok := e.advertise(cfg)
		if !ok {
			e.log.Error("simple-1b and full mode require listeners.gtp-c-advertise or a specific gtp-c bind address")
			e.reject(src, msgCreateSessionRequest, peerTEID, seq, causeRequestRejected)
			return
		}
		uadv, ok := e.advertiseU(cfg)
		if full && !ok {
			e.log.Error("full mode requires an S8-U advertise address")
			e.reject(src, msgCreateSessionRequest, peerTEID, seq, causeRequestRejected)
			return
		}
		s, err := e.sess.Reserve(session.NewParams{
			IMSI: imsi, APN: apn, Full: full, SGW: src, PGW: pgw,
			SGWCTEID: peerTEID, Limit: sessionLimit(cfg), Now: now,
		})
		if err != nil {
			e.reject(src, msgCreateSessionRequest, peerTEID, seq, causeNoResources)
			return
		}
		x.sess, x.creating = s, true
		rewriteFTEIDs(ies, adv, e.sess.View(s).ProxyC[session.PGW])
		if full {
			p, err := e.planBearers(s, session.SGW, ies, uadv, bmCreate, nil)
			if err != nil {
				e.sess.Remove(s)
				e.reject(src, msgCreateSessionRequest, peerTEID, seq, causeRequestRejected)
				return
			}
			plan = p
			e.sess.SetLBI(s, p.lbi)
		}
	}
	teid := g.Header.TEID
	err = e.txns.add(x, pgw, now, func(seq uint32) ([]byte, error) {
		return build(msgCreateSessionRequest, true, teid, seq, ies)
	})
	if err != nil {
		if x.sess != nil {
			e.sess.Remove(x.sess)
		}
		if errors.Is(err, errTxnTableFull) {
			// Drop rather than answer: replying to a possibly spoofed source
			// would turn the proxy into a reflector.
			e.drop(src.Addr(), dropTxnFull)
			e.log.Warn("transaction table full, dropping create session", "src", src)
			return
		}
		e.reject(src, msgCreateSessionRequest, peerTEID, seq, causeRequestRejected)
		return
	}
	if plan != nil {
		e.apply(x.sess, plan)
	}
	e.forwarded(src.Addr())
	e.send(x.fwd, pgw)
}

// handleSessionRequest relays an in-session request (Mode 1B and Full; in
// Mode 1A these never reach the proxy).
func (e *Engine) handleSessionRequest(g *message.Generic, src netip.AddrPort, cfg *config.CompiledConfig, now time.Time) {
	seq, t := g.Header.SequenceNumber, g.Header.Type
	s, from, found := e.sess.LookupC(g.Header.TEID)
	if !found || !g.Header.HasTEID() {
		e.reject(src, t, 0, seq, causeContextNotFound)
		return
	}
	v := e.sess.View(s)
	to := from.Peer()
	peer, peerTEID, dest, destTEID, local := v.Peer[from], v.PeerC[from], v.Peer[to], v.PeerC[to], v.ProxyC[to]
	fromSGW := from == session.SGW
	if peer != src {
		e.drop(src.Addr(), dropSpoofed)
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
	e.sess.Touch(s, now)
	var plan *bearerPlan
	if s.Full {
		var ok bool
		if plan, ok = e.planFullRequest(g, x, from, cfg); !ok {
			e.reject(src, t, peerTEID, seq, causeRequestRejected)
			return
		}
	}
	if err := e.txns.add(x, dest, now, func(seq uint32) ([]byte, error) {
		return build(t, true, destTEID, seq, ies)
	}); err != nil {
		if plan != nil {
			e.discard(s, plan.pending)
		}
		if errors.Is(err, errTxnTableFull) {
			e.drop(src.Addr(), dropTxnFull)
			e.log.Warn("transaction table full, dropping session request", "src", src)
			return
		}
		e.reject(src, t, peerTEID, seq, causeRequestRejected)
		return
	}
	if changed {
		e.sess.SetPeerC(s, from, newTEID)
	}
	if plan != nil {
		e.apply(s, plan)
	}
	e.forwarded(src.Addr())
	e.send(x.fwd, dest)
}

// handleResponse maps a response back to the requester that caused it.
func (e *Engine) handleResponse(g *message.Generic, src netip.AddrPort, now time.Time) {
	x := e.txns.byOutbound(txnKey{src, g.Header.SequenceNumber})
	if x == nil || g.Header.Type != x.msgType+1 {
		e.drop(src.Addr(), dropUnmatched)
		return
	}
	// The response matched an outstanding request, so its Recovery IE is
	// attributable to src (not blindly spoofable).
	if rec, ok := recoveryOf(g.IEs); ok {
		e.paths.ObserveRecovery(src, rec)
	}
	if x.internal {
		e.txns.expire(x) // proxy-originated teardown: nothing to relay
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
		if !e.rewriteResponse(g, x, cause, now) {
			e.drop(src.Addr(), dropBadResponse)
			return
		}
	}
	b, err := build(g.Header.Type, g.Header.HasTEID(), teid, x.origin.seq, g.IEs)
	if err != nil {
		e.drop(src.Addr(), dropBadResponse)
		return
	}
	if x.msgType == msgCreateSessionRequest {
		result := "rejected"
		if accepted(cause) {
			result = "accepted"
		}
		e.m.ObserveCSR(now.Sub(x.started), result)
	}
	e.txns.complete(x, b, now)
	e.forwarded(src.Addr())
	e.send(b, x.origin.peer)
}

// rewriteResponse applies session logic (Mode 1B and Full) to a response in
// place. It returns false when the response must not be relayed (session
// already gone).
func (e *Engine) rewriteResponse(g *message.Generic, x *txn, cause uint8, now time.Time) bool {
	s := x.sess
	e.sess.Touch(s, now)
	cfg := e.cfg()
	if x.creating {
		sender := senderFTEID(g.IEs)
		if !accepted(cause) || sender == nil {
			e.sess.Remove(s)
			return true
		}
		sgwFacing, err := e.sess.Activate(s, sender.TEIDGREKey)
		if err != nil {
			return false
		}
		if adv, ok := e.advertise(cfg); ok {
			rewriteFTEIDs(g.IEs, adv, sgwFacing)
		}
		return !s.Full || e.fullResponse(g, x, cause, session.PGW, bmCreated)
	}
	// Responder is the PGW for SGW-originated requests, and vice versa; the
	// F-TEID it announces must point at the proxy-owned TEID facing the
	// original requester.
	responder := session.SGW
	if x.fromSGW {
		responder = session.PGW
	}
	local := e.sess.View(s).ProxyC[responder.Peer()]
	if adv, ok := e.advertise(cfg); ok {
		if f, n := rewriteFTEIDs(g.IEs, adv, local); n > 0 && f != nil {
			e.sess.SetPeerC(s, responder, f.TEIDGREKey)
		}
	}
	if s.Full && !e.fullResponse(g, x, cause, responder, bmExisting) {
		return false
	}
	if g.Header.Type == msgDeleteSessionResp && (accepted(cause) || cause == causeContextNotFound) {
		e.sess.Remove(s)
	}
	return true
}
