package gtpc

import (
	"errors"
	"net/netip"
	"strconv"
	"time"

	"github.com/Swift-Mobile-Solutions-Dev/gtp-proxy/internal/config"
	"github.com/Swift-Mobile-Solutions-Dev/gtp-proxy/internal/guard"
	"github.com/Swift-Mobile-Solutions-Dev/gtp-proxy/internal/metrics"
	"github.com/Swift-Mobile-Solutions-Dev/gtp-proxy/internal/session"
	"github.com/wmnsk/go-gtp/gtpv2/ie"
	"github.com/wmnsk/go-gtp/gtpv2/message"
)

const (
	causeMandatoryIEMissing = 70
	causeInvalidFormat      = 68
)

// handle processes one datagram. buf is only valid for the duration of the call.
func (e *Engine) handle(buf []byte, src netip.AddrPort, now time.Time) {
	g, err := message.ParseGeneric(buf)
	if err != nil || g.Header.Version() != 2 || g.Header.IsPiggybacking() {
		e.drop(metrics.CauseMalformed, src.Addr())
		return
	}
	cfg := e.cfg()
	if cfg == nil {
		e.drop(metrics.CauseNoConfig, src.Addr())
		return
	}
	t := g.Header.Type
	switch {
	case t == msgEchoRequest:
		// Residual risk: a spoofed Echo Request from a tracked peer's address
		// carrying a new Recovery value is indistinguishable from a real
		// restart announcement without GTP-level authentication (use network
		// ingress filtering / IPsec).
		e.observeRecovery(g.IEs, src, now)
		e.echo(g, src)
	case t == msgEchoResponse:
		e.observeEchoResponse(g.IEs, g.Header.SequenceNumber, src, now)
	default:
		isReq, known := relayed[t]
		switch {
		case !known:
			e.drop(metrics.CauseUnsupported, src.Addr())
		case isReq:
			e.handleRequest(g, src, cfg, now)
		default:
			e.handleResponse(g, src, now)
		}
	}
}

// drop accounts a dropped message.
func (e *Engine) drop(cause string, src netip.Addr) {
	e.Stats.Dropped.Add(1)
	e.m.Drop(cause, e.peerName(src))
}

// forwarded accounts a relayed message, attributed to the requesting peer.
func (e *Engine) forwarded(origin netip.Addr) {
	e.Stats.Forwarded.Add(1)
	e.m.Routed(e.peerName(origin))
}

// allow applies the per-peer token bucket (FS.20). Configured peers use their
// rate_limit_pps (or security.default_rate_limit_pps); Create Session
// Requests from unlisted sources share one "unknown" bucket at the default
// rate. Traffic from backends is not limited here.
func (e *Engine) allow(cfg *config.CompiledConfig, src netip.AddrPort, t uint8, now time.Time) bool {
	pps, key := cfg.Config.Security.DefaultRateLimitPPS, metrics.UnknownPeer
	if p, ok := cfg.PeerFor(src.Addr()); ok {
		key = p.Name
		if p.RateLimitPPS > 0 {
			pps = p.RateLimitPPS
		}
	} else if t != msgCreateSessionRequest {
		return true
	}
	return e.lim.Allow(key, pps, now)
}

func (e *Engine) echo(g *message.Generic, src netip.AddrPort) {
	b, err := build(msgEchoResponse, false, 0, g.Header.SequenceNumber, []*ie.IE{ie.NewRecovery(e.ownRC)})
	if err == nil {
		e.send(b, src)
	}
}

// reject answers a request locally with the given cause.
func (e *Engine) reject(src netip.AddrPort, reqType uint8, teid, seq uint32, cause uint8) {
	e.rejectWhy("cause_"+strconv.Itoa(int(cause)), src, reqType, teid, seq, cause)
}

// rejectWhy is reject with an explicit metrics label.
func (e *Engine) rejectWhy(why string, src netip.AddrPort, reqType uint8, teid, seq uint32, cause uint8) {
	e.Stats.Rejected.Add(1)
	e.m.Reject(why, e.peerName(src.Addr()))
	ies := []*ie.IE{ie.NewCause(cause, 0, 0, 0, nil)}
	if reqType == msgCreateSessionRequest {
		if c := e.cfg(); c != nil {
			if o := e.localOCI(c, time.Now()); o != nil {
				ies = append(ies, o)
			}
		}
	}
	b, err := build(reqType+1, true, teid, seq, ies)
	if err == nil {
		e.send(b, src)
	}
}

func (e *Engine) handleRequest(g *message.Generic, src netip.AddrPort, cfg *config.CompiledConfig, now time.Time) {
	if !e.allow(cfg, src, g.Header.Type, now) {
		e.ovl.noteRateLimited(now)
		e.drop(metrics.CauseRateLimited, src.Addr())
		return
	}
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
			e.drop(metrics.CauseNotAllowed, src.Addr())
			e.log.Warn("create session from peer outside allowlist", "src", src)
			return
		}
	}
	imsi, apn, ok := imsiAPN(g.IEs)
	if !ok || sender == nil {
		e.reject(src, msgCreateSessionRequest, peerTEID, seq, causeMandatoryIEMissing)
		return
	}
	if e.draining.Load() {
		e.rejectWhy(metrics.RejectDraining, src, msgCreateSessionRequest, peerTEID, seq, causeNoResources)
		return
	}
	if cfg.Config.Security.StrictIMSIValidation && !guard.ValidIMSI(imsi) {
		e.rejectWhy(metrics.RejectInvalidIMSI, src, msgCreateSessionRequest, peerTEID, seq, causeInvalidFormat)
		return
	}
	if !cfg.PLMNAllowed(imsi) {
		e.rejectWhy(metrics.RejectPLMN, src, msgCreateSessionRequest, peerTEID, seq, causeRequestRejected)
		return
	}
	m, ok := cfg.Matcher.Lookup(imsi, apn)
	e.m.RoutingLookup(ok && m.Backend != nil)
	if !ok || m.Backend == nil {
		e.reject(src, msgCreateSessionRequest, peerTEID, seq, causeMissingAPN)
		return
	}
	if m.Mode != config.ModeSimple1a && m.Mode != config.ModeSimple1b && m.Mode != config.ModeFull {
		e.reject(src, msgCreateSessionRequest, peerTEID, seq, causeRequestRejected)
		return
	}
	cands, allShed := e.selectTargets(m, now)
	if allShed {
		e.rejectWhy(metrics.RejectOCIShed, src, msgCreateSessionRequest, peerTEID, seq, causeNoResources)
		return
	}
	if len(cands) == 0 {
		e.reject(src, msgCreateSessionRequest, peerTEID, seq, causeRequestRejected)
		return
	}
	// The retained copy lets a failover restart the request from scratch; the
	// F-TEID rewrite below mutates g.
	var raw []byte
	if len(cands) > 1 {
		raw, _ = g.Marshal()
	}
	e.startCreate(g, raw, src, cfg, m.Mode, cands, now, false)
}

// startCreate forwards a Create Session Request to cands[0], keeping the rest
// as failover alternatives. retry marks a failover restart (the request was
// already counted and the originator's transaction may be known).
func (e *Engine) startCreate(g *message.Generic, raw []byte, src netip.AddrPort, cfg *config.CompiledConfig, mode string, cands []target, now time.Time, retry bool) {
	seq := g.Header.SequenceNumber
	sender := senderFTEID(g.IEs)
	var peerTEID uint32
	if sender != nil {
		peerTEID = sender.TEIDGREKey
	}
	imsi, apn, _ := imsiAPN(g.IEs)
	pgw := cands[0].addr

	x := &txn{origin: txnKey{src, seq}, msgType: msgCreateSessionRequest, respTEID: peerTEID, fromSGW: true, started: now,
		backend: cands[0].name, alts: cands[1:], mode: mode, raw: raw}
	ies := g.IEs
	var plan *bearerPlan
	if mode != config.ModeSimple1a {
		full := mode == config.ModeFull
		adv, ok := e.advertise(cfg, pgw.Addr())
		if !ok {
			e.log.Error("simple-1b and full mode require listeners.gtp-c-advertise or a specific gtp-c bind address")
			e.reject(src, msgCreateSessionRequest, peerTEID, seq, causeRequestRejected)
			return
		}
		uadv, ok := e.advertiseU(cfg, pgw.Addr())
		if full && !ok {
			e.log.Error("full mode requires an S8-U advertise address")
			e.reject(src, msgCreateSessionRequest, peerTEID, seq, causeRequestRejected)
			return
		}
		// Track both peers for Echo, and check the SGW's Recovery before the
		// new session exists so a restart does not purge it.
		e.rec.Track(src, now)
		e.rec.Track(pgw, now)
		e.observeRecovery(ies, src, now)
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
	err := e.txns.add(x, pgw, now, func(seq uint32) ([]byte, error) {
		return build(msgCreateSessionRequest, true, teid, seq, ies)
	})
	if err != nil {
		if x.sess != nil {
			e.sess.Remove(x.sess)
		}
		if errors.Is(err, errTxnTableFull) {
			// Drop rather than answer: replying to a possibly spoofed source
			// would turn the proxy into a reflector.
			e.drop(metrics.CauseTxnFull, src.Addr())
			e.log.Warn("transaction table full, dropping create session", "src", src)
			return
		}
		e.reject(src, msgCreateSessionRequest, peerTEID, seq, causeRequestRejected)
		return
	}
	if plan != nil {
		e.apply(x.sess, plan)
	}
	if !retry {
		e.forwarded(src.Addr())
	}
	if err := e.trySend(x.fwd, pgw); err != nil {
		e.log.Warn("gtp-c write failed", "to", pgw, "error", err)
		if len(x.alts) > 0 && e.txns.claimFailover(x) {
			e.failoverCreate(x, failoverSendError, now)
			return
		}
		e.health.MarkDown(x.backend, e.downFor(cfg), now)
	}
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
		e.drop(metrics.CauseSpoofed, src.Addr())
		e.log.Warn("session request from unexpected source", "src", src, "expected", peer)
		return
	}
	adv, ok := e.advertise(cfg, dest.Addr())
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
			e.drop(metrics.CauseTxnFull, src.Addr())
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
		e.drop(metrics.CauseUnknownTxn, src.Addr())
		return
	}
	e.observeRecovery(g.IEs, src, now)
	cfg := e.cfg()
	if cfg != nil {
		e.backendResponded(cfg, src)
		g.IEs = e.observeOCI(cfg, g.IEs, src, now)
	}
	if x.internal {
		e.txns.expire(x) // proxy-originated teardown: nothing to relay
		return
	}
	ok, dup := e.txns.claimResponse(x)
	if dup {
		e.Stats.Duplicates.Add(1)
		return
	}
	if !ok {
		e.drop(metrics.CauseUnknownTxn, src.Addr())
		return
	}
	cause := causeOf(g.IEs)
	teid := g.Header.TEID
	if s := x.sess; s != nil {
		teid = x.respTEID
		if !e.rewriteResponse(g, x, cause, now) {
			e.txns.releaseResponse(x)
			e.drop(metrics.CauseInternal, src.Addr())
			return
		}
	}
	if cfg != nil && g.Header.Type == msgCreateSessionResp {
		if o := e.localOCI(cfg, now); o != nil {
			g.IEs = append(g.IEs, o)
		}
	}
	b, err := build(g.Header.Type, g.Header.HasTEID(), teid, x.origin.seq, g.IEs)
	if err != nil {
		e.txns.releaseResponse(x)
		e.drop(metrics.CauseInternal, src.Addr())
		return
	}
	e.txns.complete(x, b, now)
	if !x.started.IsZero() {
		e.m.ObserveCreateSession(now.Sub(x.started))
	}
	e.forwarded(x.origin.peer.Addr())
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
		if adv, ok := e.advertise(cfg, x.origin.peer.Addr()); ok {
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
	if adv, ok := e.advertise(cfg, x.origin.peer.Addr()); ok {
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
