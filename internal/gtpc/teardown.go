package gtpc

import (
	"net/netip"
	"time"

	"github.com/Swift-Mobile-Solutions-Dev/gtp-proxy/internal/session"
	"github.com/wmnsk/go-gtp/gtpv2/ie"
)

// defaultLBI is used when the default bearer ID of a session is unknown.
const defaultLBI = 5

// sweepSessions reclaims pending and idle sessions. Idle sessions are torn
// down gracefully: both peers are told to release the PDN connection.
func (e *Engine) sweepSessions(now time.Time) {
	if c := e.cfg(); c != nil {
		e.sess.SetIdleTTL(c.Config.Security.SessionIdleTTL)
	}
	for _, x := range e.sess.Sweep(now) {
		e.Stats.Expired.Add(1)
		if x.Pending {
			e.log.Debug("pending session expired", "session", x.View.ID)
			continue
		}
		e.log.Info("idle session reclaimed", "session", x.View.ID, "bearers", len(x.View.Bearers))
		e.teardown(x.View, now)
	}
}

// teardownAll gracefully releases every session (used on shutdown).
func (e *Engine) teardownAll(now time.Time) {
	for _, v := range e.sess.Drain() {
		e.teardown(v, now)
	}
}

// teardown asks the PGW to delete the session (as the SGW would) and the SGW
// to delete the bearers (as the PGW would). The table entry is already gone;
// the proxy only tracks the exchanges for retransmission and swallows the
// answers.
func (e *Engine) teardown(v session.View, now time.Time) {
	e.release(v, session.PGW, now)
	e.release(v, session.SGW, now)
}

// release tells one side of an already removed session to drop it: a Delete
// Session Request to the PGW, a Delete Bearer Request to the SGW.
func (e *Engine) release(v session.View, side session.Side, now time.Time) {
	if !v.Active {
		return
	}
	lbi := v.LBI
	if lbi == 0 {
		lbi = defaultLBI
	}
	t := v.PeerC[side]
	if t == 0 {
		return
	}
	mt := uint8(msgDeleteBearerReq)
	if side == session.PGW {
		mt = msgDeleteSessionReq
	}
	e.sendInternal(v.Peer[side], mt, t, []*ie.IE{ie.NewEPSBearerID(lbi)}, now)
}

// sendInternal sends a proxy-originated request tracked for retransmission.
func (e *Engine) sendInternal(dest netip.AddrPort, mtype uint8, teid uint32, ies []*ie.IE, now time.Time) {
	x := &txn{origin: txnKey{seq: e.localSeq.Add(1)}, msgType: mtype, internal: true}
	err := e.txns.add(x, dest, now, func(seq uint32) ([]byte, error) {
		return build(mtype, true, teid, seq, ies)
	})
	if err != nil {
		e.log.Warn("teardown request not sent", "to", dest, "error", err)
		return
	}
	e.send(x.fwd, dest)
}
