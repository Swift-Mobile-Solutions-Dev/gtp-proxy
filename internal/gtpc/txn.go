package gtpc

import (
	"errors"
	"net/netip"
	"sync"
	"time"

	"github.com/Swift-Mobile-Solutions-Dev/gtp-proxy/internal/session"
)

// errTxnTableFull is returned by add when the in-flight limit is reached.
var errTxnTableFull = errors.New("gtpc: transaction table full")

// txnKey identifies a request on one side of the proxy: the remote peer and
// the GTPv2 sequence number it used.
type txnKey struct {
	peer netip.AddrPort
	seq  uint32
}

// txn is one in-flight (or recently completed) request/response exchange.
// The proxy terminates the exchange on both sides: it re-sequences the
// request towards the destination and maps the response back to the origin.
type txn struct {
	origin  txnKey // requester and its sequence number
	out     txnKey // destination and the proxy-assigned sequence number
	msgType uint8

	// respTEID is the header TEID for the response relayed to the origin.
	respTEID uint32
	sess     *session.Session // Mode 1B / Full session, nil in Mode 1A
	creating bool             // pending Create Session in Mode 1B / Full
	fromSGW  bool             // request originated on the SGW side

	// Full Mode state carried from request to response.
	pending []*session.Bearer // Create Bearer Request: bearers awaiting their EBI
	delLBI  uint8             // Delete Bearer Request: linked EBI (whole PDN connection)
	delEBIs []uint8           // Delete Bearer Request: bearers being deleted
	// Create Session failover state: the backend tried, the remaining
	// candidates, the effective mode and a copy of the original request.
	backend string
	alts    []target
	mode    string
	raw     []byte
	// internal marks proxy-originated requests (teardown): the response is
	// swallowed instead of relayed.
	internal bool

	started  time.Time // Create Session Request receipt, for latency metrics
	fwd      []byte    // marshalled request as sent to the destination
	sentAt   time.Time
	retries  int
	response []byte // cached response sent to the origin, once complete
	doneAt   time.Time

	// Guarded by txnTable.mu: responding is set while a backend response is
	// being processed, failingOver once a Create Session was claimed for
	// failover. The two are mutually exclusive.
	responding  bool
	failingOver bool
}

func (x *txn) done() bool { return x.response != nil }

// txnTable correlates responses with requests, suppresses duplicate
// requests (originator retransmissions) and expires stale exchanges.
type txnTable struct {
	mu    sync.Mutex
	byOut map[txnKey]*txn
	byIn  map[txnKey]*txn
	seq   uint32
	max   int // maximum tracked transactions; <= 0 means unlimited
}

func newTxnTable(max int) *txnTable {
	return &txnTable{byOut: make(map[txnKey]*txn), byIn: make(map[txnKey]*txn), max: max}
}

// byOrigin returns the transaction created for a request already seen from
// the same peer with the same sequence number and message type.
func (t *txnTable) byOrigin(k txnKey, msgType uint8) *txn {
	t.mu.Lock()
	defer t.mu.Unlock()
	if x := t.byIn[k]; x != nil && x.msgType == msgType {
		return x
	}
	return nil
}

// byOutbound returns the transaction a response from dest belongs to.
func (t *txnTable) byOutbound(k txnKey) *txn {
	t.mu.Lock()
	defer t.mu.Unlock()
	return t.byOut[k]
}

// add registers x towards dest, assigning a fresh 24-bit sequence number that
// is unique for that destination. mk builds the outgoing request for that
// sequence number; on error nothing is registered.
func (t *txnTable) add(x *txn, dest netip.AddrPort, now time.Time, mk func(seq uint32) ([]byte, error)) error {
	t.mu.Lock()
	defer t.mu.Unlock()
	if t.max > 0 && len(t.byOut) >= t.max {
		return errTxnTableFull
	}
	var seq uint32
	for {
		t.seq = (t.seq + 1) & 0xffffff
		if _, used := t.byOut[txnKey{dest, t.seq}]; !used {
			seq = t.seq
			break
		}
	}
	data, err := mk(seq)
	if err != nil {
		return err
	}
	x.out = txnKey{dest, seq}
	x.fwd = data
	x.sentAt = now
	t.byOut[x.out] = x
	t.byIn[x.origin] = x
	return nil
}

// complete stores the response for replay to retransmitting originators.
func (t *txnTable) complete(x *txn, resp []byte, now time.Time) {
	t.mu.Lock()
	defer t.mu.Unlock()
	x.response = resp
	x.doneAt = now
}

func (t *txnTable) deleteLocked(x *txn) {
	if t.byOut[x.out] == x {
		delete(t.byOut, x.out)
	}
	if t.byIn[x.origin] == x {
		delete(t.byIn, x.origin)
	}
}

// claimResponse atomically takes ownership of x for an arriving response. It
// returns ok=false when x is being failed over (the response is stale) and
// dup=true when x already completed (a duplicate response).
func (t *txnTable) claimResponse(x *txn) (ok, dup bool) {
	t.mu.Lock()
	defer t.mu.Unlock()
	if x.failingOver {
		return false, false
	}
	if x.done() {
		return false, true
	}
	x.responding = true
	return true, false
}

// releaseResponse gives up a claim taken by claimResponse when the response
// could not be relayed.
func (t *txnTable) releaseResponse(x *txn) {
	t.mu.Lock()
	defer t.mu.Unlock()
	x.responding = false
}

// claimFailover atomically takes ownership of the pending Create Session x for
// failover and detaches it from byOut so late responses no longer match it.
func (t *txnTable) claimFailover(x *txn) bool {
	t.mu.Lock()
	defer t.mu.Unlock()
	return t.claimFailoverLocked(x)
}

func (t *txnTable) claimFailoverLocked(x *txn) bool {
	if x.done() || x.responding || x.failingOver {
		return false
	}
	x.failingOver = true
	if t.byOut[x.out] == x {
		delete(t.byOut, x.out)
	}
	return true
}

// size returns the number of tracked transactions.
func (t *txnTable) size() int {
	t.mu.Lock()
	defer t.mu.Unlock()
	return len(t.byOut)
}

// resend describes a retransmission the engine must perform.
type resend struct {
	to   netip.AddrPort
	data []byte
}

// sweep drives timers. Unanswered requests older than t3 are retransmitted
// up to n3 times; after that they are expired (the originator is expected to
// retry on its own). Completed exchanges are kept for hold to absorb late
// originator retransmissions. It returns the retransmissions to send and the
// expired transactions.
func (t *txnTable) sweep(now time.Time, t3 time.Duration, n3 int, hold time.Duration) (rs []resend, expired, failover []*txn) {
	t.mu.Lock()
	defer t.mu.Unlock()
	for _, x := range t.byOut {
		if x.done() {
			if now.Sub(x.doneAt) >= hold {
				t.deleteLocked(x)
			}
			continue
		}
		if x.responding || x.failingOver || now.Sub(x.sentAt) < t3 {
			continue
		}
		if len(x.alts) > 0 {
			// A Create Session with another backend to try is moved on after
			// the first unanswered T3 instead of being retransmitted.
			if t.claimFailoverLocked(x) {
				failover = append(failover, x)
			}
			continue
		}
		if x.retries >= n3 {
			t.deleteLocked(x)
			expired = append(expired, x)
			continue
		}
		x.retries++
		x.sentAt = now
		rs = append(rs, resend{to: x.out.peer, data: x.fwd})
	}
	return rs, expired, failover
}

// cached returns the stored response of a completed transaction, or nil.
func (t *txnTable) cached(x *txn) []byte {
	t.mu.Lock()
	defer t.mu.Unlock()
	return x.response
}

// expire removes x without a response (e.g. on a local send failure).
func (t *txnTable) expire(x *txn) {
	t.mu.Lock()
	defer t.mu.Unlock()
	t.deleteLocked(x)
}
