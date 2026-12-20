package gtpu

import (
	"context"
	"encoding/binary"
	"errors"
	"log/slog"
	"net"
	"net/netip"
	"runtime"
	"sync"
	"sync/atomic"
	"time"

	"github.com/Swift-Mobile-Solutions-Dev/gtp-proxy/internal/metrics"
	"github.com/Swift-Mobile-Solutions-Dev/gtp-proxy/internal/recovery"
)

// Defaults.
const (
	DefaultPort         = 2152
	DefaultBufSize      = 9216 // jumbo-frame sized read buffer
	DefaultMaxErrorsSec = 1000 // Error Indications sent per second
	touchInterval       = time.Second
)

// Options configure a Relay.
type Options struct {
	// Workers is the number of socket reader goroutines (default GOMAXPROCS).
	Workers int
	// BufSize is the pooled packet buffer size (default DefaultBufSize).
	BufSize int
	// PeerPort is the UDP port packets are forwarded to (default 2152).
	PeerPort uint16
	// LocalAddr is the address reported in Error Indications. Defaults to the
	// socket's bound address, or 0.0.0.0 when that is unspecified.
	LocalAddr netip.Addr
	// MaxErrorsPerSec caps generated Error Indications, bounding reflection
	// under spoofed floods (default DefaultMaxErrorsSec).
	MaxErrorsPerSec int
	// OnActivity is called at most once per second per rule with the
	// proxy-owned TEID (wire to session.Table.TouchU). Optional.
	OnActivity func(teid uint32, now time.Time)
	// OnErrorIndication is called when a peer reports that teid (one of our
	// peer-side TEIDs) is unknown. Optional.
	OnErrorIndication func(teid uint32, from netip.AddrPort)
	Log               *slog.Logger

	// Recovery is the restart counter advertised in Echo messages (default 0).
	Recovery uint8
	// EchoInterval is the default Echo period towards GTP-U peers (default
	// recovery.DefaultInterval); EchoIntervalFor overrides it per peer
	// (return <= 0 to use the default).
	EchoInterval    time.Duration
	EchoIntervalFor func(netip.Addr) time.Duration
	// OnPeerRestart is called when an Echo shows that the peer at addr
	// restarted (its Recovery value changed). Optional.
	OnPeerRestart func(addr netip.Addr)
	// Metrics receives Echo counters (optional).
	Metrics *metrics.Metrics
	// ExtraConns are additional bound sockets (multi-IP / dual-stack); the
	// conn passed to New is the primary one.
	ExtraConns []*net.UDPConn
	// Policy is the initial path MTU / DSCP policy; see Relay.SetPolicy.
	Policy *Policy
}

// Stats are monotonically increasing relay counters.
type Stats struct {
	RxPackets, RxBytes atomic.Uint64
	TxPackets, TxBytes atomic.Uint64

	DropMalformed   atomic.Uint64 // bad header / length
	DropUnsupported atomic.Uint64 // unhandled message type
	DropUnknownTEID atomic.Uint64
	DropSrcMismatch atomic.Uint64
	DropTxError     atomic.Uint64
	DropRateLimited atomic.Uint64 // Error Indications suppressed
	DropMTU         atomic.Uint64 // oversize for gtpu.path_mtu and not forwarded

	OversizeFragmented atomic.Uint64 // oversize but forwarded for outer IP fragmentation
	ICMPSent           atomic.Uint64 // ICMP Fragmentation Needed / Packet Too Big sent

	EchoRequests  atomic.Uint64 // received
	EchoSent      atomic.Uint64 // Echo Requests we sent
	EchoResponses atomic.Uint64 // received
	ErrIndSent    atomic.Uint64
	ErrIndRecv    atomic.Uint64
}

// Drops returns the total number of dropped packets.
func (s *Stats) Drops() uint64 {
	return s.DropMalformed.Load() + s.DropUnsupported.Load() + s.DropUnknownTEID.Load() +
		s.DropSrcMismatch.Load() + s.DropTxError.Load() + s.DropMTU.Load()
}

// Relay is the GTPv1-U userspace relay. It implements session.DataplaneSync.
type Relay struct {
	conns   []relayConn
	policy  atomic.Pointer[Policy]
	rules   *ruleTable
	pool    sync.Pool
	workers int
	port    uint16
	local   netip.Addr
	opt     Options
	log     *slog.Logger
	Stats   Stats

	rec       *recovery.Tracker
	echoIv    time.Duration
	seq       atomic.Uint32
	errWindow atomic.Int64 // unix second of the current Error Indication window
	errCount  atomic.Int64 // Error Indications sent in that window
	maxErrors int64

	icmpWindow atomic.Int64 // like errWindow / errCount, for ICMP errors
	icmpCount  atomic.Int64
}

// relayConn is a bound socket and the address families it can reach.
type relayConn struct {
	conn   *net.UDPConn
	v4, v6 bool
}

func newRelayConn(c *net.UDPConn) relayConn {
	rc := relayConn{conn: c, v4: true, v6: true}
	if ap, ok := c.LocalAddr().(*net.UDPAddr); ok {
		if a, ok := netip.AddrFromSlice(ap.IP); ok && !a.IsUnspecified() {
			a = a.Unmap()
			rc.v4, rc.v6 = a.Is4(), a.Is6()
		}
	}
	return rc
}

// New creates a Relay on an already bound UDP socket.
func New(conn *net.UDPConn, o Options) (*Relay, error) {
	if conn == nil {
		return nil, errors.New("gtpu: conn is required")
	}
	r := &Relay{rules: newRuleTable(), workers: o.Workers, port: o.PeerPort, opt: o, log: o.Log,
		rec: recovery.New(0), echoIv: o.EchoInterval}
	r.conns = append(r.conns, newRelayConn(conn))
	for _, c := range o.ExtraConns {
		if c != nil {
			r.conns = append(r.conns, newRelayConn(c))
		}
	}
	if o.Policy != nil {
		r.SetPolicy(*o.Policy)
	}
	if r.echoIv <= 0 {
		r.echoIv = recovery.DefaultInterval
	}
	if r.workers <= 0 {
		r.workers = runtime.GOMAXPROCS(0)
	}
	if r.port == 0 {
		r.port = DefaultPort
	}
	if r.log == nil {
		r.log = slog.Default()
	}
	size := o.BufSize
	if size < 64 {
		size = DefaultBufSize
	}
	r.pool.New = func() any { b := make([]byte, size); return &b }
	r.maxErrors = int64(o.MaxErrorsPerSec)
	if r.maxErrors <= 0 {
		r.maxErrors = DefaultMaxErrorsSec
	}
	r.local = o.LocalAddr
	if !r.local.IsValid() {
		if ap, ok := conn.LocalAddr().(*net.UDPAddr); ok {
			r.local, _ = netip.AddrFromSlice(ap.IP)
			r.local = r.local.Unmap()
		}
		if !r.local.IsValid() || r.local.IsUnspecified() {
			r.local = netip.IPv4Unspecified()
		}
	}
	return r, nil
}

// Run starts the worker pool and blocks until ctx is cancelled or the socket
// fails. It closes the socket on return.
func (r *Relay) Run(ctx context.Context) error {
	closeAll := func() {
		for _, c := range r.conns {
			c.conn.Close()
		}
	}
	go func() { <-ctx.Done(); closeAll() }()
	go r.echoLoop(ctx)
	per := max(1, (r.workers+len(r.conns)-1)/len(r.conns))
	total := per * len(r.conns)
	errc := make(chan error, total)
	for _, c := range r.conns {
		for i := 0; i < per; i++ {
			go func() { errc <- r.worker(c.conn) }()
		}
	}
	var first error
	for i := 0; i < total; i++ {
		if err := <-errc; err != nil && first == nil {
			first = err
			closeAll() // stop the remaining workers
		}
	}
	if ctx.Err() != nil {
		return nil
	}
	return first
}

func (r *Relay) worker(conn *net.UDPConn) error {
	bp := r.pool.Get().(*[]byte)
	defer r.pool.Put(bp)
	buf := *bp
	for {
		n, src, err := conn.ReadFromUDPAddrPort(buf)
		if err != nil {
			if errors.Is(err, net.ErrClosed) {
				return nil
			}
			return err
		}
		r.Handle(buf[:n], src)
	}
}

// Handle processes one received datagram. It may modify b in place and does
// not retain it.
func (r *Relay) Handle(b []byte, src netip.AddrPort) {
	r.Stats.RxPackets.Add(1)
	r.Stats.RxBytes.Add(uint64(len(b)))
	h, ok := parseHeader(b)
	if !ok {
		r.Stats.DropMalformed.Add(1)
		return
	}
	switch h.typ {
	case MsgGPDU, MsgEndMarker:
		r.forward(b, h, src)
	case MsgEchoRequest:
		r.Stats.EchoRequests.Add(1)
		var out [14]byte
		n := buildEchoResponse(out[:], b, r.opt.Recovery)
		r.send(out[:n], src)
		r.observe(b, h, src)
	case MsgEchoResponse:
		r.Stats.EchoResponses.Add(1)
		r.observe(b, h, src)
	case MsgErrorIndication:
		r.Stats.ErrIndRecv.Add(1)
		teid, ok := parseErrorIndication(b, h)
		if !ok {
			r.Stats.DropMalformed.Add(1)
			return
		}
		if r.opt.OnErrorIndication != nil {
			r.opt.OnErrorIndication(teid, src)
		}
	default: // includes Supported Extension Headers Notification
		r.Stats.DropUnsupported.Add(1)
	}
}

func (r *Relay) forward(b []byte, h header, src netip.AddrPort) {
	e, ok := r.rules.get(h.teid)
	if !ok {
		r.Stats.DropUnknownTEID.Add(1)
		if h.typ == MsgGPDU {
			r.errorIndication(h.teid, src)
		}
		return
	}
	if e.Src.IsValid() && e.Src.Unmap() != src.Addr().Unmap() {
		r.Stats.DropSrcMismatch.Add(1)
		return
	}
	var tos uint8
	if p := r.policy.Load(); p != nil && h.typ == MsgGPDU && (p.PathMTU > 0 || p.PreserveDSCP) {
		off, ok := payloadOffset(b, h)
		if !ok {
			r.Stats.DropMalformed.Add(1)
			return
		}
		inner := b[off:h.end]
		if p.PathMTU > 0 && !r.checkSize(p, b, h, e, src, off, inner) {
			return
		}
		if p.PreserveDSCP {
			tos = innerTOS(inner)
		}
	}
	binary.BigEndian.PutUint32(b[4:8], e.Dst.TEID)
	if r.sendTOS(b, netip.AddrPortFrom(e.Dst.Addr, r.port), tos) && r.opt.OnActivity != nil {
		now := time.Now()
		if last := e.touched.Load(); now.UnixNano()-last >= int64(touchInterval) &&
			e.touched.CompareAndSwap(last, now.UnixNano()) {
			r.opt.OnActivity(e.LocalTEID, now)
		}
	}
}

// errorIndication tells src that teid is unknown (TS 29.281 §7.3.1).
func (r *Relay) errorIndication(teid uint32, src netip.AddrPort) {
	sec := time.Now().Unix()
	if w := r.errWindow.Load(); w != sec && r.errWindow.CompareAndSwap(w, sec) {
		r.errCount.Store(0)
	}
	if r.errCount.Add(1) > r.maxErrors {
		r.Stats.DropRateLimited.Add(1)
		return
	}
	var out [40]byte
	n := buildErrorIndication(out[:], teid, r.local, uint16(r.seq.Add(1)))
	if r.send(out[:n], src) {
		r.Stats.ErrIndSent.Add(1)
	}
}

func (r *Relay) send(b []byte, to netip.AddrPort) bool {
	return r.sendTOS(b, to, 0)
}

// connFor picks the socket able to reach a (several with dual-stack binds).
func (r *Relay) connFor(a netip.Addr) *net.UDPConn {
	if len(r.conns) > 1 {
		is4 := a.Unmap().Is4()
		for _, c := range r.conns {
			if (is4 && c.v4) || (!is4 && c.v6) {
				return c.conn
			}
		}
	}
	return r.conns[0].conn
}

// sendTOS is send with an optional TOS / Traffic Class byte (0 = unmarked).
func (r *Relay) sendTOS(b []byte, to netip.AddrPort, tos uint8) bool {
	c := r.connFor(to.Addr())
	var err error
	if tos != 0 && dscpSupported {
		err = writeTOS(c, b, to, tos)
	} else {
		_, err = c.WriteToUDPAddrPort(b, to)
	}
	if err != nil {
		r.Stats.DropTxError.Add(1)
		return false
	}
	r.Stats.TxPackets.Add(1)
	r.Stats.TxBytes.Add(uint64(len(b)))
	return true
}
