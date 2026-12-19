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
	// Admit filters datagrams by source address before any processing
	// (GSMA FS.20 peer allowlist). Optional; it runs on the packet path and
	// must not allocate or block.
	Admit func(src netip.Addr) bool
	// OnEchoResponse receives answers to SendEchoRequest. Optional.
	OnEchoResponse func(from netip.AddrPort, seq uint16, recovery uint8, hasRecovery bool)
	Log            *slog.Logger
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
	DropNotAllowed  atomic.Uint64 // source outside the peer allowlist

	EchoRequests atomic.Uint64
	ErrIndSent   atomic.Uint64
	ErrIndRecv   atomic.Uint64
}

// Drops returns the total number of dropped packets.
func (s *Stats) Drops() uint64 {
	return s.DropMalformed.Load() + s.DropUnsupported.Load() + s.DropUnknownTEID.Load() +
		s.DropSrcMismatch.Load() + s.DropTxError.Load() + s.DropNotAllowed.Load()
}

// Snapshot returns the counters in the shape the metrics exporter expects.
// It allocates and is meant for scrapes, not the packet path.
func (r *Relay) Snapshot() metrics.GTPUSnapshot {
	s := &r.Stats
	return metrics.GTPUSnapshot{
		RxPackets: s.RxPackets.Load(), RxBytes: s.RxBytes.Load(),
		TxPackets: s.TxPackets.Load(), TxBytes: s.TxBytes.Load(),
		Drops: map[string]uint64{
			"malformed":       s.DropMalformed.Load(),
			"unsupported":     s.DropUnsupported.Load(),
			"unknown_teid":    s.DropUnknownTEID.Load(),
			"spoofed_source":  s.DropSrcMismatch.Load(),
			"tx_error":        s.DropTxError.Load(),
			"not_allowed":     s.DropNotAllowed.Load(),
			"error_ind_limit": s.DropRateLimited.Load(),
		},
	}
}

// SendEchoRequest probes a GTP-U peer (TS 29.281 §7.2.1).
func (r *Relay) SendEchoRequest(to netip.AddrPort, seq uint16) {
	var out [12]byte
	n := buildEchoRequest(out[:], seq)
	r.send(out[:n], to)
}

// Relay is the GTPv1-U userspace relay. It implements session.DataplaneSync.
type Relay struct {
	conn    *net.UDPConn
	rules   *ruleTable
	pool    sync.Pool
	workers int
	port    uint16
	local   netip.Addr
	opt     Options
	log     *slog.Logger
	Stats   Stats

	seq       atomic.Uint32
	errWindow atomic.Int64 // unix second of the current Error Indication window
	errCount  atomic.Int64 // Error Indications sent in that window
	maxErrors int64
}

// New creates a Relay on an already bound UDP socket.
func New(conn *net.UDPConn, o Options) (*Relay, error) {
	if conn == nil {
		return nil, errors.New("gtpu: conn is required")
	}
	r := &Relay{conn: conn, rules: newRuleTable(), workers: o.Workers, port: o.PeerPort, opt: o, log: o.Log}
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
	go func() { <-ctx.Done(); r.conn.Close() }()
	errc := make(chan error, r.workers)
	for i := 0; i < r.workers; i++ {
		go func() { errc <- r.worker() }()
	}
	var first error
	for i := 0; i < r.workers; i++ {
		if err := <-errc; err != nil && first == nil {
			first = err
			r.conn.Close() // stop the remaining workers
		}
	}
	if ctx.Err() != nil {
		return nil
	}
	return first
}

func (r *Relay) worker() error {
	bp := r.pool.Get().(*[]byte)
	defer r.pool.Put(bp)
	buf := *bp
	for {
		n, src, err := r.conn.ReadFromUDPAddrPort(buf)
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
	if r.opt.Admit != nil && !r.opt.Admit(src.Addr().Unmap()) {
		r.Stats.DropNotAllowed.Add(1)
		return
	}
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
		n := buildEchoResponse(out[:], b)
		r.send(out[:n], src)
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
	case MsgEchoResponse:
		seq, rec, hasRec, ok := parseEchoResponse(b, h)
		if !ok {
			r.Stats.DropMalformed.Add(1)
			return
		}
		if r.opt.OnEchoResponse != nil {
			r.opt.OnEchoResponse(netip.AddrPortFrom(src.Addr().Unmap(), src.Port()), seq, rec, hasRec)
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
	binary.BigEndian.PutUint32(b[4:8], e.Dst.TEID)
	if r.send(b, netip.AddrPortFrom(e.Dst.Addr, r.port)) && r.opt.OnActivity != nil {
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
	if _, err := r.conn.WriteToUDPAddrPort(b, to); err != nil {
		r.Stats.DropTxError.Add(1)
		return false
	}
	r.Stats.TxPackets.Add(1)
	r.Stats.TxBytes.Add(uint64(len(b)))
	return true
}
