// Package metrics exposes gtp-proxy telemetry in Prometheus format. Every
// method is safe to call on a nil *Metrics (it does nothing), so components
// can be used without observability wired in.
package metrics

import (
	"net/http"
	"sync/atomic"
	"time"

	"github.com/prometheus/client_golang/prometheus"
	"github.com/prometheus/client_golang/prometheus/promhttp"
)

// Drop causes (label "cause" of gtp_dropped_packets_total).
const (
	CauseMalformed   = "malformed"
	CauseUnsupported = "unsupported_type"
	CauseNotAllowed  = "peer_not_allowed"
	CauseRateLimited = "rate_limited"
	CauseSpoofed     = "spoofed_source"
	CauseTxnFull     = "txn_table_full"
	CauseUnknownTxn  = "unknown_transaction"
	CauseNoConfig    = "no_config"
	CauseInternal    = "internal_error"
)

// Reject causes (label "cause" of gtp_rejected_requests_total).
const (
	RejectInvalidIMSI = "invalid_imsi"
	RejectPLMN        = "plmn_not_allowed"
)

// Planes label the protocol of Echo / Recovery events.
const (
	PlaneControl = "gtpc"
	PlaneUser    = "gtpu"
)

// UnknownPeer labels traffic not attributable to a configured peer.
const UnknownPeer = "unknown"

// GTPUCounters is a snapshot of the GTP-U relay counters.
type GTPUCounters struct {
	RxPackets, RxBytes uint64
	TxPackets, TxBytes uint64
	Drops              map[string]uint64 // by cause
}

// Metrics holds all collectors and the registry they live in.
type Metrics struct {
	reg *prometheus.Registry

	routed     *prometheus.CounterVec
	dropped    *prometheus.CounterVec
	rejected   *prometheus.CounterVec
	csrLatency prometheus.Histogram
	restarts   *prometheus.CounterVec
	echoSent   *prometheus.CounterVec
	echoLost   *prometheus.CounterVec
	purged     *prometheus.CounterVec
	reload     prometheus.Gauge
	carrier    carrier

	suite atomic.Pointer[suiteState] // roaming-core metric families (optional)

	sessions atomic.Pointer[func() int]
	gtpu     atomic.Pointer[func() GTPUCounters]
}

// New creates a Metrics with its own registry (plus Go runtime and process
// collectors).
func New() *Metrics {
	m := &Metrics{reg: prometheus.NewRegistry()}
	m.routed = prometheus.NewCounterVec(prometheus.CounterOpts{
		Name: "gtp_routed_packets_total", Help: "GTPv2-C messages relayed, by originating peer."}, []string{"peer"})
	m.dropped = prometheus.NewCounterVec(prometheus.CounterOpts{
		Name: "gtp_dropped_packets_total", Help: "GTPv2-C messages dropped, by cause and peer."}, []string{"cause", "peer"})
	m.rejected = prometheus.NewCounterVec(prometheus.CounterOpts{
		Name: "gtp_rejected_requests_total", Help: "Requests answered with an error cause, by cause and peer."}, []string{"cause", "peer"})
	m.csrLatency = prometheus.NewHistogram(prometheus.HistogramOpts{
		Name: "gtp_create_session_duration_seconds", Help: "Create Session Request to Response latency through the proxy.",
		Buckets: []float64{.001, .005, .01, .025, .05, .1, .25, .5, 1, 2.5, 5, 10}})
	m.restarts = prometheus.NewCounterVec(prometheus.CounterOpts{
		Name: "gtp_peer_restarts_total", Help: "Peer restarts detected through a changed Recovery value."}, []string{"plane", "peer"})
	m.echoSent = prometheus.NewCounterVec(prometheus.CounterOpts{
		Name: "gtp_echo_requests_sent_total", Help: "Echo Requests sent to peers."}, []string{"plane"})
	m.echoLost = prometheus.NewCounterVec(prometheus.CounterOpts{
		Name: "gtp_echo_timeouts_total", Help: "Peers declared down after unanswered Echo Requests."}, []string{"plane"})
	m.purged = prometheus.NewCounterVec(prometheus.CounterOpts{
		Name: "gtp_sessions_purged_total", Help: "Sessions removed because a peer restarted."}, []string{"plane", "peer"})
	m.reload = prometheus.NewGauge(prometheus.GaugeOpts{
		Name: "gtp_config_last_reload_timestamp_seconds", Help: "Unix time the active configuration was loaded."})

	m.reg.MustRegister(prometheus.NewGoCollector(), prometheus.NewProcessCollector(prometheus.ProcessCollectorOpts{}),
		m.routed, m.dropped, m.rejected, m.csrLatency, m.restarts, m.echoSent, m.echoLost, m.purged, m.reload,
		prometheus.NewGaugeFunc(prometheus.GaugeOpts{
			Name: "gtp_active_sessions", Help: "Sessions in the session table (pending and active)."},
			func() float64 {
				if f := m.sessions.Load(); f != nil {
					return float64((*f)())
				}
				return 0
			}),
		&gtpuCollector{m: m})
	m.initCarrier()
	return m
}

// Registry returns the underlying registry.
func (m *Metrics) Registry() *prometheus.Registry {
	if m == nil {
		return nil
	}
	return m.reg
}

// Handler serves the registry in the Prometheus exposition format.
func (m *Metrics) Handler() http.Handler {
	return promhttp.HandlerFor(m.reg, promhttp.HandlerOpts{})
}

// SetSessionsFunc sets the source of the gtp_active_sessions gauge.
func (m *Metrics) SetSessionsFunc(f func() int) {
	if m != nil {
		m.sessions.Store(&f)
	}
}

// SetGTPUSource sets the source of the GTP-U packet, byte and drop counters.
func (m *Metrics) SetGTPUSource(f func() GTPUCounters) {
	if m != nil {
		m.gtpu.Store(&f)
	}
}

// Routed counts a relayed GTPv2-C message.
func (m *Metrics) Routed(peer string) {
	if m != nil {
		m.routed.WithLabelValues(peer).Inc()
	}
}

// Drop counts a dropped GTPv2-C message.
func (m *Metrics) Drop(cause, peer string) {
	if m != nil {
		m.dropped.WithLabelValues(cause, peer).Inc()
		m.suiteDrop(cause)
	}
}

// Reject counts a request answered locally with an error.
func (m *Metrics) Reject(cause, peer string) {
	if m != nil {
		m.rejected.WithLabelValues(cause, peer).Inc()
	}
}

// ObserveCreateSession records Create Session latency.
func (m *Metrics) ObserveCreateSession(d time.Duration) {
	if m != nil {
		m.csrLatency.Observe(d.Seconds())
	}
}

// PeerRestart counts a detected peer restart and the sessions purged for it.
func (m *Metrics) PeerRestart(plane, peer string, purged int) {
	if m != nil {
		m.restarts.WithLabelValues(plane, peer).Inc()
		m.purged.WithLabelValues(plane, peer).Add(float64(purged))
		m.suiteRestart(peer)
	}
}

// EchoSent counts an Echo Request.
func (m *Metrics) EchoSent(plane string) {
	if m != nil {
		m.echoSent.WithLabelValues(plane).Inc()
	}
}

// EchoTimeout counts a peer declared down.
func (m *Metrics) EchoTimeout(plane string) {
	if m != nil {
		m.echoLost.WithLabelValues(plane).Inc()
	}
}

// ConfigLoaded records when the active config was loaded.
func (m *Metrics) ConfigLoaded(t time.Time) {
	if m != nil {
		m.reload.Set(float64(t.UnixNano()) / 1e9)
	}
}

// gtpuCollector exports the GTP-U relay counters on scrape.
type gtpuCollector struct{ m *Metrics }

var (
	descPackets = prometheus.NewDesc("gtpu_packets_total", "GTP-U packets by direction.", []string{"direction"}, nil)
	descBytes   = prometheus.NewDesc("gtpu_bytes_total", "GTP-U bytes by direction.", []string{"direction"}, nil)
	descDrops   = prometheus.NewDesc("gtpu_dropped_packets_total", "GTP-U packets dropped, by cause.", []string{"cause"}, nil)
)

func (c *gtpuCollector) Describe(ch chan<- *prometheus.Desc) {
	ch <- descPackets
	ch <- descBytes
	ch <- descDrops
}

func (c *gtpuCollector) Collect(ch chan<- prometheus.Metric) {
	f := c.m.gtpu.Load()
	if f == nil {
		return
	}
	s := (*f)()
	cv := prometheus.CounterValue
	ch <- prometheus.MustNewConstMetric(descPackets, cv, float64(s.RxPackets), "rx")
	ch <- prometheus.MustNewConstMetric(descPackets, cv, float64(s.TxPackets), "tx")
	ch <- prometheus.MustNewConstMetric(descBytes, cv, float64(s.RxBytes), "rx")
	ch <- prometheus.MustNewConstMetric(descBytes, cv, float64(s.TxBytes), "tx")
	for cause, n := range s.Drops {
		ch <- prometheus.MustNewConstMetric(descDrops, cv, float64(n), cause)
	}
}
