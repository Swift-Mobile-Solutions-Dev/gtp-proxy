// Package metrics exposes the Prometheus instruments of gtp-proxy. Every
// method is safe on a nil *Metrics so components can run without metrics.
package metrics

import (
	"time"

	"github.com/prometheus/client_golang/prometheus"
	"github.com/prometheus/client_golang/prometheus/collectors"
)

const ns = "gtpproxy"

// GTPUSnapshot is a point-in-time copy of the GTP-U relay counters.
type GTPUSnapshot struct {
	RxPackets, RxBytes, TxPackets, TxBytes uint64
	// Drops by cause.
	Drops map[string]uint64
}

// Metrics owns the registry and instruments.
type Metrics struct {
	Registry *prometheus.Registry

	routed      *prometheus.CounterVec
	dropped     *prometheus.CounterVec
	csr         *prometheus.HistogramVec
	peerUp      *prometheus.GaugeVec
	echoRTT     *prometheus.HistogramVec
	restarts    *prometheus.CounterVec
	purged      *prometheus.CounterVec
	reloadTime  prometheus.Gauge
	reloadTotal *prometheus.CounterVec
}

// New creates a Metrics with Go runtime and process collectors registered.
func New() *Metrics {
	r := prometheus.NewRegistry()
	m := &Metrics{
		Registry: r,
		routed: prometheus.NewCounterVec(prometheus.CounterOpts{Namespace: ns,
			Name: "gtpc_routed_messages_total", Help: "GTPv2-C messages relayed, by peer."}, []string{"peer"}),
		dropped: prometheus.NewCounterVec(prometheus.CounterOpts{Namespace: ns,
			Name: "gtpc_dropped_messages_total", Help: "GTPv2-C messages dropped, by peer and cause."}, []string{"peer", "cause"}),
		csr: prometheus.NewHistogramVec(prometheus.HistogramOpts{Namespace: ns,
			Name: "csr_duration_seconds", Help: "Create Session Request to Response latency.",
			Buckets: []float64{.001, .005, .01, .025, .05, .1, .25, .5, 1, 2.5, 5, 10}}, []string{"result"}),
		peerUp: prometheus.NewGaugeVec(prometheus.GaugeOpts{Namespace: ns,
			Name: "peer_up", Help: "1 if the peer answers Echo Requests."}, []string{"proto", "peer"}),
		echoRTT: prometheus.NewHistogramVec(prometheus.HistogramOpts{Namespace: ns,
			Name: "echo_rtt_seconds", Help: "Echo Request/Response round-trip time.",
			Buckets: []float64{.001, .005, .01, .025, .05, .1, .25, .5, 1, 2.5}}, []string{"proto"}),
		restarts: prometheus.NewCounterVec(prometheus.CounterOpts{Namespace: ns,
			Name: "peer_restarts_total", Help: "Peer restarts detected via the Recovery counter."}, []string{"proto", "peer"}),
		purged: prometheus.NewCounterVec(prometheus.CounterOpts{Namespace: ns,
			Name: "sessions_purged_total", Help: "Sessions removed, by reason."}, []string{"reason"}),
		reloadTime: prometheus.NewGauge(prometheus.GaugeOpts{Namespace: ns,
			Name: "config_last_reload_timestamp_seconds", Help: "Unix time of the last successful config load."}),
		reloadTotal: prometheus.NewCounterVec(prometheus.CounterOpts{Namespace: ns,
			Name: "config_reloads_total", Help: "Config loads, by result."}, []string{"result"}),
	}
	r.MustRegister(m.routed, m.dropped, m.csr, m.peerUp, m.echoRTT, m.restarts, m.purged,
		m.reloadTime, m.reloadTotal,
		collectors.NewGoCollector(), collectors.NewProcessCollector(collectors.ProcessCollectorOpts{}))
	return m
}

// Routed counts one relayed GTPv2-C message.
func (m *Metrics) Routed(peer string) {
	if m != nil {
		m.routed.WithLabelValues(peer).Inc()
	}
}

// Drop counts one dropped GTPv2-C message.
func (m *Metrics) Drop(peer, cause string) {
	if m != nil {
		m.dropped.WithLabelValues(peer, cause).Inc()
	}
}

// ObserveCSR records a Create Session round trip (result: accepted/rejected).
func (m *Metrics) ObserveCSR(d time.Duration, result string) {
	if m != nil {
		m.csr.WithLabelValues(result).Observe(d.Seconds())
	}
}

// PeerUp sets the liveness gauge of a named peer.
func (m *Metrics) PeerUp(proto, peer string, up bool) {
	if m != nil {
		v := 0.0
		if up {
			v = 1
		}
		m.peerUp.WithLabelValues(proto, peer).Set(v)
	}
}

// EchoRTT records an echo round trip.
func (m *Metrics) EchoRTT(proto string, d time.Duration) {
	if m != nil {
		m.echoRTT.WithLabelValues(proto).Observe(d.Seconds())
	}
}

// PeerRestart counts a detected peer restart.
func (m *Metrics) PeerRestart(proto, peer string) {
	if m != nil {
		m.restarts.WithLabelValues(proto, peer).Inc()
	}
}

// SessionsRemoved counts n sessions removed for reason (e.g. "peer_restart").
func (m *Metrics) SessionsRemoved(reason string, n int) {
	if m != nil && n > 0 {
		m.purged.WithLabelValues(reason).Add(float64(n))
	}
}

// ConfigLoaded records a successful config (re)load.
func (m *Metrics) ConfigLoaded(at time.Time) {
	if m != nil {
		m.reloadTime.Set(float64(at.UnixNano()) / 1e9)
		m.reloadTotal.WithLabelValues("ok").Inc()
	}
}

// RegisterSessions exports the active session count read from fn at scrape time.
func (m *Metrics) RegisterSessions(fn func() int) {
	if m != nil {
		m.Registry.MustRegister(prometheus.NewGaugeFunc(prometheus.GaugeOpts{Namespace: ns,
			Name: "active_sessions", Help: "Sessions in the table (pending and active)."},
			func() float64 { return float64(fn()) }))
	}
}

// RegisterGTPU exports GTP-U relay counters read from fn at scrape time, so
// the packet hot path pays nothing for observability.
func (m *Metrics) RegisterGTPU(fn func() GTPUSnapshot) {
	if m != nil {
		m.Registry.MustRegister(&gtpuCollector{fn: fn})
	}
}

type gtpuCollector struct{ fn func() GTPUSnapshot }

var (
	pktDesc  = prometheus.NewDesc(ns+"_gtpu_packets_total", "GTP-U packets by direction (rx = received, tx = sent).", []string{"direction"}, nil)
	byteDesc = prometheus.NewDesc(ns+"_gtpu_bytes_total", "GTP-U bytes by direction (rx = received, tx = sent).", []string{"direction"}, nil)
	dropDesc = prometheus.NewDesc(ns+"_gtpu_dropped_packets_total", "GTP-U packets dropped, by cause.", []string{"cause"}, nil)
)

func (c *gtpuCollector) Describe(ch chan<- *prometheus.Desc) {
	ch <- pktDesc
	ch <- byteDesc
	ch <- dropDesc
}

func (c *gtpuCollector) Collect(ch chan<- prometheus.Metric) {
	s := c.fn()
	cv := prometheus.MustNewConstMetric
	ch <- cv(pktDesc, prometheus.CounterValue, float64(s.RxPackets), "rx")
	ch <- cv(pktDesc, prometheus.CounterValue, float64(s.TxPackets), "tx")
	ch <- cv(byteDesc, prometheus.CounterValue, float64(s.RxBytes), "rx")
	ch <- cv(byteDesc, prometheus.CounterValue, float64(s.TxBytes), "tx")
	for cause, n := range s.Drops {
		ch <- cv(dropDesc, prometheus.CounterValue, float64(n), cause)
	}
}
