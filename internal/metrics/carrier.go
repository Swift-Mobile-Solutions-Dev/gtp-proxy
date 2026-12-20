package metrics

import (
	"sync/atomic"

	"github.com/prometheus/client_golang/prometheus"
)

// Reject causes (label "cause" of gtp_rejected_requests_total) of the
// carrier-grade features.
const (
	RejectDraining = "draining"
	RejectOCIShed  = "oci_shed"
)

// BackendState is the scrape-time view of one backend.
type BackendState struct {
	Name         string
	Up           bool
	OCIActive    bool
	OCIReduction uint8 // percent, 0 when no valid OCI
}

// carrier holds the carrier-grade collectors (multi-backend, OCI, drain).
type carrier struct {
	ociShed   *prometheus.CounterVec
	ociSent   prometheus.Counter
	failovers *prometheus.CounterVec
	icmpSent  *prometheus.CounterVec

	localOCI atomic.Uint32 // reduction metric currently advertised, 0 = none
	draining atomic.Bool
	backends atomic.Pointer[func() []BackendState]
}

func (m *Metrics) initCarrier() {
	c := &m.carrier
	c.ociShed = prometheus.NewCounterVec(prometheus.CounterOpts{
		Name: "gtp_oci_shed_requests_total", Help: "Create Session Requests shed because of backend Overload Control Information."}, []string{"backend"})
	c.ociSent = prometheus.NewCounter(prometheus.CounterOpts{
		Name: "gtp_oci_sent_total", Help: "Overload Control Information IEs emitted by the proxy."})
	c.failovers = prometheus.NewCounterVec(prometheus.CounterOpts{
		Name: "gtp_backend_failovers_total", Help: "Create Session Requests moved to the next backend, by failed backend and reason."}, []string{"backend", "reason"})
	c.icmpSent = prometheus.NewCounterVec(prometheus.CounterOpts{
		Name: "gtpu_icmp_errors_total", Help: "ICMP Fragmentation Needed / Packet Too Big messages generated, by IP family."}, []string{"family"})
	m.reg.MustRegister(c.ociShed, c.ociSent, c.failovers, c.icmpSent,
		prometheus.NewGaugeFunc(prometheus.GaugeOpts{
			Name: "gtp_local_oci_reduction_percent", Help: "Overload reduction metric the proxy currently advertises (0 = none)."},
			func() float64 { return float64(c.localOCI.Load()) }),
		prometheus.NewGaugeFunc(prometheus.GaugeOpts{
			Name: "gtp_draining", Help: "1 while the proxy is draining before shutdown."},
			func() float64 {
				if c.draining.Load() {
					return 1
				}
				return 0
			}),
		&backendCollector{m: m})
}

// SetBackendSource sets the source of the per-backend health/OCI gauges.
func (m *Metrics) SetBackendSource(f func() []BackendState) {
	if m != nil {
		m.carrier.backends.Store(&f)
	}
}

// OCIShed counts a Create Session Request shed for backend.
func (m *Metrics) OCIShed(backend string) {
	if m != nil {
		m.carrier.ociShed.WithLabelValues(backend).Inc()
	}
}

// OCISent counts an emitted OCI IE.
func (m *Metrics) OCISent() {
	if m != nil {
		m.carrier.ociSent.Inc()
	}
}

// SetLocalOCI records the reduction metric the proxy advertises (0 = none).
func (m *Metrics) SetLocalOCI(reduction uint8) {
	if m != nil {
		m.carrier.localOCI.Store(uint32(reduction))
	}
}

// Failover counts a Create Session moved away from backend.
func (m *Metrics) Failover(backend, reason string) {
	if m != nil {
		m.carrier.failovers.WithLabelValues(backend, reason).Inc()
	}
}

// SetDraining records the drain state.
func (m *Metrics) SetDraining(v bool) {
	if m != nil {
		m.carrier.draining.Store(v)
	}
}

// ICMPError counts a generated ICMP error ("ipv4" or "ipv6").
func (m *Metrics) ICMPError(family string) {
	if m != nil {
		m.carrier.icmpSent.WithLabelValues(family).Inc()
	}
}

type backendCollector struct{ m *Metrics }

var (
	descBackendUp  = prometheus.NewDesc("gtp_backend_up", "1 when the backend is eligible for new sessions.", []string{"backend"}, nil)
	descBackendOCI = prometheus.NewDesc("gtp_backend_oci_active", "1 while a valid Overload Control Information from the backend is in force.", []string{"backend"}, nil)
	descBackendRed = prometheus.NewDesc("gtp_backend_oci_reduction_percent", "Overload reduction metric advertised by the backend.", []string{"backend"}, nil)
)

func (c *backendCollector) Describe(ch chan<- *prometheus.Desc) {
	ch <- descBackendUp
	ch <- descBackendOCI
	ch <- descBackendRed
}

func (c *backendCollector) Collect(ch chan<- prometheus.Metric) {
	f := c.m.carrier.backends.Load()
	if f == nil {
		return
	}
	b2f := func(b bool) float64 {
		if b {
			return 1
		}
		return 0
	}
	for _, s := range (*f)() {
		ch <- prometheus.MustNewConstMetric(descBackendUp, prometheus.GaugeValue, b2f(s.Up), s.Name)
		ch <- prometheus.MustNewConstMetric(descBackendOCI, prometheus.GaugeValue, b2f(s.OCIActive), s.Name)
		ch <- prometheus.MustNewConstMetric(descBackendRed, prometheus.GaugeValue, float64(s.OCIReduction), s.Name)
	}
}
