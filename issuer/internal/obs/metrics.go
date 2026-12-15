// Package obs holds logging and metrics. No metric label ever carries an agent, token, tenant or endpoint id.
package obs

import (
	"net/http"
	"runtime"
	"strconv"
	"time"

	"github.com/prometheus/client_golang/prometheus"
	"github.com/prometheus/client_golang/prometheus/collectors"
	"github.com/prometheus/client_golang/prometheus/promhttp"

	"github.com/yogzblr/jwks-issuer/issuer/internal/keyring"
)

// Fixed reason set for issuer_tokens_denied_total (kept small on purpose).
const (
	DenyCredential = "credential"
	DenyForbidden  = "forbidden"
	DenyHeader     = "header"
	DenyRate       = "rate_limited"
	DenyUnavail    = "unavailable"
	DenyBadRequest = "bad_request"
)

// Metrics owns the registry.
type Metrics struct {
	Registry *prometheus.Registry

	TokensIssued     prometheus.Counter
	TokensDenied     *prometheus.CounterVec
	Enrollments      *prometheus.CounterVec
	AuditFailures    prometheus.Counter
	EventDrops       prometheus.Counter
	signDuration     prometheus.Histogram
	localVerifyFails prometheus.Counter
	openbaoUp        prometheus.Gauge
	openbaoRequests  *prometheus.CounterVec
	keys             *prometheus.GaugeVec
	jwksKeys         prometheus.Gauge
	schemaVersion    prometheus.Gauge
	ready            prometheus.Gauge
}

// NewMetrics registers everything on a private registry plus the Go and process collectors.
func NewMetrics(version string) *Metrics {
	reg := prometheus.NewRegistry()
	m := &Metrics{Registry: reg}
	m.TokensIssued = prometheus.NewCounter(prometheus.CounterOpts{Name: "issuer_tokens_issued_total", Help: "Access tokens issued."})
	m.TokensDenied = prometheus.NewCounterVec(prometheus.CounterOpts{Name: "issuer_tokens_denied_total", Help: "Token requests refused, by reason."}, []string{"reason"})
	m.Enrollments = prometheus.NewCounterVec(prometheus.CounterOpts{Name: "issuer_enrollments_total", Help: "Enrollment attempts, by result."}, []string{"result"})
	m.AuditFailures = prometheus.NewCounter(prometheus.CounterOpts{Name: "issuer_audit_write_failures_total", Help: "Audit rows that could not be written."})
	m.EventDrops = prometheus.NewCounter(prometheus.CounterOpts{Name: "issuer_event_drops_total", Help: "Events dropped (asynchronous, at-most-once)."})
	m.signDuration = prometheus.NewHistogram(prometheus.HistogramOpts{Name: "issuer_sign_duration_seconds", Help: "Time to obtain a signature from OpenBao Transit.",
		Buckets: []float64{.001, .0025, .005, .01, .025, .05, .1, .25, .5, 1, 2.5, 5}})
	m.localVerifyFails = prometheus.NewCounter(prometheus.CounterOpts{Name: "issuer_sign_local_verify_failures_total", Help: "Fresh signatures that failed local verification."})
	m.openbaoUp = prometheus.NewGauge(prometheus.GaugeOpts{Name: "issuer_openbao_up", Help: "1 if the last OpenBao call reached the server."})
	m.openbaoRequests = prometheus.NewCounterVec(prometheus.CounterOpts{Name: "issuer_openbao_requests_total", Help: "OpenBao calls by operation and HTTP status (0 = transport error)."}, []string{"op", "code"})
	m.keys = prometheus.NewGaugeVec(prometheus.GaugeOpts{Name: "issuer_keys", Help: "Signing key versions by lifecycle state."}, []string{"state"})
	m.jwksKeys = prometheus.NewGauge(prometheus.GaugeOpts{Name: "issuer_jwks_keys", Help: "Keys currently published in the JWKS."})
	m.schemaVersion = prometheus.NewGauge(prometheus.GaugeOpts{Name: "issuer_schema_version", Help: "Latest applied Flyway schema version."})
	m.ready = prometheus.NewGauge(prometheus.GaugeOpts{Name: "issuer_ready", Help: "1 if /readyz currently reports ready."})
	build := prometheus.NewGaugeVec(prometheus.GaugeOpts{Name: "issuer_build_info", Help: "Build information."}, []string{"version", "go_version"})
	build.WithLabelValues(version, runtime.Version()).Set(1)
	for _, s := range []keyring.State{keyring.Next, keyring.Active, keyring.Retired, keyring.Removed} {
		m.keys.WithLabelValues(string(s)).Set(0)
	}
	reg.MustRegister(m.TokensIssued, m.TokensDenied, m.Enrollments, m.AuditFailures, m.EventDrops, m.signDuration,
		m.localVerifyFails, m.openbaoUp, m.openbaoRequests, m.keys, m.jwksKeys, m.schemaVersion, m.ready, build,
		collectors.NewGoCollector(), collectors.NewProcessCollector(collectors.ProcessCollectorOpts{}))
	for _, r := range []string{DenyCredential, DenyForbidden, DenyHeader, DenyRate, DenyUnavail, DenyBadRequest} {
		m.TokensDenied.WithLabelValues(r)
	}
	for _, r := range []string{"success", "invalid_key", "forbidden", "conflict", "bad_request", "rate_limited", "unavailable"} {
		m.Enrollments.WithLabelValues(r)
	}
	return m
}

// Handler serves /metrics.
func (m *Metrics) Handler() http.Handler {
	return promhttp.HandlerFor(m.Registry, promhttp.HandlerOpts{})
}

// openbao.Observer.

// Request implements openbao.Observer.
func (m *Metrics) Request(op string, code int, _ time.Duration) {
	m.openbaoRequests.WithLabelValues(op, strconv.Itoa(code)).Inc()
}

// Up implements openbao.Observer.
func (m *Metrics) Up(up bool) {
	if up {
		m.openbaoUp.Set(1)
	} else {
		m.openbaoUp.Set(0)
	}
}

// token.Observer.

// Signed implements token.Observer.
func (m *Metrics) Signed(d time.Duration, err error) {
	if err == nil {
		m.signDuration.Observe(d.Seconds())
	}
}

// LocalVerifyFailed implements token.Observer.
func (m *Metrics) LocalVerifyFailed() { m.localVerifyFails.Inc() }

// keyring.Observer.

// Keys implements keyring.Observer.
func (m *Metrics) Keys(counts map[keyring.State]int, jwks int) {
	for s, n := range counts {
		m.keys.WithLabelValues(string(s)).Set(float64(n))
	}
	m.jwksKeys.Set(float64(jwks))
}

// SetSchemaVersion records the applied schema version.
func (m *Metrics) SetSchemaVersion(v int) { m.schemaVersion.Set(float64(v)) }

// SetReady records the readiness verdict.
func (m *Metrics) SetReady(ok bool) {
	if ok {
		m.ready.Set(1)
	} else {
		m.ready.Set(0)
	}
}

// RegisterRegistryReads exports the registry read counter (the registry is read at enrollment only).
func (m *Metrics) RegisterRegistryReads(read func() int64) {
	m.Registry.MustRegister(prometheus.NewCounterFunc(prometheus.CounterOpts{Name: "issuer_registry_reads_total",
		Help: "Reads of the certificate registry (enrollment and registry routes; never token refresh)."}, func() float64 { return float64(read()) }))
}

// RegisterActiveKeyAge exports how long the active key has been active (alert: older than the rotation period plus a margin).
func (m *Metrics) RegisterActiveKeyAge(age func() float64) {
	m.Registry.MustRegister(prometheus.NewGaugeFunc(prometheus.GaugeOpts{Name: "issuer_active_key_age_seconds",
		Help: "Seconds since the active signing key was activated."}, age))
}

// RegisterPool adds database pool gauges, read from stat at scrape time.
func (m *Metrics) RegisterPool(stat func() PoolStat) {
	g := func(name, help string, f func(PoolStat) float64) prometheus.Collector {
		return prometheus.NewGaugeFunc(prometheus.GaugeOpts{Name: name, Help: help}, func() float64 { return f(stat()) })
	}
	m.Registry.MustRegister(
		g("issuer_db_pool_acquired_conns", "Connections in use.", func(s PoolStat) float64 { return float64(s.Acquired) }),
		g("issuer_db_pool_idle_conns", "Idle connections.", func(s PoolStat) float64 { return float64(s.Idle) }),
		g("issuer_db_pool_total_conns", "Open connections.", func(s PoolStat) float64 { return float64(s.Total) }),
		g("issuer_db_pool_max_conns", "Maximum connections.", func(s PoolStat) float64 { return float64(s.Max) }),
	)
}

// PoolStat is the subset of pool statistics exposed as metrics.
type PoolStat struct{ Acquired, Idle, Total, Max int32 }
