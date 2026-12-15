// Package status serves /healthz, /readyz and /metrics and owns the Prometheus metrics.
// Labels are low-cardinality and never carry a token, credential or key.
package status

import (
	"context"
	"errors"
	"net"
	"net/http"
	"strconv"
	"sync"
	"time"

	"github.com/prometheus/client_golang/prometheus"
	"github.com/prometheus/client_golang/prometheus/promhttp"
)

// State names, shared with the tunnel manager.
var States = []string{"Connecting", "Ready", "Degraded", "Revoked", "Stopped"}

// Snapshot is what readiness needs from the tunnel manager.
type Snapshot struct {
	State string
	// TokenLeftFraction is the remaining fraction of the active token's lifetime (0 when none).
	TokenLeftFraction float64
	TokenExpiresIn    time.Duration
}

// Metrics is the agent's metric set.
type Metrics struct {
	Reg *prometheus.Registry

	state         *prometheus.GaugeVec
	renewals      *prometheus.CounterVec
	renewFailures *prometheus.CounterVec
	listeners     prometheus.Gauge
	requests      *prometheus.CounterVec
	inflight      prometheus.Gauge
	enrollments   *prometheus.CounterVec
	mu            sync.Mutex
	snapshot      func() Snapshot
	certSeconds   func() float64
}

// New registers every metric. version goes into tunnel_build_info.
func New(version string) *Metrics {
	m := &Metrics{Reg: prometheus.NewRegistry()}
	m.state = prometheus.NewGaugeVec(prometheus.GaugeOpts{Name: "tunnel_state", Help: "1 for the current tunnel state."}, []string{"state"})
	m.renewals = prometheus.NewCounterVec(prometheus.CounterOpts{Name: "tunnel_renewals_total", Help: "Token renewals by result."}, []string{"result"})
	m.renewFailures = prometheus.NewCounterVec(prometheus.CounterOpts{Name: "tunnel_renew_failures_total", Help: "Renewal failures by reason."}, []string{"reason"})
	m.listeners = prometheus.NewGauge(prometheus.GaugeOpts{Name: "tunnel_listeners", Help: "Open Piko listeners (more than 1 only during a handoff)."})
	m.requests = prometheus.NewCounterVec(prometheus.CounterOpts{Name: "tunnel_requests_total", Help: "Forwarded requests by status code."}, []string{"code"})
	m.inflight = prometheus.NewGauge(prometheus.GaugeOpts{Name: "tunnel_inflight_requests", Help: "Requests being forwarded."})
	m.enrollments = prometheus.NewCounterVec(prometheus.CounterOpts{Name: "tunnel_enrollments_total", Help: "Enrollment attempts by result."}, []string{"result"})
	info := prometheus.NewGaugeVec(prometheus.GaugeOpts{Name: "tunnel_build_info", Help: "Build information."}, []string{"version"})
	info.WithLabelValues(version).Set(1)
	m.Reg.MustRegister(m.state, m.renewals, m.renewFailures, m.listeners, m.requests, m.inflight, m.enrollments, info,
		prometheus.NewGaugeFunc(prometheus.GaugeOpts{Name: "tunnel_token_expiry_seconds", Help: "Seconds until the active token expires (0 when none)."}, func() float64 {
			if s := m.snap(); s.State != "" {
				return s.TokenExpiresIn.Seconds()
			}
			return 0
		}),
		prometheus.NewGaugeFunc(prometheus.GaugeOpts{Name: "tunnel_cert_not_after_seconds", Help: "Seconds until the client certificate expires; -1 when mTLS is off."}, func() float64 {
			m.mu.Lock()
			f := m.certSeconds
			m.mu.Unlock()
			if f == nil {
				return -1
			}
			return f()
		}),
	)
	for _, s := range States {
		m.state.WithLabelValues(s).Set(0)
	}
	return m
}

func (m *Metrics) snap() Snapshot {
	m.mu.Lock()
	f := m.snapshot
	m.mu.Unlock()
	if f == nil {
		return Snapshot{}
	}
	return f()
}

// Bind connects the metrics to the tunnel manager and the certificate source.
func (m *Metrics) Bind(snapshot func() Snapshot, certSeconds func() float64) {
	m.mu.Lock()
	m.snapshot, m.certSeconds = snapshot, certSeconds
	m.mu.Unlock()
}

// SetState implements the tunnel observer.
func (m *Metrics) SetState(state string) {
	for _, s := range States {
		v := 0.0
		if s == state {
			v = 1
		}
		m.state.WithLabelValues(s).Set(v)
	}
}

func (m *Metrics) Renewal(result string)      { m.renewals.WithLabelValues(result).Inc() }
func (m *Metrics) RenewFailure(reason string) { m.renewFailures.WithLabelValues(reason).Inc() }
func (m *Metrics) Listeners(n int)            { m.listeners.Set(float64(n)) }
func (m *Metrics) Enrollment(result string)   { m.enrollments.WithLabelValues(result).Inc() }
func (m *Metrics) RequestDone(code int)       { m.requests.WithLabelValues(strconv.Itoa(code)).Inc() }
func (m *Metrics) InflightAdd(d float64)      { m.inflight.Add(d) }

// Handler serves the three endpoints. certValid reports whether the client certificate is valid now
// (nil means mTLS is off).
func (m *Metrics) Handler(certValid func() bool) http.Handler {
	mux := http.NewServeMux()
	mux.HandleFunc("/healthz", func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Cache-Control", "no-store")
		_, _ = w.Write([]byte("ok\n")) // liveness: the process is alive, no external dependency
	})
	mux.HandleFunc("/readyz", func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Cache-Control", "no-store")
		if ok, why := m.Ready(certValid); !ok {
			http.Error(w, "not ready: "+why, http.StatusServiceUnavailable)
			return
		}
		_, _ = w.Write([]byte("ready\n"))
	})
	mux.Handle("/metrics", promhttp.HandlerFor(m.Reg, promhttp.HandlerOpts{}))
	return mux
}

// Ready: state Ready, the active token has more than 20 % of its life left, and (mTLS on) the
// certificate is valid now.
func (m *Metrics) Ready(certValid func() bool) (bool, string) {
	s := m.snap()
	switch {
	case s.State != "Ready":
		return false, "state " + s.State
	case s.TokenLeftFraction <= 0.2:
		return false, "token close to expiry"
	case certValid != nil && !certValid():
		return false, "client certificate not valid"
	}
	return true, ""
}

// Server is the status HTTP server.
type Server struct {
	srv *http.Server
	ln  net.Listener
}

// Start listens on addr and serves h in the background.
func Start(addr string, h http.Handler) (*Server, error) {
	ln, err := net.Listen("tcp", addr)
	if err != nil {
		return nil, err
	}
	s := &Server{ln: ln, srv: &http.Server{Handler: h, ReadHeaderTimeout: 5 * time.Second}}
	go func() {
		if err := s.srv.Serve(ln); err != nil && !errors.Is(err, http.ErrServerClosed) {
			_ = err
		}
	}()
	return s, nil
}

// Addr returns the bound address.
func (s *Server) Addr() string { return s.ln.Addr().String() }

// Close stops the server.
func (s *Server) Close() {
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
	defer cancel()
	_ = s.srv.Shutdown(ctx)
}
