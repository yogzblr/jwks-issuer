// Package ops serves /healthz, /readyz and /metrics on the ops listener.
package ops

import (
	"context"
	"encoding/json"
	"net/http"
	"sort"
	"sync"
	"time"
)

// Check is one readiness check. The error text is logged by the caller, never returned to the client.
type Check struct {
	Name string
	Fn   func(ctx context.Context) error
}

// Handler serves the ops routes.
type Handler struct {
	checks    []Check
	metrics   http.Handler
	onVerdict func(ok bool)
	cacheFor  time.Duration
	timeout   time.Duration
	now       func() time.Time

	mu       sync.Mutex
	last     time.Time
	lastFail []string
	lastErrs map[string]error
	draining bool
}

// New builds the ops handler. checks run on each /readyz call, cached for 1 s.
func New(checks []Check, metrics http.Handler, onVerdict func(bool)) *Handler {
	return &Handler{checks: checks, metrics: metrics, onVerdict: onVerdict, cacheFor: time.Second, timeout: 3 * time.Second, now: time.Now}
}

// SetDraining makes /readyz fail at once (graceful shutdown); /healthz is unaffected.
func (h *Handler) SetDraining() {
	h.mu.Lock()
	h.draining = true
	h.last = time.Time{}
	h.mu.Unlock()
	if h.onVerdict != nil {
		h.onVerdict(false)
	}
}

// Failing returns the names of failing checks and their errors from the last evaluation (for logs).
func (h *Handler) Failing() map[string]error {
	h.mu.Lock()
	defer h.mu.Unlock()
	out := map[string]error{}
	for k, v := range h.lastErrs {
		out[k] = v
	}
	return out
}

// ServeHTTP implements http.Handler.
func (h *Handler) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	switch {
	case r.URL.Path == "/healthz" && (r.Method == http.MethodGet || r.Method == http.MethodHead):
		// Liveness: the process answers. It must not depend on any dependency.
		w.Header().Set("Cache-Control", "no-store")
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`{"status":"ok"}`))
	case r.URL.Path == "/readyz" && (r.Method == http.MethodGet || r.Method == http.MethodHead):
		fail := h.evaluate(r.Context())
		w.Header().Set("Cache-Control", "no-store")
		w.Header().Set("Content-Type", "application/json")
		if len(fail) > 0 {
			w.WriteHeader(http.StatusServiceUnavailable)
			_ = json.NewEncoder(w).Encode(map[string]any{"status": "not ready", "failing": fail})
			return
		}
		_, _ = w.Write([]byte(`{"status":"ok"}`))
	case r.URL.Path == "/metrics" && r.Method == http.MethodGet:
		h.metrics.ServeHTTP(w, r)
	default:
		http.NotFound(w, r)
	}
}

func (h *Handler) evaluate(ctx context.Context) []string {
	h.mu.Lock()
	if h.draining {
		h.mu.Unlock()
		return []string{"draining"}
	}
	if h.now().Sub(h.last) < h.cacheFor && !h.last.IsZero() {
		out := append([]string(nil), h.lastFail...)
		h.mu.Unlock()
		return out
	}
	h.mu.Unlock()

	ctx, cancel := context.WithTimeout(ctx, h.timeout)
	defer cancel()
	var fail []string
	errs := map[string]error{}
	for _, c := range h.checks {
		if err := c.Fn(ctx); err != nil {
			fail = append(fail, c.Name)
			errs[c.Name] = err
		}
	}
	sort.Strings(fail)
	h.mu.Lock()
	h.last, h.lastFail, h.lastErrs = h.now(), fail, errs
	h.mu.Unlock()
	if h.onVerdict != nil {
		h.onVerdict(len(fail) == 0)
	}
	return fail
}
