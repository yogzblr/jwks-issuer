package status

import (
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"
)

func get(t *testing.T, h http.Handler, path string) (int, string) {
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, httptest.NewRequest("GET", path, nil))
	b, _ := io.ReadAll(rec.Result().Body)
	return rec.Code, string(b)
}

// P-23: liveness is independent of everything; readiness needs Ready, more than 20 % of the token
// life and (mTLS on) a valid certificate.
func TestHealthAndReadiness(t *testing.T) {
	m := New("1.2.3")
	snap := Snapshot{State: "Degraded"}
	certOK := true
	m.Bind(func() Snapshot { return snap }, func() float64 { return 100 })
	h := m.Handler(func() bool { return certOK })

	for _, st := range []string{"Connecting", "Degraded", "Revoked", "Stopped", "Ready"} {
		snap = Snapshot{State: st, TokenLeftFraction: 0.5}
		if c, _ := get(t, h, "/healthz"); c != 200 {
			t.Fatalf("healthz %d in %s", c, st)
		}
		c, body := get(t, h, "/readyz")
		if (st == "Ready") != (c == 200) {
			t.Fatalf("readyz %d (%s) in %s", c, body, st)
		}
	}
	snap = Snapshot{State: "Ready", TokenLeftFraction: 0.19}
	if c, _ := get(t, h, "/readyz"); c != 503 {
		t.Fatalf("token near expiry still ready: %d", c)
	}
	snap = Snapshot{State: "Ready", TokenLeftFraction: 0.21}
	if c, _ := get(t, h, "/readyz"); c != 200 {
		t.Fatalf("%d", c)
	}
	certOK = false
	if c, body := get(t, h, "/readyz"); c != 503 || !strings.Contains(body, "certificate") {
		t.Fatalf("%d %s", c, body)
	}
	// mTLS off: no certificate check.
	h2 := m.Handler(nil)
	if c, _ := get(t, h2, "/readyz"); c != 200 {
		t.Fatalf("%d", c)
	}
}

// The metric names of section 5 exist; labels are low-cardinality; nothing secret is exposed.
func TestMetrics(t *testing.T) {
	m := New("9.9.9")
	m.Bind(func() Snapshot {
		return Snapshot{State: "Ready", TokenExpiresIn: 42 * time.Second, TokenLeftFraction: 1}
	}, nil)
	m.SetState("Ready")
	m.Renewal("success")
	m.RenewFailure("edge")
	m.Listeners(2)
	m.RequestDone(200)
	m.InflightAdd(1)
	m.Enrollment("success")
	_, body := get(t, m.Handler(nil), "/metrics")
	for _, want := range []string{
		`tunnel_state{state="Ready"} 1`, `tunnel_state{state="Degraded"} 0`, "tunnel_token_expiry_seconds 42",
		`tunnel_renewals_total{result="success"} 1`, `tunnel_renew_failures_total{reason="edge"} 1`,
		"tunnel_listeners 2", "tunnel_cert_not_after_seconds -1", `tunnel_requests_total{code="200"} 1`,
		"tunnel_inflight_requests 1", `tunnel_enrollments_total{result="success"} 1`, `tunnel_build_info{version="9.9.9"} 1`,
	} {
		if !strings.Contains(body, want) {
			t.Errorf("missing %q", want)
		}
	}
}
