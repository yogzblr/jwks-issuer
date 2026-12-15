package ops_test

import (
	"context"
	"errors"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"

	"github.com/yogzblr/jwks-issuer/issuer/internal/ops"
)

func get(h http.Handler, path string) *httptest.ResponseRecorder {
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, httptest.NewRequest("GET", path, nil))
	return rec
}

func TestLivenessIgnoresDependencies(t *testing.T) {
	var calls atomic.Int64
	h := ops.New([]ops.Check{{Name: "db", Fn: func(context.Context) error { calls.Add(1); return errors.New("down") }}},
		http.NotFoundHandler(), nil)
	if r := get(h, "/healthz"); r.Code != 200 {
		t.Fatalf("healthz %d", r.Code)
	}
	if calls.Load() != 0 {
		t.Fatal("liveness ran a dependency check")
	}
}

func TestReadinessReflectsEachCheck(t *testing.T) {
	var dbErr, baoErr atomic.Value
	chk := func(v *atomic.Value) func(context.Context) error {
		return func(context.Context) error {
			if e, _ := v.Load().(error); e != nil {
				return e
			}
			return nil
		}
	}
	verdicts := []bool{}
	h := ops.New([]ops.Check{{Name: "database", Fn: chk(&dbErr)}, {Name: "openbao", Fn: chk(&baoErr)}}, http.NotFoundHandler(),
		func(ok bool) { verdicts = append(verdicts, ok) })
	if r := get(h, "/readyz"); r.Code != 200 {
		t.Fatalf("ready: %d", r.Code)
	}
	// Each failing dependency flips readiness; the body names the check but never the error text.
	h2 := ops.New([]ops.Check{{Name: "database", Fn: func(context.Context) error { return errors.New("password=hunter2 refused") }}}, http.NotFoundHandler(), nil)
	r := get(h2, "/readyz")
	if r.Code != 503 || !strings.Contains(r.Body.String(), "database") || strings.Contains(r.Body.String(), "hunter2") {
		t.Fatalf("%d %s", r.Code, r.Body.String())
	}
	if len(h2.Failing()) != 1 {
		t.Fatal("Failing must expose the errors for logs")
	}
	if len(verdicts) == 0 || !verdicts[0] {
		t.Fatal("verdict callback")
	}
	if r.Header().Get("Cache-Control") != "no-store" {
		t.Fatal("no-store")
	}
}

func TestDrainingFailsReadinessNotLiveness(t *testing.T) {
	h := ops.New(nil, http.NotFoundHandler(), nil)
	if r := get(h, "/readyz"); r.Code != 200 {
		t.Fatal(r.Code)
	}
	h.SetDraining()
	if r := get(h, "/readyz"); r.Code != 503 {
		t.Fatalf("draining readyz %d", r.Code)
	}
	if r := get(h, "/healthz"); r.Code != 200 {
		t.Fatalf("draining healthz %d", r.Code)
	}
}

func TestOnlyOpsRoutes(t *testing.T) {
	h := ops.New(nil, http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) { w.Write([]byte("m")) }), nil)
	for _, p := range []string{"/", "/v1/token", "/.well-known/jwks.json", "/internal/v1/tenants", "/debug/pprof/"} {
		if r := get(h, p); r.Code != 404 {
			t.Errorf("%s: %d", p, r.Code)
		}
	}
	if r := get(h, "/metrics"); r.Body.String() != "m" {
		t.Fatal("metrics not routed")
	}
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, httptest.NewRequest("POST", "/readyz", nil))
	if rec.Code != 404 {
		t.Fatalf("POST /readyz %d", rec.Code)
	}
}
