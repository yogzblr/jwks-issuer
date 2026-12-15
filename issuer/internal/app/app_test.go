package app_test

import (
	"context"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/yogzblr/jwks-issuer/issuer/internal/app"
	"github.com/yogzblr/jwks-issuer/issuer/internal/config"
	"github.com/yogzblr/jwks-issuer/issuer/internal/obs"
	"github.com/yogzblr/jwks-issuer/issuer/internal/testutil"
)

type rig struct {
	t      *testing.T
	env    testutil.IntEnv
	bao    *testutil.FakeBao
	a      *app.App
	done   chan error
	stop   context.CancelFunc
	logs   *testutil.SyncBuffer
	schema string
}

func start(t *testing.T, bao *testutil.FakeBao, extra map[string]string) *rig {
	t.Helper()
	env := testutil.IntegrationEnv(t)
	_, url := env.SchemaDBURL(t)
	tok := filepath.Join(t.TempDir(), "tok")
	_ = os.WriteFile(tok, []byte(bao.Token), 0o600)
	e := map[string]string{"ISSUER_URL": "https://issuer.test", "CLUSTERS": "k8=piko-k8", "DATABASE_URL": url, "OPENBAO_ADDR": bao.URL(),
		"OPENBAO_TOKEN_FILE": tok, "PRESTOP_DELAY": "700ms", "SCHEMA_WAIT": "3s", "MESH_TRUST_ACK": "true", "AUTO_CREATE_KEY": "false"}
	for k, v := range extra {
		e[k] = v
	}
	cfg, err := config.Load(config.MapEnv(e))
	if err != nil {
		t.Fatal(err)
	}
	r := &rig{t: t, env: env, bao: bao, schema: url[strings.LastIndex(url, "search_path=")+len("search_path="):], logs: &testutil.SyncBuffer{}, done: make(chan error, 1)}
	r.a, err = app.New(context.Background(), cfg, obs.NewLogger(r.logs, "debug"))
	if err != nil {
		t.Fatal(err)
	}
	for _, l := range []string{app.ListenerOps, app.ListenerJWKS, app.ListenerService, app.ListenerEdge} {
		r.a.SetListenOverride(l, "127.0.0.1:0")
	}
	r.a.SetTimings(200*time.Millisecond, 200*time.Millisecond)
	ctx, cancel := context.WithCancel(context.Background())
	r.stop = cancel
	go func() { r.done <- r.a.Run(ctx) }()
	<-r.a.Bound()
	t.Cleanup(func() {
		cancel()
		select {
		case <-r.done:
		case <-time.After(10 * time.Second):
		}
	})
	return r
}

func (r *rig) code(listener, path string) int {
	resp, err := http.Get("http://" + r.a.Addr(listener) + path)
	if err != nil {
		return -1
	}
	resp.Body.Close()
	return resp.StatusCode
}

func (r *rig) waitReady(want bool, what string) {
	r.t.Helper()
	deadline := time.Now().Add(15 * time.Second)
	for (r.code(app.ListenerOps, "/readyz") == 200) != want {
		if time.Now().After(deadline) {
			resp, _ := http.Get("http://" + r.a.Addr(app.ListenerOps) + "/readyz")
			b, _ := io.ReadAll(resp.Body)
			r.t.Fatalf("readiness never became %v (%s): %s\n%s", want, what, b, r.logs.String())
		}
		time.Sleep(100 * time.Millisecond)
	}
}

// P-01: probes. Liveness never depends on a dependency; readiness drops with OpenBao, database, schema or key failures.
func TestP01Probes(t *testing.T) {
	bao := testutil.NewFakeBao(true)
	defer bao.Close()
	r := start(t, bao, nil)
	r.waitReady(true, "startup")
	// M-01 at the application level: the listed metrics exist on the real /metrics (private registry, no id labels).
	mresp, err := http.Get("http://" + r.a.Addr(app.ListenerOps) + "/metrics")
	if err != nil {
		t.Fatal(err)
	}
	mb, _ := io.ReadAll(mresp.Body)
	mresp.Body.Close()
	for _, name := range []string{"issuer_tokens_issued_total", "issuer_tokens_denied_total", "issuer_sign_duration_seconds", "issuer_openbao_up", "issuer_openbao_requests_total",
		"issuer_keys", "issuer_jwks_keys", "issuer_enrollments_total", "issuer_audit_write_failures_total", "issuer_event_drops_total", "issuer_db_pool_total_conns",
		"issuer_schema_version", "issuer_build_info", "issuer_registry_reads_total", "issuer_active_key_age_seconds", "go_goroutines", "process_cpu_seconds_total"} {
		if !strings.Contains(string(mb), name) {
			t.Errorf("metric %s is missing", name)
		}
	}
	live := func() {
		t.Helper()
		if c := r.code(app.ListenerOps, "/healthz"); c != 200 {
			t.Fatalf("liveness %d", c)
		}
	}

	// OpenBao down: readiness fails, liveness stays up, the JWKS keeps serving the last good set.
	bao.SetDown(true)
	r.waitReady(false, "openbao down")
	live()
	if c := r.code(app.ListenerJWKS, "/.well-known/jwks.json"); c != 200 {
		t.Fatalf("JWKS while OpenBao is down: %d", c)
	}
	bao.SetDown(false)
	r.waitReady(true, "openbao back")

	// Schema outside the window (a row removed from the history): not ready; restored: ready again.
	m := r.env.Migrate(t)
	schema := r.schema
	if _, err := m.Exec(context.Background(), `UPDATE `+schema+`.flyway_schema_history SET success=false`); err != nil {
		t.Fatal(err)
	}
	r.waitReady(false, "schema")
	live()
	if _, err := m.Exec(context.Background(), `UPDATE `+schema+`.flyway_schema_history SET success=true`); err != nil {
		t.Fatal(err)
	}
	r.waitReady(true, "schema restored")
}

// A missing Transit key (no AUTO_CREATE_KEY) keeps the issuer alive and not ready; readiness follows when the key appears.
func TestP01NoKeyThenKey(t *testing.T) {
	bao := testutil.NewFakeBao(false)
	defer bao.Close()
	r := start(t, bao, nil)
	time.Sleep(1500 * time.Millisecond)
	if c := r.code(app.ListenerOps, "/readyz"); c != 503 {
		t.Fatalf("readyz without a key: %d", c)
	}
	if c := r.code(app.ListenerOps, "/healthz"); c != 200 {
		t.Fatalf("healthz: %d", c)
	}
	if c := r.code(app.ListenerJWKS, "/.well-known/jwks.json"); c != 503 {
		t.Fatalf("jwks without a key: %d", c)
	}
	bao.Rotated() // an operator creates the key
	r.waitReady(true, "key created")
}

// P-02: graceful shutdown. Readiness fails first, an in-flight request completes, then the listeners close.
func TestP02GracefulShutdown(t *testing.T) {
	bao := testutil.NewFakeBao(true)
	defer bao.Close()
	r := start(t, bao, nil)
	r.waitReady(true, "startup")
	// A slow request in flight: the service listener answers /internal/v1/tenants after a database round trip; make OpenBao slow instead
	// and use the JWKS handler's neighbour: a request on the edge that needs no OpenBao is instant, so hold a connection with a slow body.
	slow := make(chan int, 1)
	pr, pw := io.Pipe()
	go func() {
		req, _ := http.NewRequest("POST", "http://"+r.a.Addr(app.ListenerEdge)+"/v1/token", pr)
		resp, err := http.DefaultClient.Do(req)
		if err != nil {
			slow <- -1
			return
		}
		resp.Body.Close()
		slow <- resp.StatusCode
	}()
	time.Sleep(300 * time.Millisecond) // the request is now in flight (headers sent, body still open)
	r.stop()
	// Readiness fails first, while the pre-stop delay still keeps the listeners open.
	deadline := time.Now().Add(500 * time.Millisecond)
	failed := false
	for time.Now().Before(deadline) {
		if r.code(app.ListenerOps, "/readyz") == 503 {
			failed = true
			break
		}
		time.Sleep(20 * time.Millisecond)
	}
	if !failed {
		t.Fatal("readiness did not fail first during the pre-stop delay")
	}
	if c := r.code(app.ListenerOps, "/healthz"); c != 200 {
		t.Fatalf("liveness during drain: %d", c)
	}
	// Finish the in-flight request: it must complete (the answer is the edge's 403, there are no headers).
	_ = pw.Close()
	select {
	case c := <-slow:
		if c != 403 {
			t.Fatalf("in-flight request ended with %d", c)
		}
	case <-time.After(10 * time.Second):
		t.Fatal("the in-flight request did not complete")
	}
	select {
	case err := <-r.done:
		if err != nil {
			t.Fatal(err)
		}
	case <-time.After(30 * time.Second):
		t.Fatal("shutdown did not finish")
	}
	if c := r.code(app.ListenerOps, "/healthz"); c != -1 {
		t.Fatalf("the ops listener still answers after shutdown: %d", c)
	}
	if !strings.Contains(r.logs.String(), "shutting down") {
		t.Fatal("no shutdown log")
	}
}

// The break-glass listener is off unless configured, and when on it answers on loopback only.
func TestBreakGlassListenerOffByDefault(t *testing.T) {
	bao := testutil.NewFakeBao(true)
	defer bao.Close()
	r := start(t, bao, nil)
	if r.a.Addr(app.ListenerBreakGlass) != "" {
		t.Fatal("break-glass is listening by default")
	}
}
