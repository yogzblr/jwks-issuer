// Package itest holds integration tests against the compose PostgreSQL and OpenBao (make test-integration).
// Without the environment they skip with a one-line reason; they are never reported as passed in that case.
package itest

import (
	"context"
	"crypto/ecdsa"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/yogzblr/jwks-issuer/issuer/internal/app"
	"github.com/yogzblr/jwks-issuer/issuer/internal/clock"
	"github.com/yogzblr/jwks-issuer/issuer/internal/config"
	"github.com/yogzblr/jwks-issuer/issuer/internal/keyring"
	"github.com/yogzblr/jwks-issuer/issuer/internal/obs"
	"github.com/yogzblr/jwks-issuer/issuer/internal/openbao"
	"github.com/yogzblr/jwks-issuer/issuer/internal/store"
	"github.com/yogzblr/jwks-issuer/issuer/internal/testutil"
	"github.com/yogzblr/jwks-issuer/issuer/internal/token"
)

func openDB(t *testing.T, env testutil.IntEnv) *store.DB {
	t.Helper()
	db, err := store.Open(context.Background(), env.RuntimeURL, "")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(db.Close)
	return db
}

func baoClient(t *testing.T, env testutil.IntEnv, rotate bool) *openbao.Client {
	t.Helper()
	o := openbao.Options{Addr: env.BaoAddr, Key: "piko-jwt", Token: &openbao.FileToken{Path: env.TokenFile}}
	if rotate && env.RotateFile != "" {
		o.RotateToken = &openbao.FileToken{Path: env.RotateFile}
	}
	c, err := openbao.New(o)
	if err != nil {
		t.Fatal(err)
	}
	return c
}

// F-01: Flyway from empty created the schema; the runtime role sees a version inside the compiled window.
func TestF01SchemaAppliedAndWindowChecked(t *testing.T) {
	env := testutil.IntegrationEnv(t)
	db := openDB(t, env)
	v, err := db.SchemaVersion(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	if err := store.CheckSchema(v, store.MinSchema, store.MaxSchema); err != nil {
		t.Fatalf("applied schema %d outside the compiled window: %v", v, err)
	}
	// Outside the window: not ready, error after SCHEMA_WAIT (older and newer).
	for _, w := range [][2]int{{v + 1, v + 5}, {0, v - 1}} {
		start := time.Now()
		if _, err := db.WaitSchema(context.Background(), w[0], w[1], 300*time.Millisecond, nil); err == nil {
			t.Fatalf("window %v accepted version %d", w, v)
		}
		if time.Since(start) > 10*time.Second {
			t.Fatal("WaitSchema overran SCHEMA_WAIT")
		}
	}
	// The expected tables exist.
	for _, tb := range []string{"tenants", "endpoints", "agents", "agent_endpoints", "agent_certs", "key_state", "enrollment_tokens", "audit", "events"} {
		var n int
		if err := db.Pool.QueryRow(context.Background(), "SELECT count(*) FROM "+tb).Scan(&n); err != nil {
			t.Errorf("table %s: %v", tb, err)
		}
	}
	// endpoints.cluster is required.
	var nullable string
	if err := db.Pool.QueryRow(context.Background(), `SELECT is_nullable FROM information_schema.columns WHERE table_name='endpoints' AND column_name='cluster'`).Scan(&nullable); err != nil || nullable != "NO" {
		t.Fatalf("endpoints.cluster nullable=%q err=%v", nullable, err)
	}
}

// F-02: the runtime role cannot run DDL; the migration role can.
func TestF02RuntimeRoleCannotRunDDL(t *testing.T) {
	env := testutil.IntegrationEnv(t)
	db := openDB(t, env)
	ctx := context.Background()
	for _, ddl := range []string{"CREATE TABLE itest_x (a int)", "ALTER TABLE tenants ADD COLUMN itest_x int", "DROP TABLE audit", "TRUNCATE tenants"} {
		if _, err := db.Pool.Exec(ctx, ddl); err == nil {
			t.Fatalf("runtime role ran: %s", ddl)
		}
	}
	// ...but reads and writes data.
	env.Clean(t, "tenants")
	if _, err := db.Pool.Exec(ctx, `INSERT INTO tenants (id) VALUES ('itest-f02')`); err != nil {
		t.Fatalf("runtime role cannot write data: %v", err)
	}
	t.Cleanup(func() { env.Clean(t, "tenants") })
	m := env.Migrate(t)
	if _, err := m.Exec(ctx, "CREATE TABLE itest_x (a int)"); err != nil {
		t.Fatalf("migration role cannot run DDL: %v", err)
	}
	if _, err := m.Exec(ctx, "DROP TABLE itest_x"); err != nil {
		t.Fatal(err)
	}
}

// Schema constraints that the code relies on.
func TestSchemaConstraints(t *testing.T) {
	env := testutil.IntegrationEnv(t)
	db := openDB(t, env)
	ctx := context.Background()
	env.Clean(t, "agent_endpoints", "agent_certs", "agents", "endpoints", "tenants")
	t.Cleanup(func() { env.Clean(t, "agent_endpoints", "agent_certs", "agents", "endpoints", "tenants") })
	mustExec := func(sql string, args ...any) {
		t.Helper()
		if _, err := db.Pool.Exec(ctx, sql, args...); err != nil {
			t.Fatalf("%s: %v", sql, err)
		}
	}
	mustFail := func(why, sql string, args ...any) {
		t.Helper()
		if _, err := db.Pool.Exec(ctx, sql, args...); err == nil {
			t.Fatalf("%s: statement succeeded", why)
		}
	}
	mustExec(`INSERT INTO tenants (id) VALUES ('payments')`)
	mustFail("bad tenant id", `INSERT INTO tenants (id) VALUES ('Bad Id')`)
	mustFail("bad tenant status", `INSERT INTO tenants (id, status) VALUES ('t2','gone')`)
	mustExec(`INSERT INTO endpoints (id, tenant_id, cluster) VALUES ('orders-api','payments','k8')`)
	mustFail("cluster required", `INSERT INTO endpoints (id, tenant_id, cluster) VALUES ('x','payments',NULL)`)
	mustFail("endpoint id unique across tenants", `INSERT INTO endpoints (id, tenant_id, cluster) VALUES ('orders-api','payments','agent')`)
	mustFail("unknown tenant", `INSERT INTO endpoints (id, tenant_id, cluster) VALUES ('y','nope','k8')`)
	mustExec(`INSERT INTO agents (id, tenant_id) VALUES ('6ba7b810-9dad-41d1-80b4-00c04fd430c8','payments')`)
	mustFail("credential hash length", `INSERT INTO agents (id, tenant_id, credential_hash) VALUES ('a2','payments','\x00')`)
	fp := make([]byte, 32)
	fp[0] = 1
	mustExec(`INSERT INTO agent_certs (agent_id, fingerprint) VALUES ('6ba7b810-9dad-41d1-80b4-00c04fd430c8',$1)`, fp)
	mustExec(`INSERT INTO agents (id, tenant_id) VALUES ('a3','payments')`)
	mustFail("one fingerprint, one agent", `INSERT INTO agent_certs (agent_id, fingerprint) VALUES ('a3',$1)`, fp)
}

// The real OpenBao: the shipped policies work as designed (signing token signs and reads, cannot rotate or create;
// the rotation token cannot sign), and the issuer's signature verifies locally.
func TestOpenBaoPoliciesAndSignature(t *testing.T) {
	env := testutil.IntegrationEnv(t)
	c := baoClient(t, env, true)
	ctx := context.Background()
	if err := c.Health(ctx); err != nil {
		t.Fatal(err)
	}
	ki, err := c.ReadKey(ctx)
	if err != nil {
		t.Fatal(err)
	}
	if ki.Type != "ecdsa-p256" || ki.Exportable || ki.AllowPlaintextBackup || len(ki.Versions) == 0 {
		t.Fatalf("%+v", ki)
	}
	v := ki.Versions[len(ki.Versions)-1]
	in := []byte("eyJhbGciOiJFUzI1NiJ9.eyJ4IjoxfQ")
	sig, err := c.Sign(ctx, v.Version, in)
	if err != nil {
		t.Fatal(err)
	}
	if !token.VerifyES256(v.Key, in, sig) {
		t.Fatal("real Transit signature does not verify with the public key from the key read")
	}
	// A signature over a different input must not verify.
	if token.VerifyES256(v.Key, append(in, '!'), sig) {
		t.Fatal("signature verifies over different input")
	}
	// Signing token cannot rotate (separate policies).
	noRot, err := openbao.New(openbao.Options{Addr: env.BaoAddr, Key: "piko-jwt", Token: &openbao.FileToken{Path: env.TokenFile},
		RotateToken: &openbao.FileToken{Path: env.TokenFile}})
	if err != nil {
		t.Fatal(err)
	}
	if err := noRot.RotateKey(ctx); err == nil {
		t.Fatal("signing token must not rotate the key")
	}
	// Rotation token cannot sign.
	if env.RotateFile != "" {
		asRot, _ := openbao.New(openbao.Options{Addr: env.BaoAddr, Key: "piko-jwt", Token: &openbao.FileToken{Path: env.RotateFile}})
		if _, err := asRot.Sign(ctx, v.Version, in); err == nil {
			t.Fatal("rotation token must not sign")
		}
	}
	// Token renewal works with the policy as shipped.
	if err := c.RenewToken(ctx); err != nil {
		t.Fatalf("renew-self: %v", err)
	}
	if ttl, err := c.TokenTTL(ctx); err != nil || ttl <= 0 {
		t.Fatalf("lookup-self: %v %v", ttl, err)
	}
}

func realRing(t *testing.T, env testutil.IntEnv, db *store.DB) *keyring.Ring {
	t.Helper()
	return keyring.New(keyring.Options{Transit: baoClient(t, env, false), Store: db, Clock: clock.Real{}, RetireKeep: time.Hour})
}

// Session 1 exit: a token signed through real Transit verifies with the strict verifier and golang-jwt/jwt/v5;
// tampered tokens, alg changes and a wrong aud are rejected; the JWKS holds only EC P-256 ES256 keys.
func TestRealTransitTokenVerifies(t *testing.T) {
	env := testutil.IntegrationEnv(t)
	db := openDB(t, env)
	env.Clean(t, "key_state")
	t.Cleanup(func() { env.Clean(t, "key_state") })
	ring := realRing(t, env, db)
	ctx := context.Background()
	if err := ring.Reconcile(ctx); err != nil {
		t.Fatal(err)
	}
	// Reconcile twice from two rings: replicas converge on the same rows (no second active key).
	ring2 := realRing(t, env, db)
	if err := ring2.Reconcile(ctx); err != nil {
		t.Fatal(err)
	}
	rows, _ := db.ListKeys(ctx)
	active := 0
	for _, r := range rows {
		if r.State == keyring.Active {
			active++
		}
	}
	if active != 1 {
		t.Fatalf("%d active rows", active)
	}
	a1, _ := ring.Active()
	a2, _ := ring2.Active()
	if a1.Kid != a2.Kid {
		t.Fatal("replicas disagree on the active key")
	}
	b1, _ := ring.JWKS()
	b2, _ := ring2.JWKS()
	if string(b1) != string(b2) {
		t.Fatal("replicas serve different JWKS")
	}

	iss, err := token.New(token.Config{IssuerURL: "https://issuer.test", Audiences: map[string]string{"k8": "piko-k8", "agent": "piko-agent"},
		TTL: 600 * time.Second, Signer: baoClient(t, env, false), Keys: ring})
	if err != nil {
		t.Fatal(err)
	}
	got, err := iss.Issue(ctx, token.Request{Cluster: "k8", AgentID: "6ba7b810-9dad-41d1-80b4-00c04fd430c8", TenantID: "payments", Endpoints: []string{"orders-api"}})
	if err != nil {
		t.Fatal(err)
	}
	keys, err := testutil.ParseJWKS(b1)
	if err != nil {
		t.Fatal(err)
	}
	v := testutil.Strict{Issuer: "https://issuer.test", Audience: "piko-k8", Keys: keys}
	if _, err := v.Verify(got.Raw); err != nil {
		t.Fatalf("strict verifier: %v", err)
	}
	if _, err := testutil.LibVerify(got.Raw, keys, "https://issuer.test", "piko-k8", nil); err != nil {
		t.Fatalf("golang-jwt: %v", err)
	}
	// Tamper cases against the real signature.
	parts := strings.Split(got.Raw, ".")
	tamper := []string{
		parts[0] + "." + parts[1] + "x." + parts[2],
		parts[0] + "." + parts[1] + "." + parts[2][:len(parts[2])-2] + "AA",
		"eyJhbGciOiJub25lIiwidHlwIjoiYXQrand0In0." + parts[1] + ".",
	}
	for _, raw := range tamper {
		if _, err := v.Verify(raw); err == nil {
			t.Errorf("tampered token accepted: %.40s", raw)
		}
		if _, err := testutil.LibVerify(raw, keys, "https://issuer.test", "piko-k8", nil); err == nil {
			t.Errorf("golang-jwt accepted tampered token")
		}
	}
	if _, err := (testutil.Strict{Issuer: "https://issuer.test", Audience: "piko-agent", Keys: keys}).Verify(got.Raw); err == nil {
		t.Fatal("wrong aud accepted")
	}
	// kid is the thumbprint of the real Transit public key.
	ki, _ := baoClient(t, env, false).ReadKey(ctx)
	want, _ := keyring.Thumbprint(ki.Versions[len(ki.Versions)-1].Key)
	if _, ok := keys[want]; !ok {
		t.Fatal("JWKS has no key with the thumbprint of the Transit public key")
	}
	var _ *ecdsa.PublicKey = keys[want]
}

// S-03 (database password): the password file is re-read for each new connection.
func TestDatabasePasswordFileReread(t *testing.T) {
	env := testutil.IntegrationEnv(t)
	u := env.RuntimeURL
	// Build a URL without the password and keep the real one in a file.
	at := strings.Index(u, "@")
	colon := strings.LastIndex(u[:at], ":")
	realPW := u[colon+1 : at]
	noPW := u[:colon] + u[at:]
	dir := t.TempDir()
	pwf := filepath.Join(dir, "pw")
	if err := os.WriteFile(pwf, []byte(realPW+"\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	db, err := store.Open(context.Background(), noPW, pwf)
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	if err := db.Ping(context.Background()); err != nil {
		t.Fatalf("with the right password file: %v", err)
	}
	// Rotate to a wrong password: new connections must fail (the file is read again, not cached).
	_ = os.WriteFile(pwf, []byte("wrong-password\n"), 0o600)
	db.Pool.Reset()
	if err := db.Ping(context.Background()); err == nil {
		t.Fatal("a wrong password in the file was not used for the new connection")
	}
	// ...and recover without restart when the right one is written back.
	_ = os.WriteFile(pwf, []byte(realPW+"\n"), 0o600)
	db.Pool.Reset()
	if err := db.Ping(context.Background()); err != nil {
		t.Fatalf("recovery after rotating the file back: %v", err)
	}
}

// App end to end against the real services: listeners, JWKS, ops, no secrets in the logs.
func TestAppServesJWKSAndOps(t *testing.T) {
	env := testutil.IntegrationEnv(t)
	env.Clean(t, "key_state")
	t.Cleanup(func() { env.Clean(t, "key_state") })
	e := map[string]string{
		"ISSUER_URL": "https://issuer.test", "CLUSTERS": "k8=piko-k8,agent=piko-agent",
		"DATABASE_URL": env.RuntimeURL, "OPENBAO_ADDR": env.BaoAddr, "OPENBAO_TOKEN_FILE": env.TokenFile,
		"PRESTOP_DELAY": "10ms", "SCHEMA_WAIT": "5s", "MESH_TRUST_ACK": "true",
	}
	cfg, err := config.Load(config.MapEnv(e))
	if err != nil {
		t.Fatal(err)
	}
	var logs strings.Builder
	a, err := app.New(context.Background(), cfg, obs.NewLogger(&logs, "debug"))
	if err != nil {
		t.Fatal(err)
	}
	a.SetListenOverride(app.ListenerOps, "127.0.0.1:0")
	a.SetListenOverride(app.ListenerJWKS, "127.0.0.1:0")
	a.SetListenOverride(app.ListenerService, "127.0.0.1:0")
	a.SetListenOverride(app.ListenerEdge, "127.0.0.1:0")
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan error, 1)
	go func() { done <- a.Run(ctx) }()
	<-a.Bound()
	get := func(listener, path string) (int, http.Header, string) {
		r, err := http.Get("http://" + a.Addr(listener) + path)
		if err != nil {
			t.Fatal(err)
		}
		defer r.Body.Close()
		b, _ := io.ReadAll(r.Body)
		return r.StatusCode, r.Header, string(b)
	}
	// Liveness is up at once; readiness follows once schema and keys are loaded.
	if c, _, _ := get(app.ListenerOps, "/healthz"); c != 200 {
		t.Fatalf("healthz %d", c)
	}
	deadline := time.Now().Add(20 * time.Second)
	for {
		if c, _, _ := get(app.ListenerOps, "/readyz"); c == 200 {
			break
		}
		if time.Now().After(deadline) {
			_, _, b := get(app.ListenerOps, "/readyz")
			t.Fatalf("not ready: %s\nlogs: %s", b, logs.String())
		}
		time.Sleep(200 * time.Millisecond)
	}
	code, hdr, body := get(app.ListenerJWKS, "/.well-known/jwks.json")
	if code != 200 || hdr.Get("Cache-Control") != "public, max-age=60" {
		t.Fatalf("jwks %d %v", code, hdr)
	}
	keys, err := testutil.ParseJWKS([]byte(body))
	if err != nil || len(keys) < 1 {
		t.Fatalf("jwks: %v", err)
	}
	// Isolation of the two listeners.
	if c, _, _ := get(app.ListenerJWKS, "/readyz"); c != 404 {
		t.Fatalf("/readyz on jwks listener: %d", c)
	}
	if c, _, _ := get(app.ListenerOps, "/.well-known/jwks.json"); c != 404 {
		t.Fatalf("jwks on ops listener: %d", c)
	}
	// The service API answers only on the service listener (mesh mode: plain HTTP behind the sidecar).
	if c, _, _ := get(app.ListenerService, "/internal/v1/tenants"); c != 200 {
		t.Fatalf("service listener: %d", c)
	}
	for _, l := range []string{app.ListenerJWKS, app.ListenerOps} {
		if c, _, _ := get(l, "/internal/v1/tenants"); c != 404 {
			t.Fatalf("/internal/v1 on the %s listener: %d", l, c)
		}
	}
	if c, _, _ := get(app.ListenerService, "/.well-known/jwks.json"); c != 404 {
		t.Fatalf("jwks on the service listener: %d", c)
	}
	// S-02: listener isolation. Each route answers on exactly one listener; everything else is a 404 there.
	post := func(listener, path string) int {
		r, err := http.Post("http://"+a.Addr(listener)+path, "application/json", strings.NewReader("{}"))
		if err != nil {
			t.Fatal(err)
		}
		r.Body.Close()
		return r.StatusCode
	}
	listeners := []string{app.ListenerEdge, app.ListenerService, app.ListenerJWKS, app.ListenerOps}
	routes := []struct {
		method, path, only string
	}{
		{"POST", "/v1/token", app.ListenerEdge}, {"POST", "/v1/enroll", app.ListenerEdge},
		{"GET", "/internal/v1/tenants", app.ListenerService}, {"GET", "/.well-known/jwks.json", app.ListenerJWKS},
		{"GET", "/healthz", app.ListenerOps}, {"GET", "/readyz", app.ListenerOps}, {"GET", "/metrics", app.ListenerOps},
		{"GET", "/proxy/k8/v1/token", ""}, {"POST", "/proxy/k8/v1/token", ""}, {"GET", "/", ""}, {"GET", "/debug/pprof/", ""}, {"GET", "/v1/token", ""},
	}
	for _, rt := range routes {
		for _, l := range listeners {
			var code int
			if rt.method == "POST" {
				code = post(l, rt.path)
			} else {
				code, _, _ = get(l, rt.path)
			}
			switch {
			case rt.only == l:
				if code == 404 {
					t.Errorf("%s %s is missing on the %s listener", rt.method, rt.path, l)
				}
			case l == app.ListenerEdge && rt.method == "GET" && rt.path == "/v1/token":
				if code != 405 {
					t.Errorf("GET /v1/token on the edge listener: %d, want 405", code)
				}
			default:
				if code != 404 {
					t.Errorf("%s %s on the %s listener answered %d, want 404 (the route belongs to %q)", rt.method, rt.path, l, code, rt.only)
				}
			}
		}
	}
	// Metrics.
	_, _, m := get(app.ListenerOps, "/metrics")
	for _, want := range []string{`issuer_openbao_up 1`, `issuer_keys{state="active"} 1`, fmt.Sprintf("issuer_schema_version %d", store.MaxSchema), `issuer_build_info`} {
		if !strings.Contains(m, want) {
			t.Errorf("metrics missing %q", want)
		}
	}
	// Shutdown: readiness fails first, then the process stops cleanly.
	cancel()
	select {
	case err := <-done:
		if err != nil {
			t.Fatalf("run: %v", err)
		}
	case <-time.After(30 * time.Second):
		t.Fatal("shutdown did not finish")
	}
	if strings.Contains(logs.String(), "MESH_TRUST_ACK") {
		t.Fatal("the mesh warning must not appear when MESH_TRUST_ACK=true")
	}
	// The log never carries the OpenBao token or the database password.
	tokB, _ := os.ReadFile(env.TokenFile)
	if strings.Contains(logs.String(), strings.TrimSpace(string(tokB))) {
		t.Fatal("OpenBao token found in the logs")
	}
	if i := strings.LastIndex(env.RuntimeURL, "@"); i > 0 {
		pw := env.RuntimeURL[strings.Index(env.RuntimeURL[len("postgres://"):], ":")+len("postgres://")+1 : i]
		if strings.Contains(logs.String(), pw) {
			t.Fatal("database password found in the logs")
		}
	}
	var _ = json.Marshal
}

// The app stays alive and reports not-ready when OpenBao credentials are wrong (startup retries, no crash).
func TestAppNotReadyWithBadOpenBaoToken(t *testing.T) {
	env := testutil.IntegrationEnv(t)
	bad := filepath.Join(t.TempDir(), "tok")
	_ = os.WriteFile(bad, []byte("not-a-token"), 0o600)
	e := map[string]string{
		"ISSUER_URL": "https://issuer.test", "CLUSTERS": "k8=piko-k8",
		"DATABASE_URL": env.RuntimeURL, "OPENBAO_ADDR": env.BaoAddr, "OPENBAO_TOKEN_FILE": bad,
		"PRESTOP_DELAY": "10ms", "SCHEMA_WAIT": "5s",
	}
	cfg, err := config.Load(config.MapEnv(e))
	if err != nil {
		t.Fatal(err)
	}
	var logs strings.Builder
	a, err := app.New(context.Background(), cfg, obs.NewLogger(&logs, "warn"))
	if err != nil {
		t.Fatal(err)
	}
	a.SetListenOverride(app.ListenerOps, "127.0.0.1:0")
	a.SetListenOverride(app.ListenerJWKS, "127.0.0.1:0")
	a.SetListenOverride(app.ListenerService, "127.0.0.1:0")
	a.SetListenOverride(app.ListenerEdge, "127.0.0.1:0")
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan error, 1)
	go func() { done <- a.Run(ctx) }()
	<-a.Bound()
	time.Sleep(2 * time.Second)
	r, err := http.Get("http://" + a.Addr(app.ListenerOps) + "/readyz")
	if err != nil {
		t.Fatal(err)
	}
	r.Body.Close()
	if r.StatusCode != 503 {
		t.Fatalf("readyz %d, want 503", r.StatusCode)
	}
	r, _ = http.Get("http://" + a.Addr(app.ListenerOps) + "/healthz")
	r.Body.Close()
	if r.StatusCode != 200 {
		t.Fatal("liveness must not depend on OpenBao")
	}
	r, _ = http.Get("http://" + a.Addr(app.ListenerJWKS) + "/.well-known/jwks.json")
	r.Body.Close()
	if r.StatusCode != 503 {
		t.Fatalf("jwks before keys are loaded: %d", r.StatusCode)
	}
	cancel()
	<-done
	// S-01: mesh mode without MESH_TRUST_ACK starts with a warning (and the other test, with the ack, has none).
	if !strings.Contains(logs.String(), "MESH_TRUST_ACK") {
		t.Fatalf("no mesh trust warning in the log: %s", logs.String())
	}
}
