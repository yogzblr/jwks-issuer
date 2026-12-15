package edge_test

import (
	"bytes"
	"context"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/yogzblr/jwks-issuer/issuer/internal/certid"
	"github.com/yogzblr/jwks-issuer/issuer/internal/clock"
	"github.com/yogzblr/jwks-issuer/issuer/internal/config"
	"github.com/yogzblr/jwks-issuer/issuer/internal/edge"
	"github.com/yogzblr/jwks-issuer/issuer/internal/events"
	"github.com/yogzblr/jwks-issuer/issuer/internal/keyring"
	"github.com/yogzblr/jwks-issuer/issuer/internal/obs"
	"github.com/yogzblr/jwks-issuer/issuer/internal/openbao"
	"github.com/yogzblr/jwks-issuer/issuer/internal/secrets"
	"github.com/yogzblr/jwks-issuer/issuer/internal/service"
	"github.com/yogzblr/jwks-issuer/issuer/internal/store"
	"github.com/yogzblr/jwks-issuer/issuer/internal/testutil"
	"github.com/yogzblr/jwks-issuer/issuer/internal/token"
	"github.com/yogzblr/jwks-issuer/issuer/internal/uuidx"
)

var ctx = context.Background()

type syncBuf struct {
	mu sync.Mutex
	b  bytes.Buffer
}

func (s *syncBuf) Write(p []byte) (int, error) { s.mu.Lock(); defer s.mu.Unlock(); return s.b.Write(p) }
func (s *syncBuf) String() string              { s.mu.Lock(); defer s.mu.Unlock(); return s.b.String() }

type M = map[string]any

// harness is the edge listener, a real PostgreSQL schema, a fake OpenBao, the service API (mesh) on the same
// database for admin actions, and a fake gateway client that sets the header contract.
type harness struct {
	t       *testing.T
	env     testutil.IntEnv
	db      *store.DB
	bao     *testutil.FakeBao
	ring    *keyring.Ring
	clk     *clock.Fake
	logs    *syncBuf
	metrics *obs.Metrics
	edge    *edge.Server
	edgeURL string
	svcURL  string
	ca      *testutil.CA
	cfg     *config.Config
	cfgEnv  map[string]string
	events  *events.Recorder
}

func baseEnv() map[string]string {
	return map[string]string{
		"ISSUER_URL": "https://issuer.test", "CLUSTERS": "k8=piko-k8,agent=piko-agent",
		"DATABASE_URL": "postgres://x@127.0.0.1/x", "OPENBAO_ADDR": "http://127.0.0.1:1", "OPENBAO_TOKEN_FILE": "/nonexistent",
		"ENROLLMENT_MODES": "single,tenant", "ENROLLMENT_TOKEN_TTL": "15m", "ENROLLMENT_TOKEN_MAX_TTL": "48h", "ENROLLMENT_KEY_MAX_USES": "50",
		"TOKEN_TTL": "600s", "RATE_LIMIT_MAX_FAILURES": "1000", "RATE_LIMIT_WINDOW": "1m",
	}
}

func newHarness(t *testing.T, extra map[string]string) *harness {
	t.Helper()
	h := &harness{t: t, env: testutil.IntegrationEnv(t), logs: &syncBuf{}}
	h.db = h.env.SchemaDB(t)
	h.clk = clock.NewFake(time.Now().UTC().Truncate(time.Second))
	e := baseEnv()
	for k, v := range extra {
		e[k] = v
	}
	h.cfgEnv = e
	cfg, err := config.Load(config.MapEnv(e))
	if err != nil {
		t.Fatal(err)
	}
	h.cfg = cfg
	h.bao = testutil.NewFakeBao(true)
	t.Cleanup(h.bao.Close)
	cl, err := openbao.New(openbao.Options{Addr: h.bao.URL(), Key: "piko-jwt", Token: openbao.StaticToken(h.bao.Token)})
	if err != nil {
		t.Fatal(err)
	}
	h.ring = keyring.New(keyring.Options{Transit: cl, Store: &keyring.MemStore{}, Clock: h.clk})
	if err := h.ring.Reconcile(ctx); err != nil {
		t.Fatal(err)
	}
	h.metrics = obs.NewMetrics("test")
	issuer, err := token.New(token.Config{IssuerURL: cfg.IssuerURL, Audiences: map[string]string{"k8": "piko-k8", "agent": "piko-agent"},
		TTL: cfg.TokenTTL, Signer: cl, Keys: h.ring, Clock: h.clk, Observer: h.metrics})
	if err != nil {
		t.Fatal(err)
	}
	log := obs.NewLogger(h.logs, "debug")
	h.events = events.New(256, func(c context.Context, typ string, p map[string]any, at time.Time) error {
		return store.InsertEvent(c, h.db.Pool, typ, p, at)
	}, h.metrics.EventDrops.Inc, nil)
	t.Cleanup(h.events.Close)
	h.edge = edge.New(edge.Server{DB: h.db, Cfg: cfg, Clock: h.clk, Tokens: issuer, Metrics: h.metrics, Events: h.events, Log: log})
	es := httptest.NewServer(h.edge.Handler())
	t.Cleanup(es.Close)
	h.edgeURL = es.URL
	svc, err := service.New(service.Server{DB: h.db, Cfg: cfg, Clock: h.clk, Events: h.events, Log: log, Keys: h.ring})
	if err != nil {
		t.Fatal(err)
	}
	ss := httptest.NewServer(svc.Handler())
	t.Cleanup(ss.Close)
	h.svcURL = ss.URL
	h.ca = testutil.NewCA(t, "client-ca")
	return h
}

// ---- admin helpers (service API on the same database) ----

func (h *harness) admin(method, path string, body any) (int, map[string]any) {
	h.t.Helper()
	var rd io.Reader
	if body != nil {
		b, _ := json.Marshal(body)
		rd = bytes.NewReader(b)
	}
	req, _ := http.NewRequest(method, h.svcURL+"/internal/v1"+path, rd)
	req.Header.Set("Content-Type", "application/json")
	r, err := http.DefaultClient.Do(req)
	if err != nil {
		h.t.Fatal(err)
	}
	defer r.Body.Close()
	b, _ := io.ReadAll(r.Body)
	var m map[string]any
	_ = json.Unmarshal(b, &m)
	return r.StatusCode, m
}

func (h *harness) mustAdmin(method, path string, body any, want int) map[string]any {
	h.t.Helper()
	st, m := h.admin(method, path, body)
	if st != want {
		h.t.Fatalf("%s %s: %d %v", method, path, st, m)
	}
	return m
}

// seed creates tenant "payments" with endpoints orders-api (k8), billing (k8), batch (agent cluster). They are shared
// so that many test agents can use them; R-08 creates non-shared endpoints of its own.
func (h *harness) seed() {
	h.t.Helper()
	h.mustAdmin("POST", "/tenants", M{"id": "payments", "default_endpoints": []string{"orders-api"}}, 201)
	h.mustAdmin("POST", "/endpoints", M{"id": "orders-api", "tenant_id": "payments", "cluster": "k8", "shared": true}, 201)
	h.mustAdmin("POST", "/endpoints", M{"id": "billing", "tenant_id": "payments", "cluster": "k8", "shared": true}, 201)
	h.mustAdmin("POST", "/endpoints", M{"id": "batch", "tenant_id": "payments", "cluster": "agent", "shared": true}, 201)
}

// cert is a client certificate and the pieces tests need.
type cert struct {
	testutil.Issued
	ID certid.ID
}

// newCert issues a client certificate; register adds a registry row for it.
func (h *harness) newCert(cn string) cert {
	h.t.Helper()
	is := h.ca.Issue(testutil.IssueOpts{CN: cn, Client: true})
	id, err := certid.FromCertificate(is.Cert)
	if err != nil {
		h.t.Fatal(err)
	}
	return cert{is, id}
}

func (h *harness) register(c cert, tenant, kind string, endpoints []string) {
	h.t.Helper()
	body := M{"issuer_id": c.ID.IssuerID, "serial": c.ID.Serial, "tenant_id": tenant, "agent_kind": kind, "not_after": h.clk.Now().Add(24 * time.Hour).Format(time.RFC3339)}
	if endpoints != nil {
		body["endpoints"] = endpoints
	}
	h.mustAdmin("POST", "/client-certs", body, 201)
}

func (h *harness) newKey(kind, tenant, cluster string, maxUses int, extra M) string {
	h.t.Helper()
	b := M{"kind": kind, "tenant_id": tenant, "cluster": cluster}
	if kind == "tenant" {
		b["max_uses"] = maxUses
	}
	for k, v := range extra {
		b[k] = v
	}
	return h.mustAdmin("POST", "/enrollment-tokens", b, 201)["token"].(string)
}

// ---- the fake gateway ----

// req describes one call through the fake gateway. Zero values give a valid request; Omit removes a header.
type req struct {
	path    string
	cert    *cert
	cluster string // default k8
	bearer  string
	body    any
	headers map[string]string
	omit    []string
	rawBody string
	method  string
	certHdr *string // overrides the X-Client-Cert value
	realIP  string
}

type resp struct {
	Status int
	Header http.Header
	Body   []byte
}

func (r resp) JSON(t testing.TB) map[string]any {
	t.Helper()
	var m map[string]any
	if err := json.Unmarshal(r.Body, &m); err != nil {
		t.Fatalf("not a JSON object: %q", r.Body)
	}
	return m
}

func (h *harness) call(q req) resp {
	h.t.Helper()
	method := q.method
	if method == "" {
		method = "POST"
	}
	var rd io.Reader
	switch {
	case q.rawBody != "":
		rd = strings.NewReader(q.rawBody)
	case q.body != nil:
		b, _ := json.Marshal(q.body)
		rd = bytes.NewReader(b)
	}
	hr, _ := http.NewRequest(method, h.edgeURL+q.path, rd)
	set := func(k, v string) { hr.Header.Set(k, v) }
	set("X-Client-Verify", "SUCCESS")
	if q.cert != nil {
		set("X-Client-Cert", url.QueryEscape(string(q.cert.PEM)))
		set("X-Client-Serial", strings.ToUpper(q.cert.ID.Serial))
		set("X-Client-Subject", "CN="+q.cert.Cert.Subject.CommonName)
		set("X-Client-Issuer", "CN=client-ca")
	}
	if q.certHdr != nil {
		set("X-Client-Cert", *q.certHdr)
	}
	cluster := q.cluster
	if cluster == "" {
		cluster = "k8"
	}
	set("X-Piko-Cluster", cluster)
	ip := q.realIP
	if ip == "" {
		ip = "198.51.100.7"
	}
	set("X-Real-IP", ip)
	set("X-Forwarded-For", ip)
	if q.bearer != "" {
		set("Authorization", "Bearer "+q.bearer)
	}
	for k, v := range q.headers {
		set(k, v)
	}
	for _, k := range q.omit {
		hr.Header.Del(k)
	}
	r, err := http.DefaultClient.Do(hr)
	if err != nil {
		h.t.Fatal(err)
	}
	defer r.Body.Close()
	b, _ := io.ReadAll(r.Body)
	return resp{r.StatusCode, r.Header, b}
}

func (h *harness) enroll(c cert, key string, uuid string, extra ...func(*req)) resp {
	h.t.Helper()
	q := req{path: "/v1/enroll", cert: &c, bearer: key}
	if uuid != "" {
		q.body = M{"agent_uuid": uuid}
	}
	for _, f := range extra {
		f(&q)
	}
	return h.call(q)
}

func (h *harness) tokenCall(c cert, cred string, extra ...func(*req)) resp {
	h.t.Helper()
	q := req{path: "/v1/token", cert: &c, bearer: cred}
	for _, f := range extra {
		f(&q)
	}
	return h.call(q)
}

// enrolled registers a certificate, enrolls it with a fresh single key and returns agent id and credential.
type agentInfo struct {
	cert         cert
	id, cred, tk string
}

func (h *harness) enrollAgent(cn, tenant, kind string, endpoints []string) agentInfo {
	h.t.Helper()
	c := h.newCert(cn)
	h.register(c, tenant, kind, endpoints)
	key := h.newKey("single", tenant, "k8", 1, nil)
	id := uuidx.New4()
	r := h.enroll(c, key, id)
	if r.Status != 200 {
		h.t.Fatalf("enroll %s: %d %s", cn, r.Status, r.Body)
	}
	j := r.JSON(h.t)
	return agentInfo{cert: c, id: id, cred: j["credential"].(string), tk: j["access_token"].(string)}
}

func (h *harness) strict(aud string) testutil.Strict {
	h.t.Helper()
	b, err := h.ring.JWKS()
	if err != nil {
		h.t.Fatal(err)
	}
	keys, err := testutil.ParseJWKS(b)
	if err != nil {
		h.t.Fatal(err)
	}
	return testutil.Strict{Issuer: "https://issuer.test", Audience: aud, Keys: keys, Now: h.clk.Now}
}

func (h *harness) audit() []store.AuditRow {
	h.t.Helper()
	rows, err := store.ListAudit(ctx, h.db.Pool, time.Unix(0, 0), 5000)
	if err != nil {
		h.t.Fatal(err)
	}
	return rows
}

func (h *harness) agent(id string) (store.Agent, error) {
	return store.GetAgent(ctx, h.db.Pool, id, false)
}

func (h *harness) keyByToken(tok string) store.EnrollKey {
	h.t.Helper()
	k, err := store.FindEnrollKeyByHash(ctx, h.db.Pool, secrets.Hash(tok), false)
	if err != nil {
		h.t.Fatal(err)
	}
	return k
}

func (h *harness) agentCount() int {
	var n int
	if err := h.db.Pool.QueryRow(ctx, `SELECT count(*) FROM agents`).Scan(&n); err != nil {
		h.t.Fatal(err)
	}
	return n
}

func mustJSON(v any) []byte { b, _ := json.Marshal(v); return b }

func testIssue(cn, ou string) testutil.IssueOpts {
	o := testutil.IssueOpts{CN: cn, Client: true}
	if ou != "" {
		o.OU = []string{ou}
	}
	return o
}

func (h *harness) certFromIssued(is testutil.Issued) cert {
	h.t.Helper()
	id, err := certid.FromCertificate(is.Cert)
	if err != nil {
		h.t.Fatal(err)
	}
	return cert{is, id}
}

// newHarnessOnSameDB builds a second edge (other configuration) on the first harness's database and key ring,
// the way a restart with different settings would.
func newHarnessOnSameDB(t *testing.T, first *harness, extra map[string]string) *harness {
	t.Helper()
	h := *first
	e := map[string]string{}
	for k, v := range first.cfgEnv {
		e[k] = v
	}
	for k, v := range extra {
		e[k] = v
	}
	cfg, err := config.Load(config.MapEnv(e))
	if err != nil {
		t.Fatal(err)
	}
	cl, err := openbao.New(openbao.Options{Addr: first.bao.URL(), Key: "piko-jwt", Token: openbao.StaticToken(first.bao.Token)})
	if err != nil {
		t.Fatal(err)
	}
	issuer, err := token.New(token.Config{IssuerURL: cfg.IssuerURL, Audiences: map[string]string{"k8": "piko-k8", "agent": "piko-agent"},
		TTL: cfg.TokenTTL, Signer: cl, Keys: first.ring, Clock: first.clk})
	if err != nil {
		t.Fatal(err)
	}
	h.cfg = cfg
	h.edge = edge.New(edge.Server{DB: first.db, Cfg: cfg, Clock: first.clk, Tokens: issuer, Metrics: first.metrics, Events: first.events,
		Log: obs.NewLogger(first.logs, "debug")})
	es := httptest.NewServer(h.edge.Handler())
	t.Cleanup(es.Close)
	h.edgeURL = es.URL
	return &h
}

// counter reads an unlabelled counter or gauge from the metrics registry.
func (h *harness) counter(name string) float64 {
	h.t.Helper()
	mf, err := h.metrics.Registry.Gather()
	if err != nil {
		h.t.Fatal(err)
	}
	for _, f := range mf {
		if f.GetName() == name && len(f.Metric) > 0 {
			if c := f.Metric[0].GetCounter(); c != nil {
				return c.GetValue()
			}
			if g := f.Metric[0].GetGauge(); g != nil {
				return g.GetValue()
			}
		}
	}
	return -1
}
