package service_test

import (
	"bytes"
	"context"
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"io"
	"net"
	"net/http"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/yogzblr/jwks-issuer/issuer/internal/clock"
	"github.com/yogzblr/jwks-issuer/issuer/internal/config"
	"github.com/yogzblr/jwks-issuer/issuer/internal/events"
	"github.com/yogzblr/jwks-issuer/issuer/internal/obs"
	"github.com/yogzblr/jwks-issuer/issuer/internal/service"
	"github.com/yogzblr/jwks-issuer/issuer/internal/store"
	"github.com/yogzblr/jwks-issuer/issuer/internal/testutil"
)

type syncBuf struct {
	mu sync.Mutex
	b  bytes.Buffer
}

func (s *syncBuf) Write(p []byte) (int, error) { s.mu.Lock(); defer s.mu.Unlock(); return s.b.Write(p) }
func (s *syncBuf) String() string              { s.mu.Lock(); defer s.mu.Unlock(); return s.b.String() }

type harness struct {
	t       *testing.T
	env     testutil.IntEnv
	db      *store.DB
	srv     *service.Server
	clk     *clock.Fake
	logs    *syncBuf
	url     string
	mtls    bool
	ca      *testutil.CA
	clients map[string]testutil.Issued
	cfgEnv  map[string]string
	files   struct{ clients, ca string }
	events  *events.Recorder
	drops   *int64
}

var ctx = context.Background()

func baseEnv() map[string]string {
	return map[string]string{
		"ISSUER_URL": "https://issuer.test", "CLUSTERS": "k8=piko-k8,agent=piko-agent",
		"DATABASE_URL": "postgres://x@127.0.0.1/x", "OPENBAO_ADDR": "http://127.0.0.1:1", "OPENBAO_TOKEN_FILE": "/nonexistent",
		"ENROLLMENT_MODES": "single,tenant", "ENROLLMENT_TOKEN_TTL": "15m", "ENROLLMENT_TOKEN_MAX_TTL": "48h", "ENROLLMENT_KEY_MAX_USES": "5",
		"CREDENTIAL_GRACE": "10m",
	}
}

// newHarness starts the service listener in mesh or mtls mode against an isolated schema.
func newHarness(t *testing.T, mtls bool, extra map[string]string) *harness {
	t.Helper()
	h := &harness{t: t, env: testutil.IntegrationEnv(t), mtls: mtls, clients: map[string]testutil.Issued{}, logs: &syncBuf{}}
	h.db = h.env.SchemaDB(t)
	h.clk = clock.NewFake(time.Now().UTC().Truncate(time.Second))
	e := baseEnv()
	for k, v := range extra {
		e[k] = v
	}
	if mtls {
		h.ca = testutil.NewCA(t, "service-ca")
		srvCert := h.ca.Issue(testutil.IssueOpts{CN: "issuer", DNSNames: []string{"localhost"}, IPs: []net.IP{net.ParseIP("127.0.0.1")}})
		mk := func(name, cn string) {
			h.clients[name] = h.ca.Issue(testutil.IssueOpts{CN: cn, Client: true})
		}
		mk("admin", "svc-admin")
		mk("enroll", "svc-enroll")
		mk("registry", "svc-registry")
		mk("stranger", "svc-stranger")
		clients := `{"clients":[
			{"name":"admin-tool","cn":"svc-admin","scopes":["admin"]},
			{"name":"enrollment-service","cn":"svc-enroll","scopes":["enroll-admin"]},
			{"name":"cert-pipeline","cn":"svc-registry","scopes":["cert-registry"]}]}`
		h.files.clients = h.ca.WriteFile("clients.json", []byte(clients))
		h.files.ca = h.ca.WriteFile("ca.pem", h.ca.PEM)
		e["SERVICE_AUTH"] = "mtls"
		e["SERVICE_TLS_CERT_FILE"] = h.ca.WriteFile("server.pem", srvCert.PEM)
		e["SERVICE_TLS_KEY_FILE"] = h.ca.WriteFile("server.key", srvCert.KeyPEM)
		e["SERVICE_CLIENT_CA_FILE"] = h.files.ca
		e["SERVICE_CLIENTS_FILE"] = h.files.clients
	}
	cfg, err := config.Load(config.MapEnv(e))
	if err != nil {
		t.Fatal(err)
	}
	h.cfgEnv = e
	log := obs.NewLogger(h.logs, "debug")
	var drops int64
	h.drops = &drops
	var dmu sync.Mutex
	h.events = events.New(8, func(c context.Context, typ string, p map[string]any, at time.Time) error {
		return store.InsertEvent(c, h.db.Pool, typ, p, at)
	}, func() { dmu.Lock(); drops++; dmu.Unlock() }, nil)
	t.Cleanup(h.events.Close)
	h.srv, err = service.New(service.Server{DB: h.db, Cfg: cfg, Clock: h.clk, Events: h.events, Log: log})
	if err != nil {
		t.Fatal(err)
	}
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	var serve func() error
	hs := &http.Server{Handler: h.srv.Handler()}
	if mtls {
		tl := tls.NewListener(ln, h.srv.TLSConfig())
		serve = func() error { return hs.Serve(tl) }
		h.url = "https://" + ln.Addr().String()
	} else {
		serve = func() error { return hs.Serve(ln) }
		h.url = "http://" + ln.Addr().String()
	}
	go func() { _ = serve() }()
	t.Cleanup(func() { _ = hs.Close() })
	return h
}

func (h *harness) client(who string) *http.Client {
	tr := &http.Transport{DisableKeepAlives: true}
	if h.mtls {
		pool := x509.NewCertPool()
		pool.AppendCertsFromPEM(h.ca.PEM)
		tc := &tls.Config{RootCAs: pool, MinVersion: tls.VersionTLS12}
		if c, ok := h.clients[who]; ok {
			tc.Certificates = []tls.Certificate{c.TLSCert}
		}
		tr.TLSClientConfig = tc
	}
	return &http.Client{Transport: tr, Timeout: 10 * time.Second}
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
		t.Fatalf("body is not a JSON object: %q", r.Body)
	}
	return m
}

func (r resp) Code(t testing.TB) string { t.Helper(); s, _ := r.JSON(t)["error"].(string); return s }

// who accepts the short names a, e, r (and x for "any" in mesh mode) as well as admin, enroll, registry, stranger.
func canon(who string) string {
	switch who {
	case "a":
		return "admin"
	case "e":
		return "enroll"
	case "r":
		return "registry"
	}
	return who
}

func (h *harness) raw(who, method, path string, body io.Reader, hdr map[string]string) (resp, error) {
	req, _ := http.NewRequest(method, h.url+path, body)
	if body != nil {
		req.Header.Set("Content-Type", "application/json")
	}
	for k, v := range hdr {
		req.Header.Set(k, v)
	}
	r, err := h.client(canon(who)).Do(req)
	if err != nil {
		return resp{}, err
	}
	defer r.Body.Close()
	b, _ := io.ReadAll(r.Body)
	return resp{r.StatusCode, r.Header, b}, nil
}

// do sends a request as who ("admin", "enroll", "registry", "stranger") with an optional JSON body.
func (h *harness) do(who, method, path string, body any) resp {
	h.t.Helper()
	var rd io.Reader
	switch v := body.(type) {
	case nil:
	case string:
		rd = strings.NewReader(v)
	default:
		b, _ := json.Marshal(v)
		rd = bytes.NewReader(b)
	}
	r, err := h.raw(who, method, path, rd, nil)
	if err != nil {
		h.t.Fatalf("%s %s: %v", method, path, err)
	}
	return r
}

const v1 = "/internal/v1"

func (h *harness) must(who, method, path string, body any, want int) resp {
	h.t.Helper()
	r := h.do(who, method, path, body)
	if r.Status != want {
		h.t.Fatalf("%s %s as %s: status %d, want %d: %s", method, path, who, r.Status, want, r.Body)
	}
	return r
}

type M = map[string]any

func (h *harness) seedTenant(id string) {
	h.t.Helper()
	h.must("admin", "POST", v1+"/tenants", M{"id": id, "name": strings.ToUpper(id)}, 201)
}

func (h *harness) auditActions() []string {
	h.t.Helper()
	rows, err := store.ListAudit(ctx, h.db.Pool, time.Unix(0, 0), 1000)
	if err != nil {
		h.t.Fatal(err)
	}
	var out []string
	for _, r := range rows {
		out = append(out, r.Action)
	}
	return out
}

func (h *harness) lastAudit() store.AuditRow {
	h.t.Helper()
	rows, err := store.ListAudit(ctx, h.db.Pool, time.Unix(0, 0), 1000)
	if err != nil || len(rows) == 0 {
		h.t.Fatalf("no audit rows: %v", err)
	}
	return rows[len(rows)-1]
}

func jsonUnmarshal(b []byte, v any) error { return json.Unmarshal(b, v) }

func mustJSON(v any) []byte { b, _ := json.Marshal(v); return b }
