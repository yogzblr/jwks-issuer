//go:build e2e

package scenarios

import (
	"bytes"
	"context"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"encoding/pem"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"testing"
	"time"
)

const (
	lbURL    = "https://localhost:18443"
	svcURL   = "https://localhost:18444/internal/v1"
	opsURL   = "http://127.0.0.1:19090"
	proxyK8  = "http://127.0.0.1:18000"
	proxyAgt = "http://127.0.0.1:18010"

	agentImage  = "piko-compose/agent:dev"
	alpineImage = "alpine:3.22"
	selector    = "piko-jwt" // the Piko tenant selector (K-1, K-4), never the customer tenant

	tokenLifetime = 20 * time.Second // TOKEN_TTL of the compose stack
	// lifetimeMargin is what "within one token lifetime" adds: 1 s token deadline skew, the ~1 s until Piko drops the
	// session at exp, and scheduling slack.
	lifetimeMargin = 5 * time.Second
)

// seedEndpoints is the registry content written by test/e2e/seed; tests that change a row restore it.
var seedEndpoints = map[string][]string{
	"agent-a": {"orders-api", "ledger"}, "agent-b": {"orders-api", "billing-api"}, "agent-c": {"shop-api"},
	"agent-d": {"orders-api"}, "agent-e": {"billing-api"},
}

// ---- scenario bookkeeping

// scenario is one test. t is the test or the sub-step now running; root owns everything that must live until the
// scenario ends (cleanups and temporary directories).
type scenario struct {
	root *testing.T
	t    *testing.T
	id   string
	sfx  string
	res  *Result
}

func newScenario(t *testing.T, id string) *scenario {
	t.Helper()
	b := make([]byte, 3)
	_, _ = rand.Read(b)
	s := &scenario{root: t, t: t, id: id, sfx: strings.ToLower(strings.ReplaceAll(id, "-", "")) + "-" + hex.EncodeToString(b), res: results.Row(id)}
	t.Cleanup(func() {
		switch {
		case t.Failed():
			s.res.Result = "FAIL"
		case t.Skipped():
			s.res.Result = "SKIP"
		default:
			s.res.Result = "PASS"
		}
	})
	return s
}

// step runs a named sub-step and stops the scenario if it fails.
func (s *scenario) step(name string, fn func(t *testing.T)) {
	s.t.Helper()
	outer := s.t
	ok := outer.Run(name, func(t *testing.T) {
		s.t = t
		defer func() { s.t = outer }()
		fn(t)
	})
	if !ok {
		outer.FailNow()
	}
}

func eventually(t *testing.T, timeout time.Duration, what string, fn func() bool) time.Duration {
	t.Helper()
	start := time.Now()
	for {
		if fn() {
			return time.Since(start)
		}
		if time.Since(start) > timeout {
			t.Fatalf("timed out after %s waiting for %s", timeout, what)
		}
		time.Sleep(500 * time.Millisecond)
	}
}

func secs(d time.Duration) string { return fmt.Sprintf("%.1fs", d.Seconds()) }

// ---- certificates

type agentCert struct {
	Name, Tenant, Serial string
	IssuerDN             string `json:"issuer_dn"`
}

func certInfo(t *testing.T, name string) agentCert {
	t.Helper()
	b, err := os.ReadFile(filepath.Join(certDir, "agents.json"))
	if err != nil {
		t.Fatal(err)
	}
	var all []agentCert
	if err := json.Unmarshal(b, &all); err != nil {
		t.Fatal(err)
	}
	for _, a := range all {
		if a.Name == name {
			return a
		}
	}
	t.Fatalf("no certificate %s", name)
	return agentCert{}
}

func parseCert(t *testing.T, name string) *x509.Certificate {
	t.Helper()
	b, err := os.ReadFile(filepath.Join(certDir, name+".pem"))
	if err != nil {
		t.Fatal(err)
	}
	blk, _ := pem.Decode(b)
	c, err := x509.ParseCertificate(blk.Bytes)
	if err != nil {
		t.Fatal(err)
	}
	return c
}

// registryKey is the certificate's identity as the issuer stores it.
func registryKey(t *testing.T, name string) (issuerID, serial string) {
	c := parseCert(t, name)
	return hex.EncodeToString(c.AuthorityKeyId), hex.EncodeToString(c.SerialNumber.Bytes())
}

func tlsClient(t *testing.T, ca, name string) *http.Client {
	t.Helper()
	pool := x509.NewCertPool()
	b, err := os.ReadFile(filepath.Join(certDir, ca))
	if err != nil || !pool.AppendCertsFromPEM(b) {
		t.Fatalf("CA %s: %v", ca, err)
	}
	cfg := &tls.Config{RootCAs: pool, MinVersion: tls.VersionTLS12}
	if name != "" {
		pair, err := tls.LoadX509KeyPair(filepath.Join(certDir, name+".pem"), filepath.Join(certDir, name+".key"))
		if err != nil {
			t.Fatal(err)
		}
		// Present the certificate whatever CAs the server lists, so a wrong-CA certificate really reaches it.
		cfg.GetClientCertificate = func(*tls.CertificateRequestInfo) (*tls.Certificate, error) { return &pair, nil }
	}
	return &http.Client{
		Timeout:       15 * time.Second,
		Transport:     &http.Transport{TLSClientConfig: cfg, DisableKeepAlives: true},
		CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse },
	}
}

// ---- HTTP

type reply struct {
	Status int
	Type   string
	Body   string
	JSON   map[string]any
}

func (r reply) str(k string) string { v, _ := r.JSON[k].(string); return v }

func send(c *http.Client, method, url string, hdr map[string]string, body string) (reply, error) {
	req, err := http.NewRequestWithContext(context.Background(), method, url, strings.NewReader(body))
	if err != nil {
		return reply{}, err
	}
	for k, v := range hdr {
		req.Header.Set(k, v)
	}
	resp, err := c.Do(req)
	if err != nil {
		return reply{}, err
	}
	defer resp.Body.Close()
	r := reply{Status: resp.StatusCode, Type: resp.Header.Get("Content-Type")}
	if resp.StatusCode != http.StatusSwitchingProtocols {
		b, _ := io.ReadAll(io.LimitReader(resp.Body, 1<<22))
		r.Body = string(b)
		_ = json.Unmarshal(b, &r.JSON)
		for k, kind := range map[string]string{"access_token": "JWT", "credential": "credential", "token": "enrollment key"} {
			if v := r.str(k); v != "" {
				secrets.Add(kind, v)
			}
		}
	}
	return r, nil
}

// lb posts to a path on the load balancer with the named client certificate ("" for none).
func lb(t *testing.T, cert, path, bearer, body string, extra map[string]string) reply {
	t.Helper()
	r, err := lbTry(t, cert, path, bearer, body, extra)
	if err != nil {
		t.Fatalf("POST %s as %q: %v", path, cert, err)
	}
	return r
}

func lbTry(t *testing.T, cert, path, bearer, body string, extra map[string]string) (reply, error) {
	t.Helper()
	h := map[string]string{}
	for k, v := range extra {
		h[k] = v
	}
	if bearer != "" {
		h["Authorization"] = "Bearer " + bearer
	}
	return send(tlsClient(t, "piko-test-ca.pem", cert), http.MethodPost, lbURL+path, h, body)
}

func tokenCall(t *testing.T, cert, cluster, cred string, extra map[string]string) reply {
	t.Helper()
	return lb(t, cert, "/proxy/"+cluster+"/v1/token", cred, "", extra)
}

func enrollCall(t *testing.T, cert, cluster, key, uuid string) reply {
	t.Helper()
	return lb(t, cert, "/proxy/"+cluster+"/v1/enroll", key, `{"agent_uuid":"`+uuid+`"}`, nil)
}

// upgrade asks for a Piko upstream websocket through the LB, NGINX and Piko, as the agent does, and closes it at once.
// 101 means NGINX let it through and Piko accepted the token for that endpoint.
func upgrade(t *testing.T, cert, cluster, endpoint, jwt string) reply {
	t.Helper()
	k := make([]byte, 16)
	_, _ = rand.Read(k)
	c := tlsClient(t, "piko-test-ca.pem", cert)
	c.Timeout = 8 * time.Second
	r, err := send(c, http.MethodGet, lbURL+"/proxy/"+cluster+"/piko/v1/upstream/"+endpoint, map[string]string{
		"Connection": "Upgrade", "Upgrade": "websocket", "Sec-WebSocket-Version": "13",
		"Sec-WebSocket-Key": base64.StdEncoding.EncodeToString(k),
		"Authorization":     "Bearer " + jwt, "X-Piko-Tenant-Id": selector,
	}, "")
	if err != nil {
		t.Fatalf("upgrade %s/%s: %v", cluster, endpoint, err)
	}
	return r
}

// proxyGet calls an endpoint through a Piko proxy port.
func proxyGet(ctx context.Context, base, endpoint, path string) (int, string, error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, base+path, nil)
	if err != nil {
		return 0, "", err
	}
	req.Header.Set("x-piko-endpoint", endpoint)
	resp, err := proxyClient.Do(req)
	if err != nil {
		return 0, "", err
	}
	defer resp.Body.Close()
	b, _ := io.ReadAll(io.LimitReader(resp.Body, 1<<16))
	return resp.StatusCode, string(b), nil
}

var proxyClient = &http.Client{Timeout: 2 * time.Second}

func proxyStatus(endpoint string) int {
	s, _, _ := proxyGet(context.Background(), proxyK8, endpoint, "/probe")
	return s
}

// steadyLoad sends 10 requests per second to an endpoint from one client.
func steadyLoad(t *testing.T, endpoint string) *Load {
	l := StartLoad(100*time.Millisecond, func(ctx context.Context) (int, string) {
		s, b, err := proxyGet(ctx, proxyK8, endpoint, "/load")
		if err != nil {
			return 0, ""
		}
		return s, b
	})
	t.Cleanup(func() { l.Stop() })
	return l
}

// ---- service API

func svc(t *testing.T, who, method, path string, body any) reply {
	t.Helper()
	var b []byte
	if body != nil {
		b, _ = json.Marshal(body)
	}
	r, err := send(tlsClient(t, "piko-service-ca.pem", who), method, svcURL+path, map[string]string{"Content-Type": "application/json"}, string(b))
	if err != nil {
		t.Fatalf("service %s %s: %v", method, path, err)
	}
	return r
}

func must(t *testing.T, r reply, status int, what string) reply {
	t.Helper()
	if r.Status != status {
		t.Fatalf("%s: status %d, want %d (error=%q)", what, r.Status, status, r.str("error"))
	}
	return r
}

type enrollKey struct{ ID, Token string }

// newKey creates an enrollment key with the enroll-admin client and revokes it at the end.
func (s *scenario) newKey(opts map[string]any) enrollKey {
	s.t.Helper()
	body := map[string]any{"tenant_id": "payments", "cluster": "k8"}
	for k, v := range opts {
		body[k] = v
	}
	r := must(s.t, svc(s.t, "svc-enroll", "POST", "/enrollment-tokens", body), 201, "create enrollment key")
	k := enrollKey{ID: r.str("id"), Token: r.str("token")}
	if k.ID == "" || !strings.HasPrefix(k.Token, "pke_") {
		s.t.Fatal("enrollment key response lacks id or token")
	}
	t := s.root
	restore(t, func() { svc(t, "svc-enroll", "DELETE", "/enrollment-tokens/"+k.ID, nil) })
	return k
}

func keyUses(t *testing.T, id string) (used int, status string) {
	t.Helper()
	r := must(t, svc(t, "svc-enroll", "GET", "/enrollment-tokens/"+id, nil), 200, "read key")
	n, _ := r.JSON["used_count"].(float64)
	return int(n), r.str("status")
}

type agentRow struct {
	ID            string   `json:"id"`
	TenantID      string   `json:"tenant_id"`
	Status        string   `json:"status"`
	Kind          string   `json:"agent_kind"`
	Serial        string   `json:"cert_serial"`
	HasCredential bool     `json:"has_credential"`
	Endpoints     []string `json:"endpoints"`
}

func agentsOf(t *testing.T, cert string) []agentRow {
	t.Helper()
	_, serial := registryKey(t, cert)
	r := must(t, svc(t, "svc-admin", "GET", "/agents", nil), 200, "list agents")
	var d struct{ Agents []agentRow }
	_ = json.Unmarshal([]byte(r.Body), &d)
	var out []agentRow
	for _, a := range d.Agents {
		if a.Serial == serial {
			out = append(out, a)
		}
	}
	return out
}

func resetAgents(t *testing.T, cert string) {
	t.Helper()
	for _, a := range agentsOf(t, cert) {
		must(t, svc(t, "svc-admin", "POST", "/agents/"+a.ID+"/reset-enrollment", nil), 200, "reset-enrollment")
	}
}

// claimCert makes the certificate free to enroll now and again after the test.
func (s *scenario) claimCert(certs ...string) {
	s.t.Helper()
	t := s.root
	for _, c := range certs {
		resetAgents(s.t, c)
		restore(t, func() { resetAgents(t, c) })
	}
}

// newEndpoint creates a shared endpoint of its own for the scenario; it is revoked at the end.
func (s *scenario) newEndpoint(name, tenant, cluster string) string {
	s.t.Helper()
	id := name + "-" + s.sfx
	t := s.root
	must(s.t, svc(s.t, "svc-admin", "POST", "/endpoints", map[string]any{"id": id, "tenant_id": tenant, "cluster": cluster, "shared": true}), 201, "create endpoint")
	restore(t, func() { svc(t, "svc-admin", "PATCH", "/endpoints/"+id, map[string]any{"status": "revoked"}) })
	return id
}

func patchRegistry(t *testing.T, cert string, body map[string]any) reply {
	t.Helper()
	i, n := registryKey(t, cert)
	return svc(t, "svc-registry", "PATCH", "/client-certs/"+url.PathEscape(i)+"/"+n, body)
}

// setRegistry changes the certificate's registry row and restores the seeded row at the end.
func (s *scenario) setRegistry(cert string, body map[string]any) {
	s.t.Helper()
	t := s.root
	info := certInfo(s.t, cert)
	restore(t, func() {
		must(t, patchRegistry(t, cert, map[string]any{"status": "active", "tenant_id": info.Tenant, "endpoints": seedEndpoints[cert]}), 200, "restore registry row "+cert)
	})
	must(s.t, patchRegistry(s.t, cert, body), 200, "change registry row "+cert)
}

// ---- audit and metrics

func psql(t *testing.T, sql string) string {
	t.Helper()
	out, err := dc.Run("exec", "-T", "postgres", "psql", "-U", "postgres", "-d", "piko_issuer", "-tA", "-v", "ON_ERROR_STOP=1", "-c", sql)
	if err != nil {
		t.Fatal(err)
	}
	return strings.TrimSpace(out)
}

type auditRow struct {
	Action   string         `json:"action"`
	Result   string         `json:"result"`
	Reason   string         `json:"reason_code"`
	Tenant   string         `json:"tenant_id"`
	Agent    string         `json:"agent_id"`
	SourceIP string         `json:"source_ip"`
	Details  map[string]any `json:"details"`
}

func (a auditRow) detail(k string) string { v, _ := a.Details[k].(string); return v }

func auditMark(t *testing.T) int64 {
	t.Helper()
	n, _ := strconv.ParseInt(psql(t, "SELECT coalesce(max(id),0) FROM audit"), 10, 64)
	return n
}

func auditSince(t *testing.T, mark int64) []auditRow {
	t.Helper()
	out := psql(t, fmt.Sprintf("SELECT coalesce(json_agg(a ORDER BY a.id),'[]') FROM audit a WHERE id > %d", mark))
	var rows []auditRow
	if err := json.Unmarshal([]byte(out), &rows); err != nil {
		t.Fatal(err)
	}
	return rows
}

func findAudit(rows []auditRow, f func(auditRow) bool) (auditRow, bool) {
	i := slices.IndexFunc(rows, f)
	if i < 0 {
		return auditRow{}, false
	}
	return rows[i], true
}

func countAudit(rows []auditRow, action, result string) int {
	n := 0
	for _, r := range rows {
		if r.Action == action && r.Result == result {
			n++
		}
	}
	return n
}

// metric sums a Prometheus metric over its label sets.
func metric(url, name string) (float64, error) {
	r, err := proxyClient.Get(url + "/metrics")
	if err != nil {
		return 0, err
	}
	defer r.Body.Close()
	b, _ := io.ReadAll(r.Body)
	sum, found := 0.0, false
	for _, line := range bytes.Split(b, []byte("\n")) {
		l := string(line)
		if strings.HasPrefix(l, name+" ") || strings.HasPrefix(l, name+"{") {
			f := strings.Fields(l)
			v, err := strconv.ParseFloat(f[len(f)-1], 64)
			if err == nil {
				sum, found = sum+v, true
			}
		}
	}
	if !found {
		return 0, fmt.Errorf("metric %s not found", name)
	}
	return sum, nil
}

func jwks(t *testing.T) []JWK {
	t.Helper()
	return jwksFrom(t, "piko-k8", "http://issuer:8081")
}

func jwksRaw(t *testing.T, from, base string) string {
	t.Helper()
	out, err := dc.Run("exec", "-T", from, "wget", "-qO-", base+"/.well-known/jwks.json")
	if err != nil {
		t.Fatal(err)
	}
	return out
}

func jwksFrom(t *testing.T, from, base string) []JWK {
	t.Helper()
	k, err := ParseJWKS([]byte(jwksRaw(t, from, base)))
	if err != nil {
		t.Fatal(err)
	}
	return k
}

// issuerReady reports whether the issuer's ops port says ready.
func issuerReady() bool {
	r, err := proxyClient.Get(opsURL + "/readyz")
	if err != nil {
		return false
	}
	r.Body.Close()
	return r.StatusCode == 200
}

// ---- OCSP stub

func ocspCtl(t *testing.T, method, cert string) {
	t.Helper()
	info := certInfo(t, cert)
	path := "/v1/revocations/" + url.PathEscape(info.IssuerDN) + "/" + info.Serial
	if _, err := dc.Run("exec", "-T", "ocsp-stub", "/usr/local/bin/prog", "ctl", method, path); err != nil {
		t.Fatal(err)
	}
}

// revoke revokes a certificate at the OCSP stub; it is un-revoked at the end.
func (s *scenario) revoke(cert string) {
	s.t.Helper()
	t := s.root
	restore(t, func() { ocspCtl(t, "DELETE", cert) })
	ocspCtl(s.t, "PUT", cert)
}

func loadStackSecrets() {
	b, err := os.ReadFile(filepath.Join(composeDir, ".generated", "secrets.env"))
	if err == nil {
		for _, l := range strings.Split(string(b), "\n") {
			if k, v, ok := strings.Cut(l, "="); ok {
				secrets.Add("PostgreSQL password ("+k+")", v)
			}
		}
	}
	for vol, files := range map[string][]string{"openbao-tokens": {"issuer.token", "rotate.token"}, "openbao-admin": {"root.token", "unseal.key"}} {
		for _, f := range files {
			out, err := Docker("run", "--rm", "-v", Project+"_"+vol+":/v:ro", alpineImage, "cat", "/v/"+f)
			if err == nil {
				secrets.Add("OpenBao "+f, strings.TrimSpace(out))
			}
		}
	}
}
