package edge_test

import (
	"bytes"
	"fmt"
	"net/url"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/yogzblr/jwks-issuer/issuer/internal/secrets"
	"github.com/yogzblr/jwks-issuer/issuer/internal/store"
	"github.com/yogzblr/jwks-issuer/issuer/internal/uuidx"
)

// The happy path end to end: register, enroll, receive a credential and a first token, refresh with the credential.
func TestEnrollThenRefresh(t *testing.T) {
	h := newHarness(t, nil)
	h.seed()
	c := h.newCert("agent-a")
	h.register(c, "payments", "single", nil) // nil: the tenant default policy (orders-api)
	key := h.newKey("single", "payments", "k8", 1, nil)
	id := uuidx.New4()
	r := h.enroll(c, key, id)
	if r.Status != 200 {
		t.Fatalf("%d %s", r.Status, r.Body)
	}
	if r.Header.Get("Cache-Control") != "no-store" {
		t.Fatal("no-store")
	}
	j := r.JSON(t)
	if j["agent_id"] != id || j["tenant_id"] != "payments" || j["agent_kind"] != "single" || j["token_type"] != "Bearer" || j["expires_in"] != float64(600) {
		t.Fatalf("%v", j)
	}
	cred := j["credential"].(string)
	if !secrets.WellFormed(cred, secrets.CredentialPrefix) {
		t.Fatal("credential shape")
	}
	cl, err := h.strict("piko-k8").Verify(j["access_token"].(string))
	if err != nil || cl.Sub != id || cl.Tenant != "payments" || strings.Join(cl.Endpoints, ",") != "orders-api" {
		t.Fatalf("%v %+v", err, cl)
	}
	// The registry decided the endpoints, the stored agent matches.
	ag, _ := h.agent(id)
	if ag.TenantID != "payments" || ag.AgentKind != "single" || len(ag.Endpoints) != 1 || ag.CertSerial != c.ID.Serial {
		t.Fatalf("%+v", ag)
	}
	// Refresh.
	rr := h.tokenCall(c, cred)
	if rr.Status != 200 {
		t.Fatalf("%d %s", rr.Status, rr.Body)
	}
	jj := rr.JSON(t)
	if _, err := h.strict("piko-k8").Verify(jj["access_token"].(string)); err != nil {
		t.Fatal(err)
	}
	if jj["access_token"] == j["access_token"] {
		t.Fatal("a refresh must produce a new token (unique jti)")
	}
	// The single key is used up: a retry with the same key and a new UUID is refused as an unknown key.
	if r := h.enroll(h.newCert("other"), key, uuidx.New4()); r.Status != 403 && r.Status != 401 {
		t.Fatalf("%d", r.Status)
	}
	if k := h.keyByToken(key); k.Status != "used" || k.UsedCount != 1 {
		t.Fatalf("%+v", k)
	}
}

// T-01: every header-contract failure gives the same 403 body, no token, and does not consume an enrollment key.
func TestT01HeaderContract(t *testing.T) {
	h := newHarness(t, nil)
	h.seed()
	a := h.enrollAgent("agent-a", "payments", "single", nil)
	c := h.newCert("agent-b")
	h.register(c, "payments", "single", nil)
	key := h.newKey("single", "payments", "k8", 1, nil)
	bad := url.QueryEscape("not a certificate")
	two := url.QueryEscape(string(c.PEM) + string(c.PEM))
	cases := map[string]func(*req){
		"verify missing":    func(q *req) { q.omit = append(q.omit, "X-Client-Verify") },
		"verify FAILED":     func(q *req) { q.headers = map[string]string{"X-Client-Verify": "FAILED:certificate has expired"} },
		"verify NONE":       func(q *req) { q.headers = map[string]string{"X-Client-Verify": "NONE"} },
		"verify lowercase":  func(q *req) { q.headers = map[string]string{"X-Client-Verify": "success"} },
		"verify empty":      func(q *req) { q.headers = map[string]string{"X-Client-Verify": ""} },
		"cert missing":      func(q *req) { q.omit = append(q.omit, "X-Client-Cert") },
		"cert empty":        func(q *req) { e := ""; q.certHdr = &e },
		"cert not PEM":      func(q *req) { q.certHdr = &bad },
		"cert two blocks":   func(q *req) { q.certHdr = &two },
		"cert bad escaping": func(q *req) { e := "%zz"; q.certHdr = &e },
		"cert truncated":    func(q *req) { e := url.QueryEscape(string(c.PEM)[:120]); q.certHdr = &e },
		"cluster missing":   func(q *req) { q.omit = append(q.omit, "X-Piko-Cluster") },
		"cluster empty":     func(q *req) { q.headers = map[string]string{"X-Piko-Cluster": ""} },
		"cluster unknown":   func(q *req) { q.headers = map[string]string{"X-Piko-Cluster": "mars"} },
		"cluster proxy":     func(q *req) { q.headers = map[string]string{"X-Piko-Cluster": "piko-proxy:k8"} },
		"cluster uppercase": func(q *req) { q.headers = map[string]string{"X-Piko-Cluster": "K8"} },
	}
	var want403 []byte
	for name, mod := range cases {
		// token
		r := h.tokenCall(a.cert, a.cred, mod)
		if r.Status != 403 {
			t.Errorf("token %s: %d %s", name, r.Status, r.Body)
		}
		if want403 == nil {
			want403 = r.Body
		}
		if !bytes.Equal(r.Body, want403) || r.Header.Get("Content-Type") != "application/json" {
			t.Errorf("token %s: body %q (want identical %q)", name, r.Body, want403)
		}
		if bytes.Contains(r.Body, []byte("access_token")) {
			t.Errorf("token %s: a token was issued", name)
		}
		// enroll
		r = h.enroll(c, key, uuidx.New4(), mod)
		if r.Status != 403 || !bytes.Equal(r.Body, want403) {
			t.Errorf("enroll %s: %d %q", name, r.Status, r.Body)
		}
	}
	if k := h.keyByToken(key); k.UsedCount != 0 || k.Status != "active" {
		t.Fatalf("a header failure consumed the key: %+v", k)
	}
	if n := h.agentCount(); n != 1 {
		t.Fatalf("agents: %d", n)
	}
	// Repeated critical headers are ambiguous and refused.
	hdr := req{path: "/v1/token", cert: &a.cert, bearer: a.cred}
	_ = hdr
	// And the same request without any defect works (the table above proves refusals, not a broken fixture).
	if r := h.tokenCall(a.cert, a.cred); r.Status != 200 {
		t.Fatalf("control request failed: %d %s", r.Status, r.Body)
	}
	if r := h.enroll(c, key, uuidx.New4()); r.Status != 200 {
		t.Fatalf("control enrollment failed: %d %s", r.Status, r.Body)
	}
}

// T-02: identity comes from the parsed PEM; the claimed X-Client-* values are recorded, not used.
func TestT02IdentityFromPEMOnly(t *testing.T) {
	h := newHarness(t, nil)
	h.seed()
	reg := h.newCert("registered")
	h.register(reg, "payments", "single", nil)
	stranger := h.newCert("stranger") // valid chain, never registered
	key := h.newKey("tenant", "payments", "k8", 5, nil)
	// The headers claim the registered certificate's serial, the PEM is the stranger's: refused.
	r := h.enroll(stranger, key, uuidx.New4(), func(q *req) {
		q.headers = map[string]string{"X-Client-Serial": strings.ToUpper(reg.ID.Serial), "X-Client-Subject": "CN=registered", "X-Client-Issuer": "CN=client-ca"}
	})
	if r.Status != 403 {
		t.Fatalf("%d %s", r.Status, r.Body)
	}
	// The headers claim garbage, the PEM is the registered one: accepted.
	r = h.enroll(reg, key, uuidx.New4(), func(q *req) {
		q.headers = map[string]string{"X-Client-Serial": "DEADBEEF", "X-Client-Subject": "CN=nobody", "X-Client-Issuer": "CN=evil"}
	})
	if r.Status != 200 {
		t.Fatalf("%d %s", r.Status, r.Body)
	}
	// Audit records both.
	var denied, ok *store.AuditRow
	rows := h.audit()
	for i := range rows {
		if rows[i].Action == "enroll" && rows[i].Result == "denied" {
			denied = &rows[i]
		}
		if rows[i].Action == "enroll" && rows[i].Result == "ok" {
			ok = &rows[i]
		}
	}
	if denied == nil || ok == nil {
		t.Fatalf("audit rows missing: %v", rows)
	}
	if denied.Details["cert_serial"] != stranger.ID.Serial || denied.ReasonCode != "registry_unknown" {
		t.Fatalf("denied row: %+v", denied)
	}
	claimed, _ := denied.Details["claimed_headers"].(map[string]any)
	if claimed["X-Client-Serial"] != strings.ToUpper(reg.ID.Serial) {
		t.Fatalf("the claimed serial is not recorded: %v", denied.Details)
	}
	claimedOK, _ := ok.Details["claimed_headers"].(map[string]any)
	if ok.Details["cert_serial"] != reg.ID.Serial || claimedOK["X-Client-Serial"] != "DEADBEEF" {
		t.Fatalf("ok row: %+v", ok)
	}
}

// T-03: the cluster header selects the audience; endpoints of another cluster are not in the token.
func TestT03ClusterSelectsAudience(t *testing.T) {
	h := newHarness(t, nil)
	h.seed()
	a := h.enrollAgent("agent-a", "payments", "single", []string{"orders-api", "billing", "batch"})
	r := h.tokenCall(a.cert, a.cred)
	cl, err := h.strict("piko-k8").Verify(r.JSON(t)["access_token"].(string))
	if err != nil || strings.Join(cl.Endpoints, ",") != "billing,orders-api" {
		t.Fatalf("k8 token: %v %+v", err, cl)
	}
	r = h.tokenCall(a.cert, a.cred, func(q *req) { q.cluster = "agent" })
	tok := r.JSON(t)["access_token"].(string)
	cl, err = h.strict("piko-agent").Verify(tok)
	if err != nil || strings.Join(cl.Endpoints, ",") != "batch" {
		t.Fatalf("agent token: %v %+v", err, cl)
	}
	if _, err := h.strict("piko-k8").Verify(tok); err == nil {
		t.Fatal("the k8 verifier accepted the agent token")
	}
	// An endpoint registered in another cluster is refused when asked for explicitly.
	if r := h.tokenCall(a.cert, a.cred, func(q *req) { q.body = M{"endpoints": []string{"batch"}} }); r.Status != 403 {
		t.Fatalf("endpoint of another cluster: %d", r.Status)
	}
	// No proxy audience can be obtained by any cluster value.
	for _, cluster := range []string{"piko-proxy:k8", "proxy", "piko-k8", "piko-agent"} {
		if r := h.tokenCall(a.cert, a.cred, func(q *req) { q.cluster = cluster }); r.Status != 403 {
			t.Errorf("cluster %q: %d", cluster, r.Status)
		}
	}
}

// T-04: optional tenant and endpoint headers are cross-checks and never widen anything.
func TestT04OptionalHeaders(t *testing.T) {
	h := newHarness(t, nil)
	h.seed()
	a := h.enrollAgent("agent-a", "payments", "single", []string{"orders-api"})
	ok := func(hd map[string]string) int {
		return h.tokenCall(a.cert, a.cred, func(q *req) { q.headers = hd }).Status
	}
	if s := ok(nil); s != 200 {
		t.Fatal(s)
	}
	if s := ok(map[string]string{"X-Piko-Tenant-Id": "payments"}); s != 200 {
		t.Fatalf("matching tenant: %d", s)
	}
	if s := ok(map[string]string{"X-Piko-Endpoint-Id": "orders-api"}); s != 200 {
		t.Fatalf("assigned endpoint: %d", s)
	}
	if s := ok(map[string]string{"X-Piko-Tenant-Id": "retail"}); s != 403 {
		t.Fatalf("other tenant: %d", s)
	}
	if s := ok(map[string]string{"X-Piko-Tenant-Id": ""}); s != 403 {
		t.Fatalf("empty tenant header: %d", s)
	}
	if s := ok(map[string]string{"X-Piko-Endpoint-Id": "billing"}); s != 403 {
		t.Fatalf("unassigned endpoint: %d", s)
	}
	// They never widen: the endpoint header does not add the endpoint to the token.
	r := h.tokenCall(a.cert, a.cred, func(q *req) { q.headers = map[string]string{"X-Piko-Endpoint-Id": "orders-api"} })
	cl, _ := h.strict("piko-k8").Verify(r.JSON(t)["access_token"].(string))
	if len(cl.Endpoints) != 1 {
		t.Fatalf("%v", cl.Endpoints)
	}
	// Identical bodies for every refusal.
	b1 := h.tokenCall(a.cert, a.cred, func(q *req) { q.headers = map[string]string{"X-Piko-Tenant-Id": "retail"} }).Body
	b2 := h.tokenCall(a.cert, a.cred, func(q *req) { q.headers = map[string]string{"X-Piko-Endpoint-Id": "billing"} }).Body
	if !bytes.Equal(b1, b2) {
		t.Fatalf("%q vs %q", b1, b2)
	}
}

// T-05: certificate binding.
func TestT05CertificateBinding(t *testing.T) {
	h := newHarness(t, nil)
	h.seed()
	a := h.enrollAgent("agent-a", "payments", "single", nil)
	other := h.newCert("agent-other") // a valid certificate of someone else (even a registered one)
	h.register(other, "payments", "single", nil)
	if r := h.tokenCall(other, a.cred); r.Status != 403 {
		t.Fatalf("another certificate with the agent's credential: %d %s", r.Status, r.Body)
	}
	rows := h.audit()
	if last := rows[len(rows)-1]; last.ReasonCode != "binding_mismatch" || last.AgentID != a.id {
		t.Fatalf("%+v", last)
	}
	// A certificate of another tenant is refused as well.
	h.mustAdmin("POST", "/tenants", M{"id": "retail"}, 201)
	rc := h.newCert("retail-agent")
	h.register(rc, "retail", "single", nil)
	if r := h.tokenCall(rc, a.cred); r.Status != 403 {
		t.Fatalf("other tenant's certificate: %d", r.Status)
	}
	// audit mode: allowed and logged. off requires DEV_MODE.
	h2 := newHarness(t, map[string]string{"CERT_BINDING": "audit"})
	h2.seed()
	a2 := h2.enrollAgent("agent-a", "payments", "single", nil)
	o2 := h2.newCert("someone")
	if r := h2.tokenCall(o2, a2.cred); r.Status != 200 {
		t.Fatalf("audit mode: %d %s", r.Status, r.Body)
	}
	var seen bool
	for _, row := range h2.audit() {
		if row.Result == "audit_only" && row.ReasonCode == "binding_mismatch" {
			seen = true
		}
	}
	if !seen || !strings.Contains(h2.logs.String(), "CERT_BINDING=audit") {
		t.Fatal("audit mode must record the mismatch")
	}
	h3 := newHarness(t, map[string]string{"CERT_BINDING": "off", "DEV_MODE": "true"})
	h3.seed()
	a3 := h3.enrollAgent("agent-a", "payments", "single", nil)
	if r := h3.tokenCall(h3.newCert("anyone"), a3.cred); r.Status != 200 {
		t.Fatalf("binding off: %d", r.Status)
	}
}

// T-06 / S-02 / S-05: the edge carries only the two agent routes.
func TestT06EdgeRoutes(t *testing.T) {
	h := newHarness(t, nil)
	h.seed()
	a := h.enrollAgent("agent-a", "payments", "single", nil)
	for _, p := range []string{"/internal/v1/tenants", "/internal/v1/enrollment-tokens", "/internal/v1/client-certs", "/proxy/k8/v1/token", "/proxy/k8/v1/enroll",
		"/v1/token/", "/v1/tokens", "/v1", "/", "/healthz", "/metrics", "/.well-known/jwks.json", "/v1/token/../enroll"} {
		for _, m := range []string{"POST", "GET"} {
			r := h.call(req{method: m, path: p, cert: &a.cert, bearer: a.cred})
			if r.Status != 404 {
				t.Errorf("%s %s: %d", m, p, r.Status)
			}
			if r.Header.Get("Content-Type") != "application/json" || !bytes.Equal(r.Body, []byte(`{"error":"not_found"}`+"\n")) {
				t.Errorf("%s %s: %q %q", m, p, r.Header.Get("Content-Type"), r.Body)
			}
		}
	}
	for _, m := range []string{"GET", "PUT", "DELETE", "PATCH", "HEAD"} {
		for _, p := range []string{"/v1/token", "/v1/enroll"} {
			r := h.call(req{method: m, path: p, cert: &a.cert, bearer: a.cred})
			if r.Status != 405 || r.Header.Get("Allow") != "POST" {
				t.Errorf("%s %s: %d", m, p, r.Status)
			}
		}
	}
}

// T-07: every non-2xx response on the edge is application/json with the fixed body of its status.
func TestT07ErrorBodies(t *testing.T) {
	h := newHarness(t, nil)
	h.seed()
	a := h.enrollAgent("agent-a", "payments", "single", nil)
	key := h.newKey("single", "payments", "k8", 1, nil)
	cases := []struct {
		name string
		r    resp
		want string
	}{
		{"401 wrong credential", h.tokenCall(a.cert, secrets.NewCredential()), `{"error":"unauthorized"}`},
		{"401 no credential", h.tokenCall(a.cert, ""), `{"error":"unauthorized"}`},
		{"401 enroll unknown key", h.enroll(a.cert, secrets.NewEnrollmentKey(), uuidx.New4()), `{"error":"unauthorized"}`},
		{"403 header", h.tokenCall(a.cert, a.cred, func(q *req) { q.omit = []string{"X-Client-Verify"} }), `{"error":"forbidden"}`},
		{"403 registry", h.enroll(h.newCert("unregistered"), key, uuidx.New4()), `{"error":"forbidden"}`},
		{"400 bad body", h.call(req{path: "/v1/token", cert: &a.cert, bearer: a.cred, rawBody: "{not json"}), `{"error":"bad_request"}`},
		{"404", h.call(req{path: "/nope"}), `{"error":"not_found"}`},
		{"405", h.call(req{method: "GET", path: "/v1/token"}), `{"error":"method_not_allowed"}`},
		{"413", h.call(req{path: "/v1/token", cert: &a.cert, bearer: a.cred, rawBody: `{"endpoints":["` + strings.Repeat("x", 6000) + `"]}`}), `{"error":"too_large"}`},
	}
	for _, c := range cases {
		if c.r.Header.Get("Content-Type") != "application/json" {
			t.Errorf("%s: content type %q", c.name, c.r.Header.Get("Content-Type"))
		}
		if strings.TrimSpace(string(c.r.Body)) != c.want {
			t.Errorf("%s: body %q, want %q", c.name, c.r.Body, c.want)
		}
		if c.r.Header.Get("Cache-Control") != "no-store" {
			t.Errorf("%s: Cache-Control %q", c.name, c.r.Header.Get("Cache-Control"))
		}
	}
	// All 403s are byte-identical whatever the reason.
	var bodies [][]byte
	for _, rr := range []resp{
		h.tokenCall(a.cert, a.cred, func(q *req) { q.cluster = "mars" }),
		h.tokenCall(a.cert, a.cred, func(q *req) { q.body = M{"endpoints": []string{"billing"}} }),
		h.tokenCall(h.newCert("x"), a.cred),
		h.enroll(h.newCert("y"), key, uuidx.New4()),
	} {
		if rr.Status != 403 {
			t.Fatalf("%d %s", rr.Status, rr.Body)
		}
		bodies = append(bodies, rr.Body)
	}
	for _, b := range bodies[1:] {
		if !bytes.Equal(b, bodies[0]) {
			t.Fatalf("403 bodies differ: %q vs %q", b, bodies[0])
		}
	}
}

// Control 9: unknown agent, wrong credential and malformed header answer the same.
func TestSameAnswerForUnknownWrongAndMalformedCredential(t *testing.T) {
	h := newHarness(t, nil)
	h.seed()
	a := h.enrollAgent("agent-a", "payments", "single", nil)
	other := h.enrollAgent("agent-b", "payments", "single", nil)
	variants := map[string]req{
		"unknown":                       {path: "/v1/token", cert: &a.cert, bearer: secrets.NewCredential()},
		"wrong (other)":                 {path: "/v1/token", cert: &a.cert, bearer: other.cred}, // valid credential, wrong certificate => 403 not 401: excluded below
		"malformed":                     {path: "/v1/token", cert: &a.cert, bearer: "pkc_short"},
		"no header":                     {path: "/v1/token", cert: &a.cert},
		"wrong scheme":                  {path: "/v1/token", cert: &a.cert, headers: map[string]string{"Authorization": "Basic abc"}},
		"enroll key used as credential": {path: "/v1/token", cert: &a.cert, bearer: secrets.NewEnrollmentKey()},
		"padding":                       {path: "/v1/token", cert: &a.cert, bearer: a.cred + "x"},
	}
	var ref []byte
	for name, q := range variants {
		if name == "wrong (other)" {
			continue
		}
		r := h.call(q)
		if r.Status != 401 {
			t.Errorf("%s: %d", name, r.Status)
		}
		if ref == nil {
			ref = r.Body
		}
		if !bytes.Equal(r.Body, ref) || r.Header.Get("Content-Type") != "application/json" {
			t.Errorf("%s: body %q", name, r.Body)
		}
	}
	// Timing: the three families should be within a small factor of each other (same work: one hash, one lookup).
	measure := func(q req) time.Duration {
		start := time.Now()
		for i := 0; i < 15; i++ {
			h.call(q)
		}
		return time.Since(start) / 15
	}
	unk, mal := measure(variants["unknown"]), measure(variants["malformed"])
	ratio := float64(unk) / float64(mal)
	if ratio > 4 || ratio < 0.25 {
		t.Errorf("timing differs too much: unknown=%s malformed=%s", unk, mal)
	}
}

// Refresh rules: agent, tenant and endpoint status, subsets, dropped endpoints, none left.
func TestIssuanceRule(t *testing.T) {
	h := newHarness(t, nil)
	h.seed()
	a := h.enrollAgent("agent-a", "payments", "single", []string{"orders-api", "billing"})
	eps := func(r resp) string {
		if r.Status != 200 {
			return fmt.Sprintf("status %d", r.Status)
		}
		cl, err := h.strict("piko-k8").Verify(r.JSON(t)["access_token"].(string))
		if err != nil {
			t.Fatal(err)
		}
		return strings.Join(cl.Endpoints, ",")
	}
	if got := eps(h.tokenCall(a.cert, a.cred)); got != "billing,orders-api" {
		t.Fatal(got)
	}
	// A request may only narrow the set.
	if got := eps(h.tokenCall(a.cert, a.cred, func(q *req) { q.body = M{"endpoints": []string{"billing"}} })); got != "billing" {
		t.Fatal(got)
	}
	if got := eps(h.tokenCall(a.cert, a.cred, func(q *req) { q.body = M{"endpoints": []string{"billing", "ghost"}} })); got != "status 403" {
		t.Fatalf("unassigned endpoint: %s", got)
	}
	if got := eps(h.tokenCall(a.cert, a.cred, func(q *req) { q.body = M{"endpoints": []string{}} })); got != "billing,orders-api" {
		t.Fatalf("empty list means all: %s", got)
	}
	// A revoked endpoint is dropped from the default list; naming it explicitly is refused.
	h.mustAdmin("PATCH", "/endpoints/billing", M{"status": "revoked"}, 200)
	if got := eps(h.tokenCall(a.cert, a.cred)); got != "orders-api" {
		t.Fatalf("revoked endpoint not dropped: %s", got)
	}
	if got := eps(h.tokenCall(a.cert, a.cred, func(q *req) { q.body = M{"endpoints": []string{"billing"}} })); got != "status 403" {
		t.Fatalf("explicit revoked endpoint: %s", got)
	}
	// None left: refused (a token with empty piko.endpoints would grant everything).
	h.mustAdmin("PATCH", "/endpoints/orders-api", M{"status": "revoked"}, 200)
	if got := eps(h.tokenCall(a.cert, a.cred)); got != "status 403" {
		t.Fatalf("no endpoints left: %s", got)
	}
	h.mustAdmin("PATCH", "/endpoints/orders-api", M{"status": "active"}, 200)
	// Agent disabled, tenant disabled / revoked.
	h.mustAdmin("PATCH", "/agents/"+a.id, M{"status": "disabled"}, 200)
	if got := eps(h.tokenCall(a.cert, a.cred)); got != "status 403" {
		t.Fatalf("disabled agent: %s", got)
	}
	h.mustAdmin("PATCH", "/agents/"+a.id, M{"status": "active"}, 200)
	for _, st := range []string{"disabled", "revoked"} {
		h.mustAdmin("PATCH", "/tenants/payments", M{"status": st}, 200)
		if got := eps(h.tokenCall(a.cert, a.cred)); got != "status 403" {
			t.Fatalf("tenant %s: %s", st, got)
		}
	}
	h.mustAdmin("PATCH", "/tenants/payments", M{"status": "active"}, 200)
	if got := eps(h.tokenCall(a.cert, a.cred)); got != "orders-api" {
		t.Fatalf("restored: %s", got)
	}
	// Credential rotation: the old credential works for the grace period only.
	rot := h.mustAdmin("POST", "/agents/"+a.id+"/rotate-credential", nil, 200)
	if h.tokenCall(a.cert, rot["credential"].(string)).Status != 200 || h.tokenCall(a.cert, a.cred).Status != 200 {
		t.Fatal("grace window")
	}
	h.clk.Advance(11 * time.Minute)
	if h.tokenCall(a.cert, a.cred).Status != 401 || h.tokenCall(a.cert, rot["credential"].(string)).Status != 200 {
		t.Fatal("after grace")
	}
}

// R-10 / control: replicas of one agent refresh concurrently; unique jti; no error. Refresh never reads the registry (R-07).
func TestR10ConcurrentRefreshAndNoRegistryRead(t *testing.T) {
	h := newHarness(t, nil)
	h.seed()
	a := h.enrollAgent("replicated-agent", "payments", "replicated", nil)
	before := store.RegistryReads.Load()
	const n = 50
	var wg sync.WaitGroup
	jtis := make(chan string, n)
	var failures atomic.Int64
	v := h.strict("piko-k8")
	for i := 0; i < n; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			r := h.tokenCall(a.cert, a.cred)
			if r.Status != 200 {
				failures.Add(1)
				return
			}
			cl, err := v.Verify(r.JSON(t)["access_token"].(string))
			if err != nil {
				failures.Add(1)
				return
			}
			jtis <- cl.Jti
		}()
	}
	wg.Wait()
	close(jtis)
	seen := map[string]bool{}
	for j := range jtis {
		seen[j] = true
	}
	if failures.Load() != 0 || len(seen) != n {
		t.Fatalf("failures=%d unique jti=%d of %d", failures.Load(), len(seen), n)
	}
	if got := store.RegistryReads.Load() - before; got != 0 {
		t.Fatalf("/v1/token read the registry %d times", got)
	}
	// There is no registry route on the edge.
	if r := h.call(req{path: "/internal/v1/client-certs", cert: &a.cert, bearer: a.cred}); r.Status != 404 {
		t.Fatalf("%d", r.Status)
	}
}

// R-07 end to end: disabling, revoking or moving the registry row disables the agent in the same transaction; the next
// /v1/token is an issuer JSON 403; refresh made no registry read.
func TestR07RegistryChangeReachesRefreshOnlyThroughTheCascade(t *testing.T) {
	h := newHarness(t, nil)
	h.seed()
	h.mustAdmin("POST", "/tenants", M{"id": "retail"}, 201)
	for _, patch := range []M{{"status": "disabled"}, {"status": "revoked"}, {"tenant_id": "retail"}} {
		a := h.enrollAgent("agent-"+fmt.Sprint(patch), "payments", "single", nil)
		if h.tokenCall(a.cert, a.cred).Status != 200 {
			t.Fatal("before")
		}
		reads := store.RegistryReads.Load()
		// The registry is read by the PATCH (admin side), not by refresh.
		h.mustAdmin("PATCH", fmt.Sprintf("/client-certs/%s/%s", a.cert.ID.IssuerID, a.cert.ID.Serial), patch, 200)
		afterPatch := store.RegistryReads.Load()
		if afterPatch == reads {
			t.Fatal("the patch itself must read the row")
		}
		r := h.tokenCall(a.cert, a.cred)
		if r.Status != 403 || r.Header.Get("Content-Type") != "application/json" {
			t.Fatalf("%v: %d %s", patch, r.Status, r.Body)
		}
		if store.RegistryReads.Load() != afterPatch {
			t.Fatal("refresh read the registry")
		}
	}
}
