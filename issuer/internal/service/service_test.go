package service_test

import (
	"bytes"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"strings"
	"testing"
	"time"

	"github.com/yogzblr/jwks-issuer/issuer/internal/certid"
	"github.com/yogzblr/jwks-issuer/issuer/internal/keyring"
	"github.com/yogzblr/jwks-issuer/issuer/internal/openbao"
	"github.com/yogzblr/jwks-issuer/issuer/internal/secrets"
	"github.com/yogzblr/jwks-issuer/issuer/internal/service"
	"github.com/yogzblr/jwks-issuer/issuer/internal/store"
	"github.com/yogzblr/jwks-issuer/issuer/internal/testutil"
	"github.com/yogzblr/jwks-issuer/issuer/internal/uuidx"
)

// S-01 (mtls): no client certificate refused; a certificate from another CA refused; a valid but unmapped
// certificate gets 403; each mapped principal works on its own scope.
func TestS01MTLSAuthentication(t *testing.T) {
	h := newHarness(t, true, nil)
	// No client certificate: the TLS handshake fails.
	if _, err := h.raw("nobody", "GET", v1+"/tenants", nil, nil); err == nil {
		t.Fatal("a request without a client certificate was served")
	}
	// A certificate from another CA: handshake fails.
	other := testutil.NewCA(t, "other-ca")
	h.clients["rogue"] = other.Issue(testutil.IssueOpts{CN: "svc-admin", Client: true}) // even with the right CN
	if _, err := h.raw("rogue", "GET", v1+"/tenants", nil, nil); err == nil {
		t.Fatal("a client certificate from another CA was accepted")
	}
	// Valid certificate, not in the clients file: authenticated but no principal -> refused.
	if r := h.do("stranger", "GET", v1+"/tenants", nil); r.Status != 401 && r.Status != 403 {
		t.Fatalf("unmapped client: %d", r.Status)
	}
	// Mapped principals work on their scope.
	h.must("admin", "GET", v1+"/tenants", nil, 200)
	h.must("enroll", "GET", v1+"/enrollment-tokens", nil, 200)
	h.must("registry", "GET", v1+"/client-certs/aabb/01", nil, 404)
}

// S-01 scope matrix, route by route and principal by principal. 403 is "authenticated but not allowed";
// anything else means the route was reached.
func TestS01ScopeMatrix(t *testing.T) {
	h := newHarness(t, true, nil)
	routes := []struct {
		method, path string
		body         any
		allowed      string // letters: a=admin e=enroll-admin r=cert-registry
	}{
		{"POST", "/tenants", M{}, "a"}, {"GET", "/tenants", nil, "a"}, {"GET", "/tenants/x", nil, "a"}, {"PATCH", "/tenants/x", M{}, "a"}, {"POST", "/tenants/x/revoke-all", nil, "a"},
		{"POST", "/endpoints", M{}, "a"}, {"GET", "/endpoints", nil, "a"}, {"GET", "/endpoints/x", nil, "a"}, {"PATCH", "/endpoints/x", M{}, "a"},
		{"GET", "/agents", nil, "a"}, {"GET", "/agents/x", nil, "a"}, {"PATCH", "/agents/x", M{}, "a"}, {"PUT", "/agents/x/endpoints", M{}, "a"},
		{"POST", "/agents/x/rotate-credential", nil, "a"}, {"POST", "/agents/x/reset-enrollment", nil, "a"},
		{"POST", "/enrollment-tokens", M{}, "ae"}, {"GET", "/enrollment-tokens", nil, "ae"}, {"GET", "/enrollment-tokens/x", nil, "ae"}, {"DELETE", "/enrollment-tokens/x", nil, "ae"},
		{"POST", "/client-certs", M{}, "r"}, {"GET", "/client-certs/aabb/01", nil, "ar"}, {"PATCH", "/client-certs/aabb/01", M{}, "r"},
		{"GET", "/keys", nil, "a"}, {"POST", "/keys/rotate", nil, "a"}, {"POST", "/keys/abc/remove", nil, "a"}, {"GET", "/audit", nil, "a"},
	}
	who := map[string]string{"admin": "a", "enroll": "e", "registry": "r"}
	for _, rt := range routes {
		for name, letter := range who {
			r := h.do(name, rt.method, v1+rt.path, rt.body)
			allowed := strings.Contains(rt.allowed, letter)
			switch {
			case allowed && r.Status == 403:
				t.Errorf("%s %s as %s: refused, should be allowed", rt.method, rt.path, name)
			case !allowed && r.Status != 403:
				t.Errorf("%s %s as %s: status %d, want 403", rt.method, rt.path, name, r.Status)
			}
			if !allowed && r.Code(t) != "forbidden" {
				t.Errorf("%s %s as %s: error code %q", rt.method, rt.path, name, r.Code(t))
			}
		}
	}
}

func TestMeshModeServesAllRoutesAndNamesTheActor(t *testing.T) {
	h := newHarness(t, false, nil)
	h.must("x", "GET", v1+"/tenants", nil, 200)
	h.must("x", "POST", v1+"/enrollment-tokens", M{"tenant_id": "nope", "cluster": "k8"}, 404)
	h.must("x", "POST", v1+"/client-certs", M{"issuer_id": "aabb", "serial": "01", "tenant_id": "nope", "not_after": "2030-01-01T00:00:00Z"}, 404)
	req, _ := http.NewRequest("POST", h.url+v1+"/tenants", strings.NewReader(`{"id":"mesh-t"}`))
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("X-Forwarded-Client-Cert", `By=spiffe://cluster.local/ns/issuer/sa/issuer;Hash=abc;URI=spiffe://cluster.local/ns/admin/sa/admin-tool`)
	r, err := http.DefaultClient.Do(req)
	if err != nil || r.StatusCode != 201 {
		t.Fatalf("%v %v", err, r)
	}
	r.Body.Close()
	if got := h.lastAudit().Actor; got != "spiffe://cluster.local/ns/admin/sa/admin-tool" {
		t.Fatalf("actor %q", got)
	}
}

func TestEveryResponseIsNoStoreJSON(t *testing.T) {
	h := newHarness(t, false, nil)
	h.seedTenant("payments")
	for _, c := range []struct {
		method, path, body string
	}{
		{"GET", "/tenants", ""}, {"GET", "/tenants/payments", ""}, {"GET", "/tenants/nope", ""}, {"POST", "/tenants", `{bad`}, {"PUT", "/tenants", ""},
		{"DELETE", "/tenants/payments", ""}, {"GET", "/nothing", ""}, {"GET", "/", ""}, {"POST", "/tenants", `{"id":"payments"}`}, {"GET", "/audit", ""},
		{"POST", "/enrollment-tokens", `{"tenant_id":"payments","cluster":"k8"}`}, {"GET", "/keys", ""},
	} {
		r, err := h.raw("x", c.method, v1+c.path, strings.NewReader(c.body), nil)
		if err != nil {
			t.Fatal(err)
		}
		if r.Header.Get("Cache-Control") != "no-store" || !strings.HasPrefix(r.Header.Get("Content-Type"), "application/json") {
			t.Errorf("%s %s: Cache-Control=%q Content-Type=%q", c.method, c.path, r.Header.Get("Cache-Control"), r.Header.Get("Content-Type"))
		}
		var any_ any
		if err := jsonUnmarshal(r.Body, &any_); err != nil {
			t.Errorf("%s %s: body is not JSON: %q", c.method, c.path, r.Body)
		}
	}
	if r := h.do("x", "PUT", v1+"/tenants", nil); r.Status != 405 || r.Header.Get("Allow") != "GET, POST" {
		t.Fatalf("405: %d %q", r.Status, r.Header.Get("Allow"))
	}
	// Other prefixes and the agent-facing paths do not exist on the service listener.
	for _, p := range []string{"/v1/token", "/v1/enroll", "/proxy/k8/v1/token", "/.well-known/jwks.json", "/healthz", "/metrics", "/internal/v2/tenants", "/internal/v1"} {
		if r := h.do("x", "POST", p, nil); r.Status != 404 {
			t.Errorf("%s: %d", p, r.Status)
		}
	}
}

func TestBodyValidation(t *testing.T) {
	h := newHarness(t, false, nil)
	cases := []struct {
		name, body, ct string
		want           int
	}{
		{"unknown field", `{"id":"a","bogus":1}`, "application/json", 400},
		{"not json", `{`, "application/json", 400},
		{"trailing data", `{"id":"a"} {"id":"b"}`, "application/json", 400},
		{"empty body", ``, "application/json", 400},
		{"wrong content type", `{"id":"a"}`, "text/plain", 415},
		{"too large", `{"id":"a","name":"` + strings.Repeat("x", 70<<10) + `"}`, "application/json", 413},
		{"bad id", `{"id":"Bad Id"}`, "application/json", 400},
		{"name too long", `{"id":"a","name":"` + strings.Repeat("x", 201) + `"}`, "application/json", 400},
	}
	for _, c := range cases {
		r, err := h.raw("x", "POST", v1+"/tenants", strings.NewReader(c.body), map[string]string{"Content-Type": c.ct})
		if err != nil {
			t.Fatal(err)
		}
		if r.Status != c.want {
			t.Errorf("%s: %d, want %d (%s)", c.name, r.Status, c.want, r.Body)
		}
	}
	if len(h.auditActions()) != 0 {
		t.Fatal("a refused request wrote audit rows or changed state")
	}
}

func TestTenantsAndEndpoints(t *testing.T) {
	h := newHarness(t, false, nil)
	h.seedTenant("payments")
	h.must("a", "POST", v1+"/tenants", M{"id": "payments"}, 409)
	got := h.must("a", "PATCH", v1+"/tenants/payments", M{"default_endpoints": []string{"orders-api"}, "name": "Pay"}, 200).JSON(t)
	if got["name"] != "Pay" || len(got["default_endpoints"].([]any)) != 1 {
		t.Fatalf("%v", got)
	}
	h.must("a", "PATCH", v1+"/tenants/payments", M{}, 400)
	h.must("a", "PATCH", v1+"/tenants/payments", M{"status": "gone"}, 400)
	h.must("a", "PATCH", v1+"/tenants/nope", M{"status": "disabled"}, 404)
	// Endpoints.
	h.must("a", "POST", v1+"/endpoints", M{"id": "orders-api", "tenant_id": "payments", "cluster": "k8"}, 201)
	h.must("a", "POST", v1+"/endpoints", M{"id": "x", "tenant_id": "payments", "cluster": "mars"}, 400)
	h.must("a", "POST", v1+"/endpoints", M{"id": "x", "tenant_id": "ghost", "cluster": "k8"}, 404)
	h.must("a", "POST", v1+"/endpoints", M{"id": "orders-api", "tenant_id": "payments", "cluster": "agent"}, 409)
	h.must("a", "POST", v1+"/endpoints", M{"id": "bad id", "tenant_id": "payments", "cluster": "k8"}, 400)
	ep := h.must("a", "PATCH", v1+"/endpoints/orders-api", M{"status": "revoked", "shared": true}, 200).JSON(t)
	if ep["status"] != "revoked" || ep["shared"] != true {
		t.Fatalf("%v", ep)
	}
	h.must("a", "PATCH", v1+"/endpoints/orders-api", M{"status": "bogus"}, 400)
	if list := h.must("a", "GET", v1+"/endpoints?tenant_id=payments", nil, 200).JSON(t)["endpoints"].([]any); len(list) != 1 {
		t.Fatal(list)
	}
	// Status changes are audited with before and after.
	h.must("a", "PATCH", v1+"/tenants/payments", M{"status": "disabled"}, 200)
	a := h.lastAudit()
	if a.Action != "tenant.update" || a.Details["status_from"] != "active" || a.Details["status_to"] != "disabled" || a.TenantID != "payments" {
		t.Fatalf("%+v", a)
	}
}

func seedAgent(t *testing.T, h *harness, id, tenant, kind string) string {
	t.Helper()
	cred := secrets.NewCredential()
	if err := store.InsertAgent(ctx, h.db.Pool, store.Agent{ID: id, TenantID: tenant, AgentKind: kind}, secrets.Hash(cred), h.clk.Now()); err != nil {
		t.Fatal(err)
	}
	return cred
}

func TestAgentAdminRoutes(t *testing.T) {
	h := newHarness(t, false, nil)
	h.seedTenant("payments")
	for _, id := range []string{"orders", "billing"} {
		h.must("a", "POST", v1+"/endpoints", M{"id": id, "tenant_id": "payments", "cluster": "k8"}, 201)
	}
	h.must("a", "PATCH", v1+"/endpoints/billing", M{"shared": true}, 200)
	a1, a2 := uuidx.New4(), uuidx.New4()
	oldCred := seedAgent(t, h, a1, "payments", "replicated")
	seedAgent(t, h, a2, "payments", "single")

	got := h.must("a", "PUT", v1+"/agents/"+a1+"/endpoints", M{"endpoints": []string{"orders", "billing"}}, 200).JSON(t)
	if len(got["endpoints"].([]any)) != 2 {
		t.Fatalf("%v", got)
	}
	// R-08 admin side: a non-shared endpoint already assigned to another agent is refused; shared is fine.
	if r := h.must("a", "PUT", v1+"/agents/"+a2+"/endpoints", M{"endpoints": []string{"orders"}}, 409); r.Code(t) != "endpoint_conflict" {
		t.Fatal(string(r.Body))
	}
	h.must("a", "PUT", v1+"/agents/"+a2+"/endpoints", M{"endpoints": []string{"billing"}}, 200)
	h.must("a", "PUT", v1+"/agents/"+a2+"/endpoints", M{"endpoints": []string{"ghost"}}, 400)
	h.must("a", "PUT", v1+"/agents/ghost/endpoints", M{"endpoints": []string{}}, 404)

	// Disable and enable.
	if r := h.must("a", "PATCH", v1+"/agents/"+a1, M{"status": "disabled"}, 200).JSON(t); r["status"] != "disabled" {
		t.Fatal(r)
	}
	h.must("a", "PATCH", v1+"/agents/"+a1, M{"status": "bogus"}, 400)
	h.must("a", "PATCH", v1+"/agents/"+a1, M{"status": "active"}, 200)

	// Credential rotation: returned once, the previous one valid for CREDENTIAL_GRACE.
	rot := h.must("a", "POST", v1+"/agents/"+a1+"/rotate-credential", nil, 200).JSON(t)
	newCred, _ := rot["credential"].(string)
	if !secrets.WellFormed(newCred, secrets.CredentialPrefix) || newCred == oldCred {
		t.Fatalf("%v", rot)
	}
	if _, ok, _ := store.AgentCredentialByHash(ctx, h.db.Pool, secrets.Hash(newCred), h.clk.Now()); !ok {
		t.Fatal("new credential does not verify")
	}
	if _, ok, _ := store.AgentCredentialByHash(ctx, h.db.Pool, secrets.Hash(oldCred), h.clk.Now().Add(9*time.Minute)); !ok {
		t.Fatal("old credential must work inside the grace window")
	}
	if _, ok, _ := store.AgentCredentialByHash(ctx, h.db.Pool, secrets.Hash(oldCred), h.clk.Now().Add(11*time.Minute)); ok {
		t.Fatal("old credential must stop after CREDENTIAL_GRACE")
	}
	if g := h.must("a", "GET", v1+"/agents/"+a1, nil, 200).JSON(t); strings.Contains(string(mustJSON(g)), "pkc_") || g["has_credential"] != true {
		t.Fatalf("agent view leaks or lacks data: %v", g)
	}
	h.must("a", "POST", v1+"/agents/ghost/rotate-credential", nil, 404)

	// Reset: agent, credential, binding and assignments are gone; audited.
	h.must("a", "POST", v1+"/agents/"+a1+"/reset-enrollment", nil, 200)
	h.must("a", "GET", v1+"/agents/"+a1, nil, 404)
	if _, ok, _ := store.AgentCredentialByHash(ctx, h.db.Pool, secrets.Hash(newCred), h.clk.Now()); ok {
		t.Fatal("credential survived the reset")
	}
	if l := h.must("a", "GET", v1+"/agents?tenant_id=payments", nil, 200).JSON(t)["agents"].([]any); len(l) != 1 {
		t.Fatalf("%v", l)
	}
}

// S-06: enrollment token lifetime from configuration.
func TestS06EnrollmentTokenTTL(t *testing.T) {
	h := newHarness(t, false, map[string]string{"ENROLLMENT_TOKEN_TTL": "30m", "ENROLLMENT_TOKEN_MAX_TTL": "2h"})
	h.seedTenant("payments")
	mk := func(extra M) resp {
		b := M{"tenant_id": "payments", "cluster": "k8"}
		for k, v := range extra {
			b[k] = v
		}
		return h.do("e", "POST", v1+"/enrollment-tokens", b)
	}
	// Omitted ttl: ENROLLMENT_TOKEN_TTL.
	r := mk(nil)
	if r.Status != 201 {
		t.Fatalf("%d %s", r.Status, r.Body)
	}
	exp, _ := time.Parse(time.RFC3339, r.JSON(t)["expires_at"].(string))
	if !exp.Equal(h.clk.Now().Add(30 * time.Minute)) {
		t.Fatalf("expires_at %s, want %s", exp, h.clk.Now().Add(30*time.Minute))
	}
	// An explicit ttl up to the maximum.
	if r := mk(M{"ttl": "2h"}); r.Status != 201 {
		t.Fatalf("ttl at the ceiling: %d %s", r.Status, r.Body)
	}
	// Above the ceiling: 400, not capped, nothing created.
	before := len(h.must("e", "GET", v1+"/enrollment-tokens", nil, 200).JSON(t)["enrollment_tokens"].([]any))
	if r := mk(M{"ttl": "2h1s"}); r.Status != 400 || r.Code(t) != "ttl_too_long" {
		t.Fatalf("%d %s", r.Status, r.Body)
	}
	for _, ttl := range []string{"soon", "30s", "-5m", "0"} {
		if r := mk(M{"ttl": ttl}); r.Status != 400 {
			t.Errorf("ttl %q: %d", ttl, r.Status)
		}
	}
	after := len(h.must("e", "GET", v1+"/enrollment-tokens", nil, 200).JSON(t)["enrollment_tokens"].([]any))
	if before != after {
		t.Fatalf("refused requests created tokens: %d -> %d", before, after)
	}
	// The token expires exactly at the configured time (issuer clock): usable one tick before, refused at the boundary,
	// with the same refusal as for an unknown token (store level; the edge maps it to 401).
	var keyID string
	{
		r := mk(nil).JSON(t)
		keyID = r["id"].(string)
	}
	if _, _, err := store.UseKey(ctx, h.db.Pool, keyID, h.clk.Now().Add(30*time.Minute-time.Nanosecond)); err != nil {
		t.Fatalf("one tick before expiry: %v", err)
	}
	k2 := mk(nil).JSON(t)["id"].(string)
	if _, _, err := store.UseKey(ctx, h.db.Pool, k2, h.clk.Now().Add(30*time.Minute)); err != store.ErrKeyUnusable {
		t.Fatalf("at expiry: %v", err)
	}
}

func TestEnrollmentKeyRules(t *testing.T) {
	h := newHarness(t, false, nil)
	h.seedTenant("payments")
	h.must("a", "POST", v1+"/endpoints", M{"id": "orders", "tenant_id": "payments", "cluster": "k8"}, 201)
	h.must("a", "POST", v1+"/endpoints", M{"id": "other", "tenant_id": "payments", "cluster": "agent"}, 201)
	post := func(b M) resp { return h.do("e", "POST", v1+"/enrollment-tokens", b) }
	// Single key: default kind, one use, token returned once with the pke_ shape, stored only as a hash.
	r := post(M{"tenant_id": "payments", "cluster": "k8", "endpoints": []string{"orders"}})
	if r.Status != 201 {
		t.Fatalf("%d %s", r.Status, r.Body)
	}
	j := r.JSON(t)
	tok, _ := j["token"].(string)
	if !secrets.WellFormed(tok, secrets.EnrollKeyPrefix) || j["kind"] != "single" || j["max_uses"] != float64(1) || j["used_count"] != float64(0) {
		t.Fatalf("%v", j)
	}
	if k, err := store.FindEnrollKeyByHash(ctx, h.db.Pool, secrets.Hash(tok), false); err != nil || k.ID != j["id"] {
		t.Fatalf("hash lookup: %v", err)
	}
	// It is never shown again: not in get, list, or the revoke response.
	id := j["id"].(string)
	for _, rr := range []resp{h.must("e", "GET", v1+"/enrollment-tokens/"+id, nil, 200), h.must("e", "GET", v1+"/enrollment-tokens", nil, 200)} {
		if bytes.Contains(rr.Body, []byte(tok)) || bytes.Contains(rr.Body, []byte("pke_")) || bytes.Contains(rr.Body, []byte("token_hash")) {
			t.Fatalf("token material in a read: %s", rr.Body)
		}
	}
	// Validation.
	for name, b := range map[string]M{
		"unknown tenant":            {"tenant_id": "ghost", "cluster": "k8"},
		"unknown cluster":           {"tenant_id": "payments", "cluster": "mars"},
		"endpoint in other cluster": {"tenant_id": "payments", "cluster": "k8", "endpoints": []string{"other"}},
		"unknown endpoint":          {"tenant_id": "payments", "cluster": "k8", "endpoints": []string{"ghost"}},
		"bad kind":                  {"kind": "multi", "tenant_id": "payments", "cluster": "k8"},
		"single max_uses 2":         {"tenant_id": "payments", "cluster": "k8", "max_uses": 2},
		"agent id not uuid":         {"tenant_id": "payments", "cluster": "k8", "agent_id": "agent-a"},
		"bad cidr":                  {"tenant_id": "payments", "cluster": "k8", "source_cidrs": []string{"nope"}},
		"tenant key no max":         {"kind": "tenant", "tenant_id": "payments", "cluster": "k8"},
		"tenant key zero":           {"kind": "tenant", "tenant_id": "payments", "cluster": "k8", "max_uses": 0},
		"tenant key too many":       {"kind": "tenant", "tenant_id": "payments", "cluster": "k8", "max_uses": 6}, // ENROLLMENT_KEY_MAX_USES=5
		"tenant key endpoints":      {"kind": "tenant", "tenant_id": "payments", "cluster": "k8", "max_uses": 2, "endpoints": []string{"orders"}},
	} {
		if r := post(b); r.Status < 400 || r.Status >= 500 {
			t.Errorf("%s: %d %s", name, r.Status, r.Body)
		}
	}
	// Tenant key at the limit, with CIDRs canonicalised.
	tk := post(M{"kind": "tenant", "tenant_id": "payments", "cluster": "k8", "max_uses": 5, "source_cidrs": []string{"10.1.2.3/24", "192.0.2.9"}})
	if tk.Status != 201 {
		t.Fatalf("%d %s", tk.Status, tk.Body)
	}
	cidrs := tk.JSON(t)["source_cidrs"].([]any)
	if cidrs[0] != "10.1.2.0/24" || cidrs[1] != "192.0.2.9/32" {
		t.Fatalf("%v", cidrs)
	}
	// A pre-assigned agent id on a single key; the same id cannot be taken twice by an existing agent.
	pre := uuidx.New4()
	if r := post(M{"tenant_id": "payments", "cluster": "k8", "agent_id": pre}); r.Status != 201 {
		t.Fatalf("%d %s", r.Status, r.Body)
	}
	seedAgent(t, h, pre, "payments", "single")
	if r := post(M{"tenant_id": "payments", "cluster": "k8", "agent_id": pre}); r.Status != 409 {
		t.Fatalf("existing agent id: %d", r.Status)
	}
	// Revoke: the key stops working; revoking again is harmless; unknown ids are 404.
	rv := h.must("e", "DELETE", v1+"/enrollment-tokens/"+id, nil, 200).JSON(t)
	if rv["status"] != "revoked" {
		t.Fatal(rv)
	}
	if _, _, err := store.UseKey(ctx, h.db.Pool, id, h.clk.Now()); err != store.ErrKeyUnusable {
		t.Fatalf("revoked key usable: %v", err)
	}
	h.must("e", "DELETE", v1+"/enrollment-tokens/"+id, nil, 200)
	h.must("e", "DELETE", v1+"/enrollment-tokens/"+uuidx.New4(), nil, 404)
	h.must("e", "DELETE", v1+"/enrollment-tokens/not-a-uuid", nil, 404)
	if l := h.must("e", "GET", v1+"/enrollment-tokens?status=revoked", nil, 200).JSON(t)["enrollment_tokens"].([]any); len(l) != 1 {
		t.Fatal(l)
	}
	h.must("e", "GET", v1+"/enrollment-tokens?status=bogus", nil, 400)
}

// R-09: ENROLLMENT_MODES=single refuses to create tenant keys.
func TestR09TenantModeDisabled(t *testing.T) {
	h := newHarness(t, false, map[string]string{"ENROLLMENT_MODES": "single"})
	h.seedTenant("payments")
	r := h.must("e", "POST", v1+"/enrollment-tokens", M{"kind": "tenant", "tenant_id": "payments", "cluster": "k8", "max_uses": 2}, 400)
	if r.Code(t) != "mode_disabled" {
		t.Fatal(string(r.Body))
	}
	h.must("e", "POST", v1+"/enrollment-tokens", M{"tenant_id": "payments", "cluster": "k8"}, 201)
}

func TestKeysAndAuditRoutes(t *testing.T) {
	h := newHarness(t, false, nil)
	h.seedTenant("payments")
	if r := h.must("a", "GET", v1+"/keys", nil, 200).JSON(t); len(r["keys"].([]any)) != 0 {
		t.Fatal(r) // no ring is wired in this harness
	}
	h.must("a", "POST", v1+"/keys/rotate", nil, 501) // session 4 wires the operations
	rows := h.must("a", "GET", v1+"/audit?since=2020-01-01T00:00:00Z&limit=10", nil, 200).JSON(t)["audit"].([]any)
	if len(rows) != 1 || rows[0].(M)["action"] != "tenant.create" {
		t.Fatalf("%v", rows)
	}
	for _, q := range []string{"since=yesterday", "limit=0", "limit=5000", "limit=x"} {
		h.must("a", "GET", v1+"/audit?"+q, nil, 400)
	}
	if rows := h.must("a", "GET", v1+"/audit?since="+h.clk.Now().Add(time.Hour).Format(time.RFC3339), nil, 200).JSON(t)["audit"].([]any); len(rows) != 0 {
		t.Fatal("since filter")
	}
}

// R-07 / R-10 / E-23 at the API: registry writes need cert-registry, normalisation, the cascade, audit.
func TestRegistryRoutesAndCascade(t *testing.T) {
	h := newHarness(t, true, nil)
	h.seedTenant("payments")
	h.must("admin", "POST", v1+"/tenants", M{"id": "retail"}, 201)
	post := M{"issuer_id": "AABBCCDD", "serial": "0A:BC", "tenant_id": "payments", "agent_kind": "replicated", "endpoints": []string{"orders"}, "not_after": "2031-01-01T00:00:00Z"}
	// Only cert-registry writes; admin and enroll-admin are refused.
	h.must("admin", "POST", v1+"/client-certs", post, 403)
	h.must("enroll", "POST", v1+"/client-certs", post, 403)
	created := h.must("registry", "POST", v1+"/client-certs", post, 201).JSON(t)
	if created["issuer_id"] != "aabbccdd" || created["serial"] != "0abc" || created["status"] != "active" || created["created_by"] != "cert-pipeline" {
		t.Fatalf("not normalised: %v", created)
	}
	h.must("registry", "POST", v1+"/client-certs", post, 409)
	// Reads: cert-registry and admin, any spelling of the key; enroll-admin refused.
	h.must("registry", "GET", v1+"/client-certs/AABBCCDD/0ABC", nil, 200)
	h.must("admin", "GET", v1+"/client-certs/aabbccdd/00abc", nil, 200)
	h.must("enroll", "GET", v1+"/client-certs/aabbccdd/0abc", nil, 403)
	h.must("registry", "GET", v1+"/client-certs/aabbccdd/ffff", nil, 404)
	h.must("registry", "GET", v1+"/client-certs/zz/ff", nil, 404)
	for name, b := range map[string]M{
		"bad issuer": {"issuer_id": "xyz", "serial": "01", "tenant_id": "payments", "not_after": "2031-01-01T00:00:00Z"},
		"bad serial": {"issuer_id": "aa", "serial": "0", "tenant_id": "payments", "not_after": "2031-01-01T00:00:00Z"},
		"bad kind":   {"issuer_id": "aa", "serial": "01", "tenant_id": "payments", "agent_kind": "swarm", "not_after": "2031-01-01T00:00:00Z"},
		"bad time":   {"issuer_id": "aa", "serial": "01", "tenant_id": "payments", "not_after": "tomorrow"},
		"no time":    {"issuer_id": "aa", "serial": "01", "tenant_id": "payments"},
	} {
		if r := h.do("registry", "POST", v1+"/client-certs", b); r.Status != 400 {
			t.Errorf("%s: %d %s", name, r.Status, r.Body)
		}
	}
	h.must("registry", "POST", v1+"/client-certs", M{"issuer_id": "aa", "serial": "01", "tenant_id": "ghost", "not_after": "2031-01-01T00:00:00Z"}, 404)

	// An enrolled agent bound to the certificate (enrollment itself is session 3).
	agent := uuidx.New4()
	other := uuidx.New4()
	cred := seedAgent(t, h, agent, "payments", "replicated")
	seedAgent(t, h, other, "payments", "single")
	fp := make([]byte, 32)
	fp[0] = 7
	if err := store.BindCert(ctx, h.db.Pool, agent, "aabbccdd", "0abc", fp, h.clk.Now()); err != nil {
		t.Fatal(err)
	}
	// A harmless patch (agent_kind, endpoints) does not touch the agent.
	h.must("registry", "PATCH", v1+"/client-certs/aabbccdd/0abc", M{"agent_kind": "single", "endpoints": nil}, 200)
	if g, _ := store.GetAgent(ctx, h.db.Pool, agent, false); g.Status != "active" {
		t.Fatal("a non-cascading patch disabled the agent")
	}
	got := h.must("registry", "GET", v1+"/client-certs/aabbccdd/0abc", nil, 200).JSON(t)
	if got["endpoints"] != nil || got["agent_kind"] != "single" {
		t.Fatalf("endpoints null / kind: %v", got)
	}
	// Disable: the bound agent is disabled in the same call, the credential is untouched (next /v1/token is a 403).
	h.must("admin", "PATCH", v1+"/client-certs/aabbccdd/0abc", M{"status": "disabled"}, 403)
	r := h.must("registry", "PATCH", v1+"/client-certs/aabbccdd/0abc", M{"status": "disabled"}, 200).JSON(t)
	if r["status"] != "disabled" {
		t.Fatal(r)
	}
	g, _ := store.GetAgent(ctx, h.db.Pool, agent, false)
	o, _ := store.GetAgent(ctx, h.db.Pool, other, false)
	if g.Status != "disabled" || !g.HasCredential || o.Status != "active" {
		t.Fatalf("cascade: bound=%s other=%s", g.Status, o.Status)
	}
	if _, ok, _ := store.AgentCredentialByHash(ctx, h.db.Pool, secrets.Hash(cred), h.clk.Now()); !ok {
		t.Fatal("the credential must still verify so the refresh answers 403 (disabled), not 401")
	}
	acts := h.auditActions()
	if !contains(acts, "client_cert.update") || !contains(acts, "agent.disable_cascade") {
		t.Fatalf("audit: %v", acts)
	}
	rows, _ := store.ListAudit(ctx, h.db.Pool, time.Unix(0, 0), 100)
	var cascade *store.AuditRow
	for i := range rows {
		if rows[i].Action == "agent.disable_cascade" {
			cascade = &rows[i]
		}
	}
	if cascade == nil || cascade.AgentID != agent || cascade.ReasonCode != "registry_change" || cascade.Actor != "cert-pipeline" {
		t.Fatalf("%+v", cascade)
	}
	// Re-activating the row does not re-enable the agent (an operator decision).
	h.must("registry", "PATCH", v1+"/client-certs/aabbccdd/0abc", M{"status": "active"}, 200)
	if g, _ := store.GetAgent(ctx, h.db.Pool, agent, false); g.Status != "disabled" {
		t.Fatal("agent re-enabled by a registry change")
	}
	h.must("admin", "PATCH", v1+"/agents/"+agent, M{"status": "active"}, 200)
	// Revoke and move to another tenant cascade as well.
	h.must("registry", "PATCH", v1+"/client-certs/aabbccdd/0abc", M{"status": "revoked"}, 200)
	if g, _ := store.GetAgent(ctx, h.db.Pool, agent, false); g.Status != "disabled" {
		t.Fatal("revoke did not cascade")
	}
	h.must("registry", "PATCH", v1+"/client-certs/aabbccdd/0abc", M{"status": "active"}, 200)
	h.must("admin", "PATCH", v1+"/agents/"+agent, M{"status": "active"}, 200)
	h.must("registry", "PATCH", v1+"/client-certs/aabbccdd/0abc", M{"tenant_id": "retail"}, 200)
	if g, _ := store.GetAgent(ctx, h.db.Pool, agent, false); g.Status != "disabled" || g.TenantID != "payments" {
		t.Fatalf("move did not cascade, or rewrote the agent's tenant: %+v", g)
	}
	h.must("registry", "PATCH", v1+"/client-certs/aabbccdd/0abc", M{"tenant_id": "ghost"}, 404)
	h.must("registry", "PATCH", v1+"/client-certs/aabbccdd/0abc", M{}, 400)
	h.must("registry", "PATCH", v1+"/client-certs/aabbccdd/ffff", M{"status": "disabled"}, 404)
	// No delete route.
	if r := h.do("registry", "DELETE", v1+"/client-certs/aabbccdd/0abc", nil); r.Status != 405 {
		t.Fatalf("delete: %d", r.Status)
	}
	// The serial the pipeline registers equals the serial computed from a parsed certificate.
	ca := testutil.NewCA(t, "pki")
	leaf := ca.Issue(testutil.IssueOpts{CN: "agent-a", Client: true})
	id, err := certid.FromCertificate(leaf.Cert)
	if err != nil {
		t.Fatal(err)
	}
	h.must("registry", "POST", v1+"/client-certs", M{"issuer_id": strings.ToUpper(id.IssuerID), "serial": strings.ToUpper(id.Serial), "tenant_id": "payments", "not_after": "2031-01-01T00:00:00Z"}, 201)
	if _, err := store.GetClientCert(ctx, h.db.Pool, id.IssuerID, id.Serial, false); err != nil {
		t.Fatalf("a row registered with another spelling is not found by the certificate-derived key: %v", err)
	}
}

func contains(l []string, s string) bool {
	for _, x := range l {
		if x == s {
			return true
		}
	}
	return false
}

// Every change writes an audit row naming the actor; refused and read requests write none.
func TestEveryChangeIsAudited(t *testing.T) {
	h := newHarness(t, false, nil)
	h.seedTenant("payments")
	h.must("a", "POST", v1+"/endpoints", M{"id": "orders", "tenant_id": "payments", "cluster": "k8"}, 201)
	h.must("a", "PATCH", v1+"/endpoints/orders", M{"shared": true}, 200)
	h.must("a", "PATCH", v1+"/tenants/payments", M{"name": "P"}, 200)
	ag := uuidx.New4()
	seedAgent(t, h, ag, "payments", "single")
	h.must("a", "PATCH", v1+"/agents/"+ag, M{"status": "disabled"}, 200)
	h.must("a", "PUT", v1+"/agents/"+ag+"/endpoints", M{"endpoints": []string{"orders"}}, 200)
	h.must("a", "POST", v1+"/agents/"+ag+"/rotate-credential", nil, 200)
	k := h.must("e", "POST", v1+"/enrollment-tokens", M{"tenant_id": "payments", "cluster": "k8"}, 201).JSON(t)["id"].(string)
	h.must("e", "DELETE", v1+"/enrollment-tokens/"+k, nil, 200)
	h.must("r", "POST", v1+"/client-certs", M{"issuer_id": "aa", "serial": "01", "tenant_id": "payments", "not_after": "2031-01-01T00:00:00Z"}, 201)
	h.must("r", "PATCH", v1+"/client-certs/aa/01", M{"agent_kind": "replicated"}, 200)
	h.must("a", "POST", v1+"/agents/"+ag+"/reset-enrollment", nil, 200)
	h.must("a", "POST", v1+"/tenants/payments/revoke-all", nil, 200)
	want := []string{"tenant.create", "endpoint.create", "endpoint.update", "tenant.update", "agent.update", "agent.assign_endpoints", "agent.rotate_credential",
		"enrollment_key.create", "enrollment_key.revoke", "client_cert.create", "client_cert.update", "agent.reset_enrollment", "tenant.revoke_all"}
	got := h.auditActions()
	if strings.Join(got, ",") != strings.Join(want, ",") {
		t.Fatalf("audit actions\n got %v\nwant %v", got, want)
	}
	rows, _ := store.ListAudit(ctx, h.db.Pool, time.Unix(0, 0), 100)
	for _, r := range rows {
		if r.Actor == "" || r.RequestID == "" || r.Result != "ok" || r.SourceIP == "" {
			t.Errorf("incomplete audit row: %+v", r)
		}
	}
	// Reads and refusals write nothing.
	n := len(rows)
	h.must("a", "GET", v1+"/tenants", nil, 200)
	h.must("a", "POST", v1+"/tenants", M{"id": "payments"}, 409)
	h.must("a", "PATCH", v1+"/tenants/ghost", M{"status": "disabled"}, 404)
	if rows2, _ := store.ListAudit(ctx, h.db.Pool, time.Unix(0, 0), 100); len(rows2) != n {
		t.Fatalf("reads or refusals wrote audit rows: %d -> %d", n, len(rows2))
	}
}

// Fail closed: if the audit row cannot be written the change is not made and the caller sees 503.
func TestAuditFailureRollsBackTheChange(t *testing.T) {
	h := newHarness(t, false, nil)
	schema := h.db.Pool.Config().ConnConfig.RuntimeParams["search_path"]
	m := h.env.Migrate(t)
	if _, err := m.Exec(ctx, `ALTER TABLE `+schema+`.audit ADD CONSTRAINT no_tenant_create CHECK (action <> 'tenant.create')`); err != nil {
		t.Fatal(err)
	}
	r := h.must("a", "POST", v1+"/tenants", M{"id": "payments"}, 503)
	if r.Code(t) != "audit_unavailable" {
		t.Fatal(string(r.Body))
	}
	if _, err := store.GetTenant(ctx, h.db.Pool, "payments", false); err != store.ErrNotFound {
		t.Fatalf("the tenant was created although its audit row failed: %v", err)
	}
	if !strings.Contains(h.logs.String(), "audit write failed") {
		t.Fatal("the failure was not logged")
	}
}

func TestDatabaseUnavailableIs503(t *testing.T) {
	h := newHarness(t, false, nil)
	h.seedTenant("payments")
	bad, err := store.Open(ctx, "postgres://piko_issuer:x@127.0.0.1:1/piko_issuer?sslmode=disable&connect_timeout=2", "")
	if err != nil {
		t.Fatal(err)
	}
	defer bad.Close()
	h.srv.DB = bad
	r := h.do("a", "GET", v1+"/tenants", nil)
	if r.Status != 503 || r.Code(t) != "unavailable" {
		t.Fatalf("%d %s", r.Status, r.Body)
	}
	if r := h.do("a", "POST", v1+"/tenants", M{"id": "x"}); r.Status != 503 {
		t.Fatalf("write with the database down: %d %s", r.Status, r.Body)
	}
}

// No secret reaches a log line or a read response: the enrollment key and rotated credential appear once, in their
// creation response, and nowhere else.
func TestNoSecretsInLogsOrReads(t *testing.T) {
	h := newHarness(t, false, nil)
	h.seedTenant("payments")
	ag := uuidx.New4()
	seedAgent(t, h, ag, "payments", "single")
	tok := h.must("e", "POST", v1+"/enrollment-tokens", M{"tenant_id": "payments", "cluster": "k8"}, 201).JSON(t)["token"].(string)
	cred := h.must("a", "POST", v1+"/agents/"+ag+"/rotate-credential", nil, 200).JSON(t)["credential"].(string)
	var all []byte
	for _, p := range []string{"/tenants", "/agents", "/agents/" + ag, "/enrollment-tokens", "/audit", "/keys"} {
		all = append(all, h.must("a", "GET", v1+p, nil, 200).Body...)
	}
	rows, _ := store.ListAudit(ctx, h.db.Pool, time.Unix(0, 0), 100)
	dump := string(all) + h.logs.String() + string(mustJSON(rows))
	for _, secret := range []string{tok, cred, tok[4:], cred[4:], string(secrets.Hash(tok))} {
		if strings.Contains(dump, secret) {
			t.Fatalf("secret material %q... found in a log, read response or audit row", secret[:8])
		}
	}
}

// Events are written asynchronously; a full queue drops and counts without failing the request.
func TestEventsAreAsynchronousAndAtMostOnce(t *testing.T) {
	h := newHarness(t, false, nil)
	h.seedTenant("payments")
	deadline := time.Now().Add(5 * time.Second)
	for {
		var n int
		_ = h.db.Pool.QueryRow(ctx, `SELECT count(*) FROM events WHERE type='tenant.create'`).Scan(&n)
		if n == 1 {
			break
		}
		if time.Now().After(deadline) {
			t.Fatal("event not written")
		}
		time.Sleep(50 * time.Millisecond)
	}
	// Stop the event database: requests still succeed (events never block issuance or changes).
	h.events.Close()
	for i := 0; i < 20; i++ {
		h.must("a", "POST", v1+"/tenants", M{"id": "t" + string(rune('a'+i))}, 201)
	}
}

// S-03: the client mapping and the CA bundle are picked up without a restart.
func TestS03ClientMappingAndCAReload(t *testing.T) {
	h := newHarness(t, true, nil)
	h.must("admin", "GET", v1+"/tenants", nil, 200)
	// Remove the admin scope from the mapping: refused within about a second, no restart.
	if err := os.WriteFile(h.files.clients, []byte(`{"clients":[{"name":"admin-tool","cn":"svc-admin","scopes":["enroll-admin"]}]}`), 0o600); err != nil {
		t.Fatal(err)
	}
	waitFor(t, func() bool { return h.do("admin", "GET", v1+"/tenants", nil).Status == 403 }, "mapping reload")
	// A broken file keeps the previous mapping (and is logged).
	if err := os.WriteFile(h.files.clients, []byte(`{ not json`), 0o600); err != nil {
		t.Fatal(err)
	}
	time.Sleep(1200 * time.Millisecond)
	if h.do("admin", "GET", v1+"/enrollment-tokens", nil).Status != 200 {
		t.Fatal("a broken mapping file must not lock everyone out or in")
	}
	if !strings.Contains(h.logs.String(), "reload failed") {
		t.Fatal("reload failure not logged")
	}
	// CA bundle: trust a new CA, the old one stops working.
	newCA := testutil.NewCA(t, "new-service-ca")
	h.clients["newadmin"] = newCA.Issue(testutil.IssueOpts{CN: "svc-admin", Client: true})
	if err := os.WriteFile(h.files.clients, []byte(`{"clients":[{"name":"admin-tool","cn":"svc-admin","scopes":["admin"]}]}`), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(h.files.ca, append(append([]byte{}, h.ca.PEM...), newCA.PEM...), 0o600); err != nil {
		t.Fatal(err)
	}
	waitFor(t, func() bool {
		r, err := h.raw("newadmin", "GET", v1+"/tenants", nil, nil)
		return err == nil && r.Status == 200
	}, "CA reload (new CA trusted)")
	if err := os.WriteFile(h.files.ca, newCA.PEM, 0o600); err != nil {
		t.Fatal(err)
	}
	waitFor(t, func() bool { _, err := h.raw("admin", "GET", v1+"/tenants", nil, nil); return err != nil }, "CA reload (old CA dropped)")
}

func waitFor(t *testing.T, cond func() bool, what string) {
	t.Helper()
	deadline := time.Now().Add(8 * time.Second)
	for !cond() {
		if time.Now().After(deadline) {
			t.Fatalf("timed out waiting for %s", what)
		}
		time.Sleep(200 * time.Millisecond)
	}
}

// The key routes against the PostgreSQL key_state table (advisory lock, audit in the same transaction) and a fake Transit.
func TestKeyRoutesRotateAndRemove(t *testing.T) {
	h := newHarness(t, false, nil)
	bao := testutil.NewFakeBao(true)
	defer bao.Close()
	cl, err := openbao.New(openbao.Options{Addr: bao.URL(), Key: "piko-jwt", Token: openbao.StaticToken(bao.Token), RotateToken: openbao.StaticToken(bao.Rotate)})
	if err != nil {
		t.Fatal(err)
	}
	ring := keyring.New(keyring.Options{Transit: cl, Store: h.db, Clock: h.clk, RetireKeep: time.Hour, PublishDelay: 12 * time.Minute, RotationPeriod: 90 * 24 * time.Hour, RotateNext: true})
	if err := ring.Maintain(ctx); err != nil {
		t.Fatal(err)
	}
	srv, err := service.New(service.Server{DB: h.db, Cfg: h.srv.Cfg, Clock: h.clk, Keys: ring, KeyOps: ring})
	if err != nil {
		t.Fatal(err)
	}
	ts := httptest.NewServer(srv.Handler())
	defer ts.Close()
	call := func(method, path string) (int, map[string]any) {
		req, _ := http.NewRequest(method, ts.URL+v1+path, nil)
		r, err := http.DefaultClient.Do(req)
		if err != nil {
			t.Fatal(err)
		}
		defer r.Body.Close()
		var m map[string]any
		_ = json.NewDecoder(r.Body).Decode(&m)
		return r.StatusCode, m
	}
	_, list := call("GET", "/keys")
	keys := list["keys"].([]any)
	if len(keys) != 2 || keys[0].(M)["state"] != "active" || keys[1].(M)["state"] != "next" {
		t.Fatalf("%v", keys)
	}
	oldKid := keys[0].(M)["kid"].(string)
	// Too early.
	if st, m := call("POST", "/keys/rotate"); st != 409 || m["error"] != "next_key_not_ready" {
		t.Fatalf("%d %v", st, m)
	}
	h.clk.Advance(12 * time.Minute)
	st, m := call("POST", "/keys/rotate")
	if st != 200 || m["retired_kid"] != oldKid || m["active_kid"] == oldKid || m["next_kid"] == "" {
		t.Fatalf("%d %v", st, m)
	}
	// The audit row was written in the same transaction as the state change.
	rows, _ := store.ListAudit(ctx, h.db.Pool, time.Unix(0, 0), 100)
	if len(rows) == 0 || rows[len(rows)-1].Action != "key.rotate" || rows[len(rows)-1].Actor != "mesh" {
		t.Fatalf("%+v", rows)
	}
	// Emergency removal of the (new) active key.
	_, list = call("GET", "/keys")
	active := list["keys"].([]any)[0].(M)["kid"].(string)
	st, m = call("POST", "/keys/"+active+"/remove")
	if st != 200 || m["removed_kid"] != active || m["warning"] == "" || m["active_kid"] == active {
		t.Fatalf("%d %v", st, m)
	}
	if st, _ := call("POST", "/keys/nope/remove"); st != 404 {
		t.Fatalf("%d", st)
	}
	// OpenBao down: rotation and removal are refused with 503 and change nothing.
	_, list = call("GET", "/keys")
	before := len(list["keys"].([]any))
	bao.SetDown(true)
	if st, m := call("POST", "/keys/rotate"); st != 503 {
		t.Fatalf("%d %v", st, m)
	}
	bao.SetDown(false)
	if _, list = call("GET", "/keys"); len(list["keys"].([]any)) != before {
		t.Fatal("a refused rotation changed the key set")
	}
}

// The break-glass handler: admin routes without a certificate, registry writes refused, audited as "breakglass".
func TestBreakGlassHandler(t *testing.T) {
	h := newHarness(t, true, nil) // mtls on the normal listener; break-glass needs no certificate
	bg := httptest.NewServer(h.srv.BreakGlass().Handler())
	defer bg.Close()
	do := func(method, path, body string) (int, map[string]any) {
		req, _ := http.NewRequest(method, bg.URL+v1+path, strings.NewReader(body))
		req.Header.Set("Content-Type", "application/json")
		r, err := http.DefaultClient.Do(req)
		if err != nil {
			t.Fatal(err)
		}
		defer r.Body.Close()
		var m map[string]any
		_ = json.NewDecoder(r.Body).Decode(&m)
		return r.StatusCode, m
	}
	if st, m := do("POST", "/tenants", `{"id":"payments"}`); st != 201 {
		t.Fatalf("%d %v", st, m)
	}
	if st, _ := do("GET", "/tenants", ""); st != 200 {
		t.Fatal(st)
	}
	if st, _ := do("POST", "/client-certs", `{"issuer_id":"aa","serial":"01","tenant_id":"payments","not_after":"2031-01-01T00:00:00Z"}`); st != 403 {
		t.Fatalf("registry write through break-glass: %d", st)
	}
	if got := h.lastAudit().Actor; got != "breakglass" {
		t.Fatalf("actor %q", got)
	}
	// The break-glass server does not weaken the normal listener: it still demands a certificate.
	if _, err := h.raw("nobody", "GET", v1+"/tenants", nil, nil); err == nil {
		t.Fatal("the normal listener lost its client certificate requirement")
	}
}
