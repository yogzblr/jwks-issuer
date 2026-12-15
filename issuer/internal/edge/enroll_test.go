package edge_test

import (
	"bytes"
	"fmt"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/yogzblr/jwks-issuer/issuer/internal/secrets"
	"github.com/yogzblr/jwks-issuer/issuer/internal/store"
	"github.com/yogzblr/jwks-issuer/issuer/internal/uuidx"
)

// R-01: the registry gate. Every way of not being registered gives the same 403 and never counts or burns the key.
func TestR01RegistryGate(t *testing.T) {
	h := newHarness(t, nil)
	h.seed()
	single := h.newKey("single", "payments", "k8", 1, nil)
	tenantKey := h.newKey("tenant", "payments", "k8", 5, nil)

	unregistered := h.newCert("unregistered")
	otherIssuer := h.newCert("other-issuer")
	h.mustAdmin("POST", "/client-certs", M{"issuer_id": "deadbeef", "serial": otherIssuer.ID.Serial, "tenant_id": "payments", "not_after": h.clk.Now().Add(time.Hour).Format(time.RFC3339)}, 201)
	disabled, revoked, expired := h.newCert("disabled"), h.newCert("revoked"), h.newCert("expired")
	for _, c := range []cert{disabled, revoked, expired} {
		h.register(c, "payments", "single", nil)
	}
	h.mustAdmin("PATCH", fmt.Sprintf("/client-certs/%s/%s", disabled.ID.IssuerID, disabled.ID.Serial), M{"status": "disabled"}, 200)
	h.mustAdmin("PATCH", fmt.Sprintf("/client-certs/%s/%s", revoked.ID.IssuerID, revoked.ID.Serial), M{"status": "revoked"}, 200)
	h.mustAdmin("PATCH", fmt.Sprintf("/client-certs/%s/%s", expired.ID.IssuerID, expired.ID.Serial), M{"not_after": h.clk.Now().Add(-time.Second).Format(time.RFC3339)}, 200)

	var ref []byte
	for name, c := range map[string]cert{"unregistered": unregistered, "other issuer": otherIssuer, "disabled": disabled, "revoked": revoked, "expired": expired} {
		for _, key := range []string{single, tenantKey} {
			r := h.enroll(c, key, uuidx.New4())
			if r.Status != 403 {
				t.Errorf("%s: %d %s", name, r.Status, r.Body)
			}
			if ref == nil {
				ref = r.Body
			}
			if !bytes.Equal(r.Body, ref) {
				t.Errorf("%s: body differs: %q", name, r.Body)
			}
		}
	}
	if k := h.keyByToken(tenantKey); k.UsedCount != 0 {
		t.Fatalf("tenant key counted: %+v", k)
	}
	if k := h.keyByToken(single); k.Status != "active" || k.UsedCount != 0 {
		t.Fatalf("single key burned: %+v", k)
	}
	if h.agentCount() != 0 {
		t.Fatal("an agent was created")
	}
	// The registry is checked before the key: even an unknown key gives the registry's 403, never a 401 that
	// would confirm the certificate is registered.
	if r := h.enroll(unregistered, secrets.NewEnrollmentKey(), uuidx.New4()); r.Status != 403 {
		t.Fatalf("unregistered with unknown key: %d", r.Status)
	}
	if r := h.enroll(disabled, secrets.NewEnrollmentKey(), uuidx.New4()); r.Status != 403 {
		t.Fatalf("disabled with unknown key: %d", r.Status)
	}
}

// R-02: the tenant comes from the registry only.
func TestR02TenantFromRegistryOnly(t *testing.T) {
	h := newHarness(t, nil)
	h.seed()
	h.mustAdmin("POST", "/tenants", M{"id": "retail", "default_endpoints": []string{"shop"}}, 201)
	h.mustAdmin("POST", "/endpoints", M{"id": "shop", "tenant_id": "retail", "cluster": "k8", "shared": true}, 201)
	// Subject OU says retail, the registry says payments.
	c := h.ca.Issue(testIssue("agent-c", "retail"))
	cc := h.certFromIssued(c)
	h.register(cc, "payments", "single", nil)
	key := h.newKey("single", "payments", "k8", 1, nil)
	r := h.enroll(cc, key, uuidx.New4(), func(q *req) {
		q.headers = map[string]string{"X-Piko-Tenant-Id": "retail", "X-Piko-Endpoint-Id": "shop"}
		q.body = M{"agent_uuid": uuidx.New4(), "tenant_id": "retail", "tenant": "retail", "endpoints": []string{"shop"}, "agent_kind": "replicated"}
	})
	if r.Status != 200 {
		t.Fatalf("%d %s", r.Status, r.Body)
	}
	j := r.JSON(t)
	if j["tenant_id"] != "payments" || j["agent_kind"] != "single" {
		t.Fatalf("the request changed the outcome: %v", j)
	}
	ag, _ := h.agent(j["agent_id"].(string))
	if ag.TenantID != "payments" || strings.Join(ag.Endpoints, ",") != "orders-api" {
		t.Fatalf("%+v", ag)
	}
	// A key whose tenant differs from the registry tenant: 403, not counted.
	retailKey := h.newKey("tenant", "retail", "k8", 3, nil)
	pc := h.newCert("payments-agent")
	h.register(pc, "payments", "single", nil)
	if r := h.enroll(pc, retailKey, uuidx.New4()); r.Status != 403 {
		t.Fatalf("%d", r.Status)
	}
	if k := h.keyByToken(retailKey); k.UsedCount != 0 {
		t.Fatalf("counted: %+v", k)
	}
}

// R-03 and S-04: tenant key limits, exact counting under concurrency, expiry, revoke, CIDRs.
func TestR03TenantKeyLimits(t *testing.T) {
	h := newHarness(t, nil)
	h.seed()
	key := h.newKey("tenant", "payments", "k8", 3, nil)
	var certs []cert
	for i := 0; i < 5; i++ {
		c := h.newCert(fmt.Sprintf("agent-%d", i))
		h.register(c, "payments", "single", nil)
		certs = append(certs, c)
	}
	for i := 0; i < 3; i++ {
		if r := h.enroll(certs[i], key, uuidx.New4()); r.Status != 200 {
			t.Fatalf("use %d: %d %s", i+1, r.Status, r.Body)
		}
	}
	over := h.enroll(certs[3], key, uuidx.New4())
	unknown := h.enroll(certs[4], secrets.NewEnrollmentKey(), uuidx.New4())
	if over.Status != 401 || unknown.Status != 401 || !bytes.Equal(over.Body, unknown.Body) {
		t.Fatalf("exhausted vs unknown: %d %q / %d %q", over.Status, over.Body, unknown.Status, unknown.Body)
	}
	if k := h.keyByToken(key); k.UsedCount != 3 || k.Status != "used" {
		t.Fatalf("%+v", k)
	}

	// Concurrency: max_uses + 5 distinct registered certificates, exactly max_uses succeed.
	const maxUses, workers = 6, 11
	ckey := h.newKey("tenant", "payments", "k8", maxUses, nil)
	var cs []cert
	for i := 0; i < workers; i++ {
		c := h.newCert(fmt.Sprintf("conc-%d", i))
		h.register(c, "payments", "single", nil)
		cs = append(cs, c)
	}
	var ok, refused atomic.Int64
	var wg sync.WaitGroup
	start := make(chan struct{})
	for _, c := range cs {
		wg.Add(1)
		go func() {
			defer wg.Done()
			<-start
			switch r := h.enroll(c, ckey, uuidx.New4()); r.Status {
			case 200:
				ok.Add(1)
			case 401:
				refused.Add(1)
			default:
				t.Errorf("unexpected %d %s", r.Status, r.Body)
			}
		}()
	}
	close(start)
	wg.Wait()
	if ok.Load() != maxUses || refused.Load() != workers-maxUses {
		t.Fatalf("ok=%d refused=%d", ok.Load(), refused.Load())
	}
	if k := h.keyByToken(ckey); k.UsedCount != maxUses {
		t.Fatalf("used_count %d, want %d", k.UsedCount, maxUses)
	}

	// Expiry on the fake clock: usable until the exact expiry, refused from then on with the unknown-key answer.
	ekey := h.newKey("tenant", "payments", "k8", 5, M{"ttl": "20m"})
	c1, c2 := h.newCert("exp-1"), h.newCert("exp-2")
	h.register(c1, "payments", "single", nil)
	h.register(c2, "payments", "single", nil)
	h.clk.Advance(20*time.Minute - time.Second)
	if r := h.enroll(c1, ekey, uuidx.New4()); r.Status != 200 {
		t.Fatalf("one second before expiry: %d %s", r.Status, r.Body)
	}
	h.clk.Advance(time.Second)
	if r := h.enroll(c2, ekey, uuidx.New4()); r.Status != 401 || !bytes.Equal(r.Body, unknown.Body) {
		t.Fatalf("at expiry: %d %s", r.Status, r.Body)
	}

	// Revoke.
	rkey := h.newKey("tenant", "payments", "k8", 5, nil)
	id := h.keyByToken(rkey).ID
	h.mustAdmin("DELETE", "/enrollment-tokens/"+id, nil, 200)
	c3 := h.newCert("rev-1")
	h.register(c3, "payments", "single", nil)
	if r := h.enroll(c3, rkey, uuidx.New4()); r.Status != 401 {
		t.Fatalf("revoked key: %d", r.Status)
	}

	// Source CIDRs: inside works, outside and a missing or malformed X-Real-IP are refused without counting.
	ckey2 := h.newKey("tenant", "payments", "k8", 5, M{"source_cidrs": []string{"203.0.113.0/24"}})
	c4, c5, c6 := h.newCert("cidr-1"), h.newCert("cidr-2"), h.newCert("cidr-3")
	for _, c := range []cert{c4, c5, c6} {
		h.register(c, "payments", "single", nil)
	}
	if r := h.enroll(c4, ckey2, uuidx.New4(), func(q *req) { q.realIP = "198.51.100.9" }); r.Status != 401 {
		t.Fatalf("outside the CIDR: %d", r.Status)
	}
	if r := h.enroll(c4, ckey2, uuidx.New4(), func(q *req) { q.omit = []string{"X-Real-IP"}; q.realIP = "x" }); r.Status != 401 {
		t.Fatalf("no source address: %d", r.Status)
	}
	if r := h.enroll(c4, ckey2, uuidx.New4(), func(q *req) { q.headers = map[string]string{"X-Real-IP": "not-an-ip"} }); r.Status != 401 {
		t.Fatalf("bad source address: %d", r.Status)
	}
	if k := h.keyByToken(ckey2); k.UsedCount != 0 {
		t.Fatalf("counted: %+v", k)
	}
	if r := h.enroll(c5, ckey2, uuidx.New4(), func(q *req) { q.realIP = "203.0.113.77" }); r.Status != 200 {
		t.Fatalf("inside the CIDR: %d %s", r.Status, r.Body)
	}
	// Cluster must equal the key's cluster; a key for another cluster is a 403 and not counted.
	akey := h.newKey("tenant", "payments", "agent", 2, nil)
	if r := h.enroll(c6, akey, uuidx.New4()); r.Status != 403 {
		t.Fatalf("cluster mismatch: %d", r.Status)
	}
	if k := h.keyByToken(akey); k.UsedCount != 0 {
		t.Fatal("counted")
	}
}

// R-04: UUID rules.
func TestR04UUID(t *testing.T) {
	h := newHarness(t, nil)
	h.seed()
	key := h.newKey("tenant", "payments", "k8", 20, nil)
	c := h.newCert("agent-a")
	h.register(c, "payments", "single", nil)
	for name, u := range map[string]string{
		"nil": "00000000-0000-0000-0000-000000000000", "version 1": "6ba7b810-9dad-11d1-80b4-00c04fd430c8",
		"uppercase": strings.ToUpper(uuidx.New4()), "truncated": uuidx.New4()[:30], "not a uuid": "agent-a", "braces": "{" + uuidx.New4() + "}",
	} {
		if r := h.enroll(c, key, u); r.Status != 400 {
			t.Errorf("%s: %d", name, r.Status)
		}
	}
	if r := h.enroll(c, key, ""); r.Status != 400 { // required for tenant keys
		t.Errorf("missing uuid: %d", r.Status)
	}
	if k := h.keyByToken(key); k.UsedCount != 0 || h.agentCount() != 0 {
		t.Fatal("a refused UUID counted or created something")
	}
	// An unknown key wins over a bad UUID (the key is checked first): 401, not 400.
	if r := h.enroll(c, secrets.NewEnrollmentKey(), "bad"); r.Status != 401 {
		t.Fatalf("%d", r.Status)
	}
	// A UUID already bound to another certificate: 403, nothing changes.
	a := h.enrollAgent("first", "payments", "single", nil)
	before := h.keyByToken(key).UsedCount
	agentBefore, _ := h.agent(a.id)
	if r := h.enroll(c, key, a.id); r.Status != 403 {
		t.Fatalf("uuid conflict: %d %s", r.Status, r.Body)
	}
	agentAfter, _ := h.agent(a.id)
	if h.keyByToken(key).UsedCount != before || agentBefore.UpdatedAt != agentAfter.UpdatedAt || agentAfter.CertSerial != a.cert.ID.Serial {
		t.Fatal("a UUID conflict changed state")
	}
	if h.tokenCall(a.cert, a.cred).Status != 200 {
		t.Fatal("the legitimate agent was affected")
	}
	var found bool
	for _, row := range h.audit() {
		if row.ReasonCode == "uuid_conflict" {
			found = true
		}
	}
	if !found {
		t.Fatal("uuid_conflict not in the audit")
	}
	// A valid UUID v7 is accepted.
	if r := h.enroll(c, key, uuidx.New7(h.clk.Now())); r.Status != 200 {
		t.Fatalf("v7: %d %s", r.Status, r.Body)
	}
}

// R-05: one certificate, one agent.
func TestR05OneCertificateOneAgent(t *testing.T) {
	h := newHarness(t, nil)
	h.seed()
	c := h.newCert("replicated-agent")
	h.register(c, "payments", "replicated", nil)
	key := h.newKey("tenant", "payments", "k8", 40, nil)
	id := uuidx.New4()
	r := h.enroll(c, key, id)
	if r.Status != 200 {
		t.Fatalf("%d %s", r.Status, r.Body)
	}
	cred := r.JSON(t)["credential"].(string)
	used := h.keyByToken(key).UsedCount
	// Same or another UUID, same certificate: 409 with agent_kind, credential unchanged, key not counted.
	for _, u := range []string{id, uuidx.New4()} {
		r := h.enroll(c, key, u)
		if r.Status != 409 || strings.TrimSpace(string(r.Body)) != `{"error":"already_enrolled","agent_kind":"replicated"}` {
			t.Fatalf("%d %s", r.Status, r.Body)
		}
	}
	if h.keyByToken(key).UsedCount != used {
		t.Fatal("a 409 counted a use")
	}
	if h.tokenCall(c, cred).Status != 200 {
		t.Fatal("the stored credential changed")
	}
	// 10 concurrent enrollments with the same certificate and UUID: exactly one 200 and nine 409.
	c2 := h.newCert("racing")
	h.register(c2, "payments", "single", nil)
	rid := uuidx.New4()
	var wins, conflicts atomic.Int64
	var wg sync.WaitGroup
	start := make(chan struct{})
	for i := 0; i < 10; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			<-start
			switch r := h.enroll(c2, key, rid); r.Status {
			case 200:
				wins.Add(1)
			case 409:
				conflicts.Add(1)
			default:
				t.Errorf("unexpected %d %s", r.Status, r.Body)
			}
		}()
	}
	close(start)
	wg.Wait()
	if wins.Load() != 1 || conflicts.Load() != 9 {
		t.Fatalf("wins=%d conflicts=%d", wins.Load(), conflicts.Load())
	}
	if got := h.keyByToken(key).UsedCount; got != used+1 {
		t.Fatalf("used_count %d, want %d", got, used+1)
	}
	// A single key used once is used: the lost-response retry with the same single key is a 401, documented:
	// the operator uses reset-enrollment (single agents) or the agent waits for its sibling's credential (replicated).
	s1 := h.newKey("single", "payments", "k8", 1, nil)
	c3 := h.newCert("lost-response")
	h.register(c3, "payments", "single", nil)
	if h.enroll(c3, s1, uuidx.New4()).Status != 200 {
		t.Fatal("first")
	}
	if r := h.enroll(c3, s1, uuidx.New4()); r.Status != 401 {
		t.Fatalf("retry with a used single key: %d", r.Status)
	}
	if r := h.enroll(c3, key, uuidx.New4()); r.Status != 409 {
		t.Fatalf("retry with another valid key: %d", r.Status)
	}
}

// R-06: reset-enrollment.
func TestR06ResetEnrollment(t *testing.T) {
	h := newHarness(t, nil)
	h.seed()
	a := h.enrollAgent("lost-volume", "payments", "single", nil)
	h.mustAdmin("POST", "/agents/"+a.id+"/reset-enrollment", nil, 200)
	if r := h.tokenCall(a.cert, a.cred); r.Status != 401 {
		t.Fatalf("old credential after reset: %d", r.Status)
	}
	key := h.newKey("single", "payments", "k8", 1, nil)
	r := h.enroll(a.cert, key, uuidx.New4())
	if r.Status != 200 {
		t.Fatalf("re-enrollment: %d %s", r.Status, r.Body)
	}
	newCred := r.JSON(t)["credential"].(string)
	if newCred == a.cred || h.tokenCall(a.cert, newCred).Status != 200 || h.tokenCall(a.cert, a.cred).Status != 401 {
		t.Fatal("old credential still works or new one does not")
	}
	var acts []string
	for _, row := range h.audit() {
		acts = append(acts, row.Action)
	}
	if !strings.Contains(strings.Join(acts, ","), "agent.reset_enrollment") {
		t.Fatalf("reset not audited: %v", acts)
	}
}

// R-08: endpoints come from the registry row or the tenant default only; a non-shared endpoint cannot go to two agents.
func TestR08Endpoints(t *testing.T) {
	h := newHarness(t, nil)
	h.mustAdmin("POST", "/tenants", M{"id": "payments", "default_endpoints": []string{"solo"}}, 201)
	h.mustAdmin("POST", "/endpoints", M{"id": "solo", "tenant_id": "payments", "cluster": "k8"}, 201)
	h.mustAdmin("POST", "/endpoints", M{"id": "pool", "tenant_id": "payments", "cluster": "k8", "shared": true}, 201)
	h.mustAdmin("POST", "/endpoints", M{"id": "dead", "tenant_id": "payments", "cluster": "k8"}, 201)
	h.mustAdmin("PATCH", "/endpoints/dead", M{"status": "revoked"}, 200)
	h.mustAdmin("POST", "/tenants", M{"id": "retail"}, 201)
	h.mustAdmin("POST", "/endpoints", M{"id": "foreign", "tenant_id": "retail", "cluster": "k8"}, 201)
	// The request cannot choose endpoints: the body is ignored.
	a := h.newCert("a")
	h.register(a, "payments", "single", nil) // tenant default: solo
	k := h.newKey("tenant", "payments", "k8", 20, nil)
	r := h.enroll(a, k, uuidx.New4(), func(q *req) { q.body = M{"agent_uuid": uuidx.New4(), "endpoints": []string{"pool"}} })
	if r.Status != 200 {
		t.Fatalf("%d %s", r.Status, r.Body)
	}
	cl, _ := h.strict("piko-k8").Verify(r.JSON(t)["access_token"].(string))
	if strings.Join(cl.Endpoints, ",") != "solo" {
		t.Fatalf("the request changed the endpoints: %v", cl.Endpoints)
	}
	// A second, different agent cannot take the same non-shared endpoint (tenant default).
	b := h.newCert("b")
	h.register(b, "payments", "single", nil)
	if r := h.enroll(b, k, uuidx.New4()); r.Status != 403 {
		t.Fatalf("endpoint conflict: %d", r.Status)
	}
	var reason string
	for _, row := range h.audit() {
		if row.Action == "enroll" && row.Result == "denied" {
			reason = row.ReasonCode
		}
	}
	if reason != "endpoint_conflict" {
		t.Fatalf("reason %q", reason)
	}
	if h.agentCount() != 1 {
		t.Fatal("the refused enrollment left an agent behind")
	}
	// A shared endpoint is fine for two agents; a revoked one is dropped; a foreign tenant's endpoint is refused.
	c, d, e, f := h.newCert("c"), h.newCert("d"), h.newCert("e"), h.newCert("f")
	h.register(c, "payments", "single", []string{"pool"})
	h.register(d, "payments", "single", []string{"pool", "dead"})
	h.register(e, "payments", "single", []string{"foreign"})
	h.register(f, "payments", "single", []string{"dead"})
	for _, x := range []cert{c, d} {
		if r := h.enroll(x, k, uuidx.New4()); r.Status != 200 {
			t.Fatalf("shared endpoint: %d %s", r.Status, r.Body)
		}
	}
	if r := h.enroll(e, k, uuidx.New4()); r.Status != 403 {
		t.Fatalf("foreign endpoint: %d", r.Status)
	}
	if r := h.enroll(f, k, uuidx.New4()); r.Status != 403 {
		t.Fatalf("only a revoked endpoint: %d", r.Status)
	}
	// A registry row with no endpoint in the enrolled cluster is refused (nothing to put in the token).
	g := h.newCert("g")
	h.mustAdmin("POST", "/endpoints", M{"id": "agent-side", "tenant_id": "payments", "cluster": "agent", "shared": true}, 201)
	h.register(g, "payments", "single", []string{"agent-side"})
	if r := h.enroll(g, k, uuidx.New4()); r.Status != 403 {
		t.Fatalf("no endpoint in the cluster: %d", r.Status)
	}
}

// R-09: with ENROLLMENT_MODES=single a tenant key is indistinguishable from an unknown key.
func TestR09TenantKeyWhileModeOff(t *testing.T) {
	h := newHarness(t, nil) // tenant mode on: create the key, then restart the server with the mode off
	h.seed()
	key := h.newKey("tenant", "payments", "k8", 5, nil)
	h2 := newHarnessOnSameDB(t, h, map[string]string{"ENROLLMENT_MODES": "single"})
	c := h2.newCert("agent-a")
	h2.register(c, "payments", "single", nil)
	r := h2.enroll(c, key, uuidx.New4())
	u := h2.enroll(c, secrets.NewEnrollmentKey(), uuidx.New4())
	if r.Status != 401 || u.Status != 401 || !bytes.Equal(r.Body, u.Body) {
		t.Fatalf("%d %q vs %d %q", r.Status, r.Body, u.Status, u.Body)
	}
	if k := h2.keyByToken(key); k.UsedCount != 0 {
		t.Fatal("counted")
	}
}

// S-04: single key lifecycle: redeem once, concurrent redemptions have one winner, revoke, the key never appears in logs.
func TestS04SingleKeyRedemption(t *testing.T) {
	h := newHarness(t, nil)
	h.seed()
	key := h.newKey("single", "payments", "k8", 1, nil)
	var certs []cert
	for i := 0; i < 8; i++ {
		c := h.newCert(fmt.Sprintf("racer-%d", i))
		h.register(c, "payments", "single", nil)
		certs = append(certs, c)
	}
	var wins, losses atomic.Int64
	var wg sync.WaitGroup
	start := make(chan struct{})
	for _, c := range certs {
		wg.Add(1)
		go func() {
			defer wg.Done()
			<-start
			switch r := h.enroll(c, key, uuidx.New4()); r.Status {
			case 200:
				wins.Add(1)
			case 401:
				losses.Add(1)
			default:
				t.Errorf("unexpected %d", r.Status)
			}
		}()
	}
	close(start)
	wg.Wait()
	if wins.Load() != 1 || losses.Load() != 7 {
		t.Fatalf("wins=%d losses=%d", wins.Load(), losses.Load())
	}
	if h.agentCount() != 1 {
		t.Fatalf("%d agents", h.agentCount())
	}
	// Single key with a pre-assigned agent id: the UUID is optional and must match if sent.
	pre := uuidx.New4()
	pk := h.newKey("single", "payments", "k8", 1, M{"agent_id": pre})
	c := h.newCert("pre")
	h.register(c, "payments", "single", nil)
	if r := h.enroll(c, pk, uuidx.New4()); r.Status != 403 {
		t.Fatalf("a UUID that differs from the pre-assigned id: %d", r.Status)
	}
	if h.keyByToken(pk).UsedCount != 0 {
		t.Fatal("counted")
	}
	r := h.enroll(c, pk, "")
	if r.Status != 200 || r.JSON(t)["agent_id"] != pre {
		t.Fatalf("%d %s", r.Status, r.Body)
	}
	// The key and the credential never appear in logs, audit rows or events.
	cred := r.JSON(t)["credential"].(string)
	dump := h.logs.String() + string(mustJSON(h.audit()))
	for _, secret := range []string{key, pk, cred, key[4:], pk[4:], cred[4:]} {
		if strings.Contains(dump, secret) {
			t.Fatalf("secret material found in logs or audit: %.12s...", secret)
		}
	}
}

// A-01 and fail-closed behaviour.
func TestA01AuditFailClosedAndOpen(t *testing.T) {
	for _, mode := range []string{"closed", "open"} {
		t.Run(mode, func(t *testing.T) {
			h := newHarness(t, map[string]string{"AUDIT_FAIL_MODE": mode})
			h.seed()
			a := h.enrollAgent("agent-a", "payments", "single", nil)
			schema := h.db.Pool.Config().ConnConfig.RuntimeParams["search_path"]
			m := h.env.Migrate(t)
			if _, err := m.Exec(ctx, `ALTER TABLE `+schema+`.audit ADD CONSTRAINT no_edge_audit CHECK (actor <> 'agent') NOT VALID`); err != nil {
				t.Fatal(err)
			}
			// Refresh.
			r := h.tokenCall(a.cert, a.cred)
			if mode == "closed" && (r.Status != 503 || bytes.Contains(r.Body, []byte("access_token"))) {
				t.Fatalf("closed: %d %s", r.Status, r.Body)
			}
			if mode == "open" && r.Status != 200 {
				t.Fatalf("open: %d %s", r.Status, r.Body)
			}
			// Enrollment.
			c := h.newCert("new")
			h.register(c, "payments", "single", nil)
			key := h.newKey("single", "payments", "k8", 1, nil)
			before := h.agentCount()
			er := h.enroll(c, key, uuidx.New4())
			if mode == "closed" {
				if er.Status != 503 || h.agentCount() != before || h.keyByToken(key).UsedCount != 0 {
					t.Fatalf("closed enroll: %d %s agents=%d", er.Status, er.Body, h.agentCount())
				}
			} else if er.Status != 200 || h.agentCount() != before+1 {
				t.Fatalf("open enroll: %d %s", er.Status, er.Body)
			}
			if got := h.counter("issuer_audit_write_failures_total"); got < 1 {
				t.Fatalf("issuer_audit_write_failures_total = %v, want at least 1", got)
			}
			if !strings.Contains(h.logs.String(), "audit write failed") {
				t.Fatal("not logged")
			}
		})
	}
}

// Dependencies down: 503 and nothing issued; recovery without restart.
func TestDependenciesDown(t *testing.T) {
	h := newHarness(t, nil)
	h.seed()
	a := h.enrollAgent("agent-a", "payments", "single", nil)
	// OpenBao down: no token, no fallback to a local key.
	h.bao.SetDown(true)
	r := h.tokenCall(a.cert, a.cred)
	if r.Status != 503 || bytes.Contains(r.Body, []byte("access_token")) || r.Header.Get("Content-Type") != "application/json" {
		t.Fatalf("%d %s", r.Status, r.Body)
	}
	c := h.newCert("b")
	h.register(c, "payments", "single", nil)
	key := h.newKey("single", "payments", "k8", 1, nil)
	if er := h.enroll(c, key, uuidx.New4()); er.Status != 503 {
		t.Fatalf("enroll with OpenBao down: %d", er.Status)
	}
	if k := h.keyByToken(key); k.UsedCount != 0 || k.Status != "active" {
		t.Fatalf("the key was burned by a signing failure: %+v", k)
	}
	h.bao.SetDown(false)
	if h.tokenCall(a.cert, a.cred).Status != 200 || h.enroll(c, key, uuidx.New4()).Status != 200 {
		t.Fatal("no recovery after OpenBao came back")
	}
	// A wrong signature from OpenBao is never turned into a token.
	h.bao.BadSignature.Store(true)
	if r := h.tokenCall(a.cert, a.cred); r.Status != 503 {
		t.Fatalf("bad signature: %d", r.Status)
	}
	h.bao.BadSignature.Store(false)
	// Database down.
	bad, err := store.Open(ctx, "postgres://piko_issuer:x@127.0.0.1:1/piko_issuer?sslmode=disable&connect_timeout=2", "")
	if err != nil {
		t.Fatal(err)
	}
	defer bad.Close()
	h.edge.DB = bad
	if r := h.tokenCall(a.cert, a.cred); r.Status != 503 {
		t.Fatalf("database down: %d %s", r.Status, r.Body)
	}
}

// Control 6: throttling applies to failures only and never blocks a valid credential.
func TestRateLimitNeverBlocksValidRenewals(t *testing.T) {
	h := newHarness(t, map[string]string{"RATE_LIMIT_MAX_FAILURES": "5", "RATE_LIMIT_WINDOW": "1m"})
	h.seed()
	a := h.enrollAgent("agent-a", "payments", "single", nil)
	// A burst of bad credentials from the same source and the same credential prefix.
	bad := secrets.NewCredential()
	var limited int
	for i := 0; i < 20; i++ {
		r := h.tokenCall(a.cert, bad)
		if r.Status == 429 {
			limited++
			if r.Header.Get("Retry-After") == "" || strings.TrimSpace(string(r.Body)) != `{"error":"rate_limited"}` {
				t.Fatalf("429: %v %s", r.Header, r.Body)
			}
		} else if r.Status != 401 {
			t.Fatalf("%d", r.Status)
		}
	}
	if limited == 0 {
		t.Fatal("failures were never throttled")
	}
	// Valid renewals from the same source keep working, however many failures came before.
	for i := 0; i < 20; i++ {
		if r := h.tokenCall(a.cert, a.cred); r.Status != 200 {
			t.Fatalf("valid renewal %d blocked: %d %s", i, r.Status, r.Body)
		}
	}
	// Another credential from the same source is a different key: still answered 401, not 429.
	if r := h.tokenCall(a.cert, secrets.NewCredential()); r.Status == 429 {
		// keys are (source, prefix 12): a different random value has a different prefix
		t.Fatal("an unrelated bad credential was throttled by another's failures")
	}
	// The window ends: failures are answered 401 again.
	h.clk.Advance(61 * time.Second)
	if r := h.tokenCall(a.cert, bad); r.Status != 401 {
		t.Fatalf("after the window: %d", r.Status)
	}
	// Per agent: a disabled agent that keeps asking is throttled by agent id, a valid one is not affected.
	b := h.enrollAgent("agent-b", "payments", "single", nil)
	h.mustAdmin("PATCH", "/agents/"+b.id, M{"status": "disabled"}, 200)
	saw429 := false
	for i := 0; i < 10; i++ {
		if h.tokenCall(b.cert, b.cred).Status == 429 {
			saw429 = true
		}
	}
	if !saw429 {
		t.Fatal("repeated failures of one agent were not throttled")
	}
	if r := h.tokenCall(a.cert, a.cred); r.Status != 200 {
		t.Fatalf("another agent affected: %d", r.Status)
	}
	h.mustAdmin("PATCH", "/agents/"+b.id, M{"status": "active"}, 200)
	if r := h.tokenCall(b.cert, b.cred); r.Status != 200 {
		t.Fatalf("a re-enabled agent with a valid credential must not be throttled: %d", r.Status)
	}
}

// Nothing secret reaches a response (other than the one that delivers it), a log line or an audit row.
func TestNoSecretsAnywhere(t *testing.T) {
	h := newHarness(t, nil)
	h.seed()
	a := h.enrollAgent("agent-a", "payments", "single", nil)
	var tokens []string
	var responses []string
	for i := 0; i < 3; i++ {
		r := h.tokenCall(a.cert, a.cred)
		tokens = append(tokens, r.JSON(t)["access_token"].(string))
	}
	// Failing requests carry credentials too.
	wrong := secrets.NewCredential()
	badKey := secrets.NewEnrollmentKey()
	for _, r := range []resp{h.tokenCall(a.cert, wrong), h.enroll(h.newCert("x"), badKey, uuidx.New4()), h.tokenCall(a.cert, a.cred, func(q *req) { q.cluster = "mars" })} {
		responses = append(responses, string(r.Body))
	}
	dump := h.logs.String() + string(mustJSON(h.audit())) + strings.Join(responses, "\n")
	for name, secret := range map[string]string{"credential": a.cred, "wrong credential": wrong, "bad key": badKey, "enroll token": a.tk,
		"token 1": tokens[0], "token 2": tokens[1], "token sig": strings.Split(tokens[2], ".")[2], "token claims": strings.Split(tokens[2], ".")[1]} {
		if strings.Contains(dump, secret) {
			t.Errorf("%s found in logs, audit rows or error bodies", name)
		}
		if len(secret) > 24 && strings.Contains(dump, secret[len(secret)-24:]) {
			t.Errorf("tail of %s found", name)
		}
	}
	// The metrics never carry an id either.
	mf, _ := h.metrics.Registry.Gather()
	for _, f := range mf {
		for _, m := range f.Metric {
			for _, l := range m.Label {
				if strings.Contains(l.GetValue(), a.id) || strings.Contains(l.GetValue(), "payments") {
					t.Errorf("metric %s has an identifying label %s=%s", f.GetName(), l.GetName(), l.GetValue())
				}
			}
		}
	}
}

// DEV_MODE: CERT_TENANT_SOURCE=subject_ou works without a registry row (tests only).
func TestDevModeSubjectOU(t *testing.T) {
	h := newHarness(t, map[string]string{"DEV_MODE": "true", "CERT_TENANT_SOURCE": "subject_ou"})
	h.seed()
	c := h.certFromIssued(h.ca.Issue(testIssue("dev-agent", "payments")))
	key := h.newKey("single", "payments", "k8", 1, nil)
	r := h.enroll(c, key, uuidx.New4())
	if r.Status != 200 || r.JSON(t)["tenant_id"] != "payments" {
		t.Fatalf("%d %s", r.Status, r.Body)
	}
	// A subject without an OU is refused.
	if r := h.enroll(h.certFromIssued(h.ca.Issue(testIssue("no-ou", ""))), h.newKey("single", "payments", "k8", 1, nil), uuidx.New4()); r.Status != 403 {
		t.Fatalf("%d", r.Status)
	}
}

// The agent's tenant is fixed at enrollment: the registry is not consulted at refresh even if the row disappears from
// under it (cascade disables only through PATCH).
func TestRefreshDoesNotNeedTheRegistryRow(t *testing.T) {
	h := newHarness(t, nil)
	h.seed()
	a := h.enrollAgent("agent-a", "payments", "single", nil)
	if _, err := h.db.Pool.Exec(ctx, `DELETE FROM client_certs`); err != nil {
		t.Fatal(err)
	}
	if r := h.tokenCall(a.cert, a.cred); r.Status != 200 {
		t.Fatalf("%d %s", r.Status, r.Body)
	}
}
