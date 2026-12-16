//go:build e2e

package scenarios

import (
	"context"
	"slices"
	"strings"
	"testing"
	"time"
)

// E-01: Enroll with a one-time token through lb, get a token, open the tunnel for endpoint orders-api, call it through
// the piko-k8 proxy port. Expected: the echo response comes back through the tunnel.
// Supersedes check.sh: "enrollment key created", "agent-a enrolled through lb", "/v1/token through lb ... returns a JWT",
// "every service healthy", "token request through lb ... reaches gateway-sim", "JWKS served to Piko: EC P-256 ES256 keys only", "piko-k8 accepted the issued JWT"; agent-smoke.sh "request crossed
// the tunnel to echo" (against the real issuer instead of a static key).
func TestE01EnrollTokenTunnel(t *testing.T) {
	s := newScenario(t, "E-01")
	s.claimCert("agent-a")
	s.step("every service is healthy and the one-shot jobs exited 0", func(t *testing.T) { checkServices(t) })
	var a *agent
	var cred, agentID string
	start := time.Now()
	s.step("enroll with a one-time key and open the tunnel", func(t *testing.T) {
		k := s.newKey(nil)
		a = s.startAgent(agentOpts{cert: "agent-a", endpoint: "orders-api", key: k.Token})
		a.waitTunnel("orders-api")
		s.res.Measure("container start to first 200: %s", secs(time.Since(start)))
		if used, status := keyUses(t, k.ID); used != 1 || status != "used" {
			t.Fatalf("key used_count=%d status=%s, want 1 used", used, status)
		}
		cred, agentID = volumeFile(t, a.volume, "credential"), volumeFile(t, a.volume, "credential.uuid")
		rows := agentsOf(t, "agent-a")
		if len(rows) != 1 || rows[0].ID != agentID || rows[0].TenantID != "payments" {
			t.Fatalf("agents rows for agent-a: %+v", rows)
		}
	})
	s.step("echo answers through the tunnel", func(t *testing.T) {
		status, body, err := proxyGet(context.Background(), proxyK8, "orders-api", "/hello/e01")
		if err != nil || status != 200 || !strings.Contains(body, `"marker":"echo-backend-v1"`) || !strings.Contains(body, `"path":"/hello/e01"`) {
			t.Fatalf("status %d err %v", status, err)
		}
	})
	s.step("token claims", func(t *testing.T) {
		r := must(t, tokenCall(t, "agent-a", "k8", cred, nil), 200, "token call")
		tok := r.str("access_token")
		h, c, err := DecodeJWT(tok)
		if err != nil {
			t.Fatal(err)
		}
		if h.Alg != "ES256" || h.Typ != "at+jwt" || h.Kid == "" {
			t.Errorf("header %+v", h)
		}
		if c.Iss != "https://issuer.piko.test" || !slices.Equal(c.Audience(), []string{"piko-k8"}) {
			t.Errorf("iss %q aud %v", c.Iss, c.Audience())
		}
		if c.ClientID != agentID {
			t.Errorf("client_id %q, agent %q", c.ClientID, agentID)
		}
		if c.Piko.TenantID != "payments" && c.Raw["tenant"] != "payments" && c.Raw["tenant_id"] != "payments" {
			t.Errorf("no tenant payments in the claims: keys %v", claimKeys(c))
		}
		if len(c.Piko.Endpoints) == 0 || !slices.Contains(c.Piko.Endpoints, "orders-api") {
			t.Errorf("piko.endpoints %v", c.Piko.Endpoints)
		}
		if life := time.Duration(c.Exp-c.Iat) * time.Second; life != tokenLifetime {
			t.Errorf("lifetime %s", life)
		}
		keys := jwks(t)
		if err := VerifyES256(tok, keys); err != nil {
			t.Error(err)
		}
		for _, k := range keys {
			if k.Kty != "EC" || k.Crv != "P-256" || k.Alg != "ES256" {
				t.Errorf("JWKS key %s is %s %s %s", k.Kid, k.Kty, k.Crv, k.Alg)
			}
		}
		s.res.Note("claims checked: iss, aud, typ, alg, client_id, tenant, piko.endpoints, kid found in JWKS and signature verified")
	})
}

func claimKeys(c Claims) []string {
	var k []string
	for n := range c.Raw {
		k = append(k, n)
	}
	slices.Sort(k)
	return k
}

func checkServices(t *testing.T) {
	t.Helper()
	out, err := dc.Run("ps", "-a", "--format", "{{.Service}}|{{.State}}|{{.Health}}|{{.ExitCode}}")
	if err != nil {
		t.Fatal(err)
	}
	for _, l := range strings.Split(strings.TrimSpace(out), "\n") {
		f := strings.Split(l, "|")
		switch f[0] {
		case "certgen", "flyway", "openbao-init", "seed":
			if f[1] != "exited" || f[3] != "0" {
				t.Errorf("one-shot job: %s", l)
			}
		default:
			if f[1] != "running" || f[2] != "healthy" {
				t.Errorf("service: %s", l)
			}
		}
	}
}

// E-02: Renewal: run across at least three token lifetimes. Expected: the tunnel works throughout; measure the longest
// gap; no reconnect storm. Bounds (K-5): no gap longer than 2 s, at most 1 failed request per renewal, never a failure
// other than 502 upstream unreachable.
// Supersedes check.sh "real agent enrolled and renewed 3 times" and agent-renewal.sh (which asks for zero non-2xx at
// 1 request per second).
func TestE02RenewalContinuity(t *testing.T) {
	s := newScenario(t, "E-02")
	e := s.enrolledAgent("agent-a", "payments")
	before := e.a.metric(`tunnel_renewals_total`)
	l := steadyLoad(t, e.endpoint)
	const run = 75 * time.Second
	maxUp := 0.0
	for end := time.Now().Add(run); time.Now().Before(end); time.Sleep(500 * time.Millisecond) {
		if v, err := pikoMetric(t, "piko_upstreams_connected_upstreams"); err == nil && v > maxUp {
			maxUp = v
		}
	}
	st := l.Stop()
	renewals := int(e.a.metric("tunnel_renewals_total") - before)
	failures := e.a.metric("tunnel_renew_failures_total")
	s.res.Measure("run %s, 10 req/s: requests=%d failed=%d longest gap %s, renewals=%d, renew failures=%.0f, max upstream sessions seen=%.0f",
		secs(st.Duration), st.Requests, len(st.Failures), st.LongestGap.Round(time.Millisecond), renewals, failures, maxUp)
	s.res.Note("failures: %s", st.FailureSummary())
	if renewals < 4 {
		t.Errorf("%d renewals in %s with a %s lifetime", renewals, run, tokenLifetime)
	}
	// One listener per renewal: a renewal every ~12 s (60 % of 20 s) gives about 6; more than 9 is a storm.
	if renewals > 9 {
		t.Errorf("%d renewals in %s: reconnect storm", renewals, run)
	}
	if failures != 0 {
		t.Errorf("%.0f renewal failures", failures)
	}
	// This agent's one listener, plus the old one during a handoff (other scenarios removed their agents).
	if maxUp > 2 {
		t.Errorf("Piko held %.0f upstream sessions at once", maxUp)
	}
	for _, v := range st.Check(renewals, continuityBounds) {
		t.Error(v)
	}
}

var continuityBounds = HandoffBounds{MaxGap: 2 * time.Second, PerRenewal: 1, MinDistance: 5 * time.Second}

// pikoMetric reads a metric of the piko-k8 admin port.
func pikoMetric(t *testing.T, name string) (float64, error) {
	out, err := dc.Run("exec", "-T", "piko-k8", "wget", "-qO-", "http://127.0.0.1:8002/metrics")
	if err != nil {
		return 0, err
	}
	for _, l := range strings.Split(out, "\n") {
		if f := strings.Fields(l); len(f) == 2 && f[0] == name {
			return parseFloat(f[1])
		}
	}
	return 0, errMetric(name)
}

// E-03: Token for cluster k8 presented to piko-agent. Expected: refused (audience). Also a token for another audience,
// and no token at all (the tenant id alone opens nothing, K-1).
// Supersedes check.sh "an agent with the tenant id but no token is refused by piko-k8".
func TestE03AudienceRefused(t *testing.T) {
	s := newScenario(t, "E-03")
	s.claimCert("agent-a")
	k8ep := s.newEndpoint("k8app", "payments", "k8")
	agtep := s.newEndpoint("agtapp", "payments", "agent")
	s.setRegistry("agent-a", map[string]any{"endpoints": []string{k8ep, agtep}})
	k := s.newKey(nil)
	cred := must(t, enrollCall(t, "agent-a", "k8", k.Token, NewUUID()), 200, "enroll").str("credential")
	k8 := must(t, tokenCall(t, "agent-a", "k8", cred, nil), 200, "k8 token").str("access_token")
	ag := must(t, tokenCall(t, "agent-a", "agent", cred, nil), 200, "agent-cluster token").str("access_token")
	for _, c := range []struct {
		name, cluster, endpoint, jwt string
		ok                           bool
	}{
		{"k8 token at piko-k8 (control)", "k8", k8ep, k8, true},
		{"agent token at piko-agent (control)", "agent", agtep, ag, true},
		{"k8 token at piko-agent", "agent", k8ep, k8, false},
		{"k8 token at piko-agent, agent-cluster endpoint", "agent", agtep, k8, false},
		{"agent token at piko-k8", "k8", agtep, ag, false},
		{"tenant id but no token at piko-k8", "k8", k8ep, "", false},
	} {
		s.step(c.name, func(t *testing.T) {
			r := upgrade(t, "agent-a", c.cluster, c.endpoint, c.jwt)
			if c.ok && r.Status != 101 {
				t.Fatalf("status %d, want 101", r.Status)
			}
			if !c.ok && r.Status != 401 {
				t.Fatalf("status %d, want 401", r.Status)
			}
			s.res.Measure("%s: %d", c.name, r.Status)
		})
	}
}

// E-04: Agent limited to endpoint a tries to serve b. Expected: refused; piko.endpoints is never empty; an agent without
// assignment gets the tenant default, not "all".
// Supersedes check.sh "a JWT without the endpoint in piko.endpoints is refused by Piko".
func TestE04EndpointLimit(t *testing.T) {
	s := newScenario(t, "E-04")
	s.claimCert("agent-a", "agent-e")
	a := s.newEndpoint("a", "payments", "k8")
	b := s.newEndpoint("b", "payments", "k8")
	s.setRegistry("agent-a", map[string]any{"endpoints": []string{a}})

	s.step("a token for a cannot register b", func(t *testing.T) {
		cred := must(t, enrollCall(t, "agent-a", "k8", s.newKey(nil).Token, NewUUID()), 200, "enroll").str("credential")
		tok := must(t, tokenCall(t, "agent-a", "k8", cred, nil), 200, "token").str("access_token")
		_, c, _ := DecodeJWT(tok)
		if !slices.Equal(c.Piko.Endpoints, []string{a}) {
			t.Fatalf("piko.endpoints %v, want only %s", c.Piko.Endpoints, a)
		}
		if r := upgrade(t, "agent-a", "k8", a, tok); r.Status != 101 {
			t.Fatalf("control: a gave %d", r.Status)
		}
		r := upgrade(t, "agent-a", "k8", b, tok)
		if r.Status != 401 && r.Status != 403 {
			t.Fatalf("b gave %d", r.Status)
		}
		s.res.Measure("upgrade for b with a token for a: %d", r.Status)
		// Asking the issuer for b is refused too.
		r = lb(t, "agent-a", "/proxy/k8/v1/token", cred, `{"endpoints":["`+b+`"]}`, nil)
		must(t, r, 403, "token request for b")
		resetAgents(t, "agent-a")
	})
	s.step("the real agent configured for b does not serve it", func(t *testing.T) {
		ag := s.startAgent(agentOpts{cert: "agent-a", endpoint: b, key: s.newKey(nil).Token, args: []string{"--enroll-timeout=20s"}})
		code := ag.waitExit(45 * time.Second)
		if got := proxyStatus(b); got == 200 {
			t.Fatal("endpoint b is served")
		}
		if code != 78 {
			t.Errorf("exit code %d, want 78", code)
		}
		s.res.Measure("agent with --endpoint-id outside its list: exit %d", code)
		resetAgents(t, "agent-a")
	})
	s.step("no assignment on the registry row gives the tenant default", func(t *testing.T) {
		s.setRegistry("agent-e", map[string]any{"endpoints": nil})
		cred := must(t, enrollCall(t, "agent-e", "k8", s.newKey(nil).Token, NewUUID()), 200, "enroll").str("credential")
		tok := must(t, tokenCall(t, "agent-e", "k8", cred, nil), 200, "token").str("access_token")
		_, c, _ := DecodeJWT(tok)
		if !slices.Equal(c.Piko.Endpoints, []string{"orders-api"}) {
			t.Fatalf("piko.endpoints %v, want the tenant default [orders-api]", c.Piko.Endpoints)
		}
		s.res.Note("row without endpoints: piko.endpoints = tenant default [orders-api]")
	})
	s.step("an agent with no endpoint left gets no token", func(t *testing.T) {
		rows := agentsOf(t, "agent-e")
		must(t, svc(t, "svc-admin", "PUT", "/agents/"+rows[0].ID+"/endpoints", map[string]any{"endpoints": []string{}}), 200, "clear endpoints")
		ep := s.newEndpoint("x", "payments", "k8")
		_ = ep
		resetAgents(t, "agent-e")
		tenant := "empty-" + s.sfx
		must(t, svc(t, "svc-admin", "POST", "/tenants", map[string]any{"id": tenant, "name": tenant}), 201, "tenant without default endpoints")
		restore(t, func() { svc(t, "svc-admin", "PATCH", "/tenants/"+tenant, map[string]any{"status": "revoked"}) })
		s.setRegistry("agent-e", map[string]any{"tenant_id": tenant, "endpoints": nil})
		mark := auditMark(t)
		must(t, enrollCall(t, "agent-e", "k8", s.newKey(map[string]any{"tenant_id": tenant}).Token, NewUUID()), 403, "enroll with no endpoint")
		if row, ok := findAudit(auditSince(t, mark), func(r auditRow) bool { return r.Action == "enroll" && r.Result == "denied" }); !ok || row.Reason != "no_endpoints" {
			t.Fatalf("audit reason %q, want no_endpoints", row.Reason)
		}
		s.res.Note("enrollment with nothing to assign: 403 no_endpoints, no token with an empty list")
	})
}
