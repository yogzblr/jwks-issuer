//go:build e2e

package scenarios

import (
	"net/url"
	"os"
	"slices"
	"strings"
	"testing"
	"time"
)

const forbiddenBody = `{"error":"forbidden"}` + "\n"

func composeLogs(t *testing.T, service string) string {
	t.Helper()
	out, err := dc.Run("logs", "--no-color", "--no-log-prefix", service)
	if err != nil {
		t.Fatal(err)
	}
	return out
}

// E-06: Spoofing: send X-LB-*, X-Client-* and X-Piko-Cluster headers from the client; connect without a certificate,
// with the other-CA certificate and an expired certificate. Expected: client values never reach the issuer; no
// certificate, wrong CA or expired is refused at the LB. Includes the agent's header discipline (K-4).
// Supersedes check.sh: "no client certificate refused", "certificate from another CA refused", "expired certificate
// refused", "forged X-LB-* headers without a certificate refused", "edge saw the LB-derived serial", "forged serial never
// appears in the edge log", "X-Piko-Tenant-Id: piko-jwt ... is 403", "matching registry tenant header is 200",
// "shaped like the real agent's is 200", "token request with ... a wrong credential 401".
func TestE06Spoofing(t *testing.T) {
	s := newScenario(t, "E-06")
	s.claimCert("agent-a")
	cred := must(t, enrollCall(t, "agent-a", "k8", s.newKey(nil).Token, NewUUID()), 200, "enroll").str("credential")
	_, serialA := registryKey(t, "agent-a")
	other, err := os.ReadFile(certDir + "/agent-b.pem")
	if err != nil {
		t.Fatal(err)
	}
	forged := map[string]string{
		"X-LB-Client-Verify": "SUCCESS", "X-LB-Client-Serial": "DEADBEEF", "X-LB-Client-Issuer": "CN=forged",
		"X-LB-Client-Subject": "CN=forged", "X-LB-Client-Cert": url.PathEscape(string(other)), "X-LB-Client-IP": "203.0.113.7",
		"X-Client-Verify": "SUCCESS", "X-Client-Cert": url.PathEscape(string(other)), "X-Client-Serial": "DEADBEEF",
		"X-Client-Issuer": "CN=forged", "X-Client-Subject": "CN=forged", "X-Piko-Cluster": "agent",
		"X-Forwarded-For": "203.0.113.9", "X-Real-IP": "203.0.113.10", "X-Request-Id": "forged-request-id",
	}
	s.step("forged headers do not reach the issuer", func(t *testing.T) {
		mark := auditMark(t)
		r := must(t, tokenCall(t, "agent-a", "k8", cred, forged), 200, "token call with forged headers")
		_, c, _ := DecodeJWT(r.str("access_token"))
		if !slices.Equal(c.Audience(), []string{"piko-k8"}) {
			t.Errorf("aud %v: the client's X-Piko-Cluster was used", c.Audience())
		}
		row, ok := findAudit(auditSince(t, mark), func(a auditRow) bool { return a.Action == "token.issue" && a.Result == "ok" })
		if !ok {
			t.Fatal("no audit row")
		}
		if row.detail("cert_serial") != serialA {
			t.Errorf("audit cert_serial %s, want agent-a's %s", row.detail("cert_serial"), serialA)
		}
		if !strings.HasPrefix(row.SourceIP, "172.30.77.") {
			t.Errorf("audit source_ip %s, want the address the LB saw", row.SourceIP)
		}
		if row.detail("cluster") != "k8" {
			t.Errorf("audit cluster %s", row.detail("cluster"))
		}
		claimed, _ := row.Details["claimed_headers"].(map[string]any)
		if got, _ := claimed["X-Client-Serial"].(string); !strings.EqualFold(got, certInfo(t, "agent-a").Serial) {
			t.Errorf("claimed X-Client-Serial %q, want the LB's %s", got, certInfo(t, "agent-a").Serial)
		}
		if got, _ := claimed["X-Forwarded-For"].(string); got != row.SourceIP {
			t.Errorf("claimed X-Forwarded-For %q, want %q", got, row.SourceIP)
		}
		gw := composeLogs(t, "gateway-sim")
		if strings.Contains(gw, "forged-request-id") {
			t.Error("the client's X-Request-Id reached the gateway")
		}
		lines := strings.Split(strings.TrimSpace(gw), "\n")
		if last := lines[len(lines)-1]; !strings.HasSuffix(last, "cluster=k8") {
			t.Errorf("gateway saw: %s", last)
		}
		if edge := composeLogs(t, "edge"); strings.Contains(edge, "DEADBEEF") {
			t.Error("the forged serial reached the edge log")
		}
		s.res.Measure("forged headers: 200 with aud piko-k8; audit source_ip=%s, serial = agent-a's", row.SourceIP)
	})
	s.step("no certificate, other CA, expired", func(t *testing.T) {
		gw, mark := len(composeLogs(t, "gateway-sim")), auditMark(t)
		for _, c := range []struct{ name, cert string }{{"no certificate", ""}, {"other CA", "agent-other-ca"}, {"expired", "agent-expired"}} {
			for _, hdr := range []map[string]string{nil, forged} {
				r := lb(t, c.cert, "/proxy/k8/v1/token", cred, "", hdr)
				if r.Status != 400 {
					t.Errorf("%s: %d, want 400 from the LB", c.name, r.Status)
				}
			}
			s.res.Measure("%s: 400 at the LB", c.name)
		}
		if after := len(composeLogs(t, "gateway-sim")); after != gw {
			t.Error("a refused request reached the gateway")
		}
		if rows := auditSince(t, mark); len(rows) != 0 {
			t.Errorf("%d audit rows for requests the LB refused", len(rows))
		}
	})
	s.step("tenant header discipline (K-4)", func(t *testing.T) {
		mark := auditMark(t)
		r := tokenCall(t, "agent-a", "k8", cred, map[string]string{"X-Piko-Tenant-Id": selector})
		if r.Status != 403 || r.Body != forbiddenBody {
			t.Fatalf("selector as tenant: %d %q", r.Status, r.Body)
		}
		if row, ok := findAudit(auditSince(t, mark), func(a auditRow) bool { return a.Result == "denied" }); !ok || row.Reason != "tenant_header_mismatch" {
			t.Fatalf("audit reason %q", row.Reason)
		}
		must(t, tokenCall(t, "agent-a", "k8", cred, map[string]string{"X-Piko-Tenant-Id": "payments"}), 200, "registry tenant header")
		must(t, tokenCall(t, "agent-a", "k8", cred, map[string]string{"X-Piko-Endpoint-Id": "orders-api"}), 200, "endpoint header, the agent's shape")
		must(t, tokenCall(t, "agent-a", "k8", "pkc_wrong", nil), 401, "wrong credential")
		s.res.Note("X-Piko-Tenant-Id: piko-jwt gives 403 (audit tenant_header_mismatch); the real agent's header shape gives 200")
	})
}

// E-07: Revoke the agent through the service API. Expected: the next token call returns the issuer's JSON 403; the
// tunnel ends within one token lifetime; the agent logs it clearly. New coverage.
func TestE07RevokeAgent(t *testing.T) {
	s := newScenario(t, "E-07")
	e := s.enrolledAgent("agent-a", "payments")
	l := steadyLoad(t, e.endpoint)
	time.Sleep(3 * time.Second)
	revoked := time.Now()
	must(t, svc(t, "svc-admin", "PATCH", "/agents/"+e.id, map[string]any{"status": "disabled"}), 200, "disable agent")
	r := tokenCall(t, "agent-a", "k8", e.cred, nil)
	if r.Status != 403 || r.Body != forbiddenBody || !strings.HasPrefix(r.Type, "application/json") {
		t.Fatalf("token call after revoke: %d %s %q", r.Status, r.Type, r.Body)
	}
	s.res.Measure("first token call after the revoke: issuer JSON 403 after %s", time.Since(revoked).Round(time.Millisecond))
	checkTunnelEnds(t, s, l, revoked)
	logs := e.a.logs()
	if !strings.Contains(logs, "the issuer refused to mint a token (403)") || !strings.Contains(logs, `"Revoked"`) && !strings.Contains(logs, "state=Revoked") {
		t.Error("the agent log does not say why")
	}
	if f := secrets.Scan("agent", logs); len(f) != 0 {
		t.Errorf("secrets in the agent log: %v", f)
	}
}

// checkTunnelEnds waits a lifetime past the revocation and checks that the load ended within lifetime + margin and
// stayed down.
func checkTunnelEnds(t *testing.T, s *scenario, l *Load, revoked time.Time) {
	t.Helper()
	time.Sleep(time.Until(revoked.Add(tokenLifetime + lifetimeMargin + 3*time.Second)))
	st := l.Stop()
	var lastOK time.Time
	failedAfter := 0
	for _, x := range l.Samples() {
		if x.OK() {
			lastOK = x.End
		}
	}
	for _, x := range l.Samples() {
		if x.Start.After(lastOK) && !x.OK() {
			failedAfter++
		}
	}
	d := lastOK.Sub(revoked)
	s.res.Measure("last successful request %s after the revoke (bound %s), then %d requests all refused (%d total)",
		secs(d), secs(tokenLifetime+lifetimeMargin), failedAfter, st.Requests)
	if d > tokenLifetime+lifetimeMargin {
		t.Errorf("tunnel still served %s after the revoke", secs(d))
	}
	if failedAfter < 20 {
		t.Errorf("only %d refused requests after the last success", failedAfter)
	}
}

// E-08: Use agent A's credential with agent B's certificate. Expected: 403 (binding), body identical to other 403s,
// audit row present. New coverage.
func TestE08CredentialBinding(t *testing.T) {
	s := newScenario(t, "E-08")
	s.claimCert("agent-a")
	enr := must(t, enrollCall(t, "agent-a", "k8", s.newKey(nil).Token, NewUUID()), 200, "enroll")
	cred := enr.str("credential")
	mark := auditMark(t)
	r := tokenCall(t, "agent-b", "k8", cred, nil)
	row, ok := findAudit(auditSince(t, mark), func(a auditRow) bool { return a.Action == "token.issue" && a.Result == "denied" })
	if r.Status != 403 {
		t.Fatalf("status %d", r.Status)
	}
	if !ok || row.Reason != "binding_mismatch" || row.Agent != enr.str("agent_id") {
		t.Fatalf("audit row %+v", row)
	}
	_, serialB := registryKey(t, "agent-b")
	if row.detail("cert_serial") != serialB {
		t.Errorf("audit cert_serial is not agent-b's")
	}
	// Other 403s of the same route: tenant header, unassigned endpoint, unknown certificate headers are all one body.
	for name, o := range map[string]reply{
		"tenant header":       tokenCall(t, "agent-a", "k8", cred, map[string]string{"X-Piko-Tenant-Id": "retail"}),
		"unassigned endpoint": lb(t, "agent-a", "/proxy/k8/v1/token", cred, `{"endpoints":["shop-api"]}`, nil),
	} {
		if o.Status != 403 || o.Body != r.Body || o.Type != r.Type {
			t.Errorf("%s: %d %q differs from the binding refusal %q", name, o.Status, o.Body, r.Body)
		}
	}
	must(t, tokenCall(t, "agent-a", "k8", cred, nil), 200, "control: own certificate")
	s.res.Measure("403, body identical to the other 403s, audit reason binding_mismatch")
}

// waitExpiry waits until the key's expires_at has passed on the wall clock, which the issuer compares it with (the
// containers share the host's clock). A sleep would count monotonic time, and the wall clock of this WSL host steps.
func waitExpiry(t *testing.T, keyID string) {
	t.Helper()
	r := must(t, svc(t, "svc-enroll", "GET", "/enrollment-tokens/"+keyID, nil), 200, "read key")
	exp, err := time.Parse(time.RFC3339, r.str("expires_at"))
	if err != nil {
		t.Fatalf("expires_at of the key: %v", err)
	}
	eventually(t, 2*time.Minute, "the key to expire", func() bool { return time.Now().Round(0).After(exp.Add(2 * time.Second)) })
}

// E-09: Enrollment token reuse, expiry, and a lost response (a retry must not burn a second token).
// Expected: one-time, expired refused, documented behaviour. New coverage (check.sh's "second enrollment of the same
// certificate is 409" is one part).
func TestE09KeyReuseExpiryLostResponse(t *testing.T) {
	s := newScenario(t, "E-09")
	s.claimCert("agent-a", "agent-b")
	s.step("reuse and expiry", func(t *testing.T) {
		short := s.newKey(map[string]any{"ttl": "1m"})
		k := s.newKey(nil)
		must(t, enrollCall(t, "agent-a", "k8", k.Token, NewUUID()), 200, "first use")
		must(t, enrollCall(t, "agent-b", "k8", k.Token, NewUUID()), 401, "second use")
		if used, st := keyUses(t, k.ID); used != 1 || st != "used" {
			t.Errorf("used_count %d status %s", used, st)
		}
		must(t, enrollCall(t, "agent-a", "k8", s.newKey(nil).Token, NewUUID()), 409, "second enrollment of the certificate")
		waitExpiry(t, short.ID)
		must(t, enrollCall(t, "agent-b", "k8", short.Token, NewUUID()), 401, "expired key")
		if used, _ := keyUses(t, short.ID); used != 0 {
			t.Errorf("expired key used_count %d", used)
		}
		s.res.Measure("reuse 401, second enrollment of one certificate 409, expired (1m ttl, tried 2 s after expires_at) 401")
		resetAgents(t, "agent-a")
	})
	s.step("lost response", func(t *testing.T) {
		k, spare := s.newKey(nil), s.newKey(nil)
		uuid := NewUUID()
		// The server commits; the client never sees the answer (the reply is discarded unread by the scenario).
		must(t, enrollCall(t, "agent-a", "k8", k.Token, uuid), 200, "the request whose response is lost")
		retry := enrollCall(t, "agent-a", "k8", k.Token, uuid)
		other := enrollCall(t, "agent-a", "k8", spare.Token, uuid)
		used, _ := keyUses(t, k.ID)
		usedSpare, _ := keyUses(t, spare.ID)
		rows := agentsOf(t, "agent-a")
		s.res.Measure("retry with the same key: %d; with a second key: %d; used_count first=%d second=%d; agents rows=%d",
			retry.Status, other.Status, used, usedSpare, len(rows))
		if retry.Status != 401 || other.Status != 409 || used != 1 || usedSpare != 0 || len(rows) != 1 || !rows[0].HasCredential {
			t.Fatal("not the documented behaviour (retry 401, second key 409 and not counted, one agent with one credential)")
		}
		// The real agent after the lost response: same spent key, empty credential volume.
		a := s.startAgent(agentOpts{cert: "agent-a", endpoint: "orders-api", key: k.Token})
		code := a.waitExit(30 * time.Second)
		if code != 78 || !strings.Contains(a.logs(), "enrollment refused (401)") {
			t.Errorf("real agent with a spent key: exit %d", code)
		}
		resetAgents(t, "agent-a")
		b := s.startAgent(agentOpts{cert: "agent-a", endpoint: "orders-api", key: s.newKey(nil).Token, name: "after-reset"})
		b.waitTunnel("orders-api")
		s.res.Note("lost response: the agent cannot recover by itself (the credential is only in the lost reply); it exits 78, an operator runs reset-enrollment and issues a new key. No second key is burnt; one agent with one credential exists at the issuer")
	})
}

// E-10: Rotate the Transit key (POST /internal/v1/keys/rotate, the supported path). Expected: JWKS serves old and new
// keys; new tokens carry the new kid; Piko accepts both after cache_ttl (10 s); the tunnel continues.
// New coverage (check.sh only checks the key's properties).
func TestE10KeyRotation(t *testing.T) {
	s := newScenario(t, "E-10")
	e := s.enrolledAgent("agent-a", "payments")
	kidOf := func(t *testing.T) (string, string) {
		tok := must(t, tokenCall(t, "agent-a", "k8", e.cred, nil), 200, "token").str("access_token")
		h, _, err := DecodeJWT(tok)
		if err != nil {
			t.Fatal(err)
		}
		return h.Kid, tok
	}
	// The next key must have been in the JWKS for cache_ttl + 120 s before it can become active.
	waitStart := time.Now()
	var l *Load
	var oldKid, oldTok string
	var before float64
	eventually(t, 4*time.Minute, "rotation to be allowed", func() bool {
		if l == nil {
			l, before = steadyLoad(t, e.endpoint), e.a.metric("tunnel_renewals_total")
			time.Sleep(2 * time.Second)
		}
		oldKid, oldTok = kidOf(t)
		r := svc(t, "svc-admin", "POST", "/keys/rotate", nil)
		if r.Status == 409 && r.str("error") == "next_key_not_ready" {
			l.Stop()
			l = nil
			time.Sleep(5 * time.Second)
			return false
		}
		must(t, r, 200, "rotate")
		return true
	})
	rotated := time.Now()
	s.res.Note("waited %s for the next key to be old enough (published %s)", secs(rotated.Sub(waitStart)), "cache_ttl + 120 s")
	newKid, newTok := kidOf(t)
	if newKid == oldKid {
		t.Fatal("new tokens still carry the old kid")
	}
	keys := jwks(t)
	var kids []string
	for _, k := range keys {
		kids = append(kids, k.Kid)
	}
	if !slices.Contains(kids, oldKid) || !slices.Contains(kids, newKid) {
		t.Fatalf("the JWKS does not serve both the old and the new key")
	}
	for _, tok := range []string{oldTok, newTok} {
		if err := VerifyES256(tok, keys); err != nil {
			t.Error(err)
		}
	}
	time.Sleep(time.Until(rotated.Add(11 * time.Second))) // Piko's jwks cache_ttl is 10 s
	o, n := upgrade(t, "agent-a", "k8", e.extra, oldTok), upgrade(t, "agent-a", "k8", e.extra, newTok)
	s.res.Measure("kid changed; JWKS serves %d keys; upgrade after 11s: old token %d, new token %d", len(keys), o.Status, n.Status)
	if o.Status != 101 || n.Status != 101 {
		t.Error("Piko does not accept both keys")
	}
	time.Sleep(time.Until(rotated.Add(30 * time.Second))) // past two more renewals with the new key
	st := l.Stop()
	renewals := int(e.a.metric("tunnel_renewals_total") - before)
	s.res.Measure("load across the rotation: requests=%d failed=%d longest gap %s, renewals=%d", st.Requests, len(st.Failures),
		st.LongestGap.Round(time.Millisecond), renewals)
	s.res.Note("failures: %s", st.FailureSummary())
	if e.a.metric("tunnel_renew_failures_total") != 0 {
		t.Error("renewal failures")
	}
	for _, v := range st.Check(renewals, continuityBounds) {
		t.Error(v)
	}
}
