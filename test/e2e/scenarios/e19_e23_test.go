//go:build e2e

package scenarios

import (
	"context"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"
)

// E-19: Reusable tenant key (D-15) for payments with max_uses=2: agent-a and agent-b enroll, then agent-d is refused
// (401, exhausted); agent-unregistered (403) and agent-c (retail, 403 tenant mismatch) are refused and burn no use.
// Also R-10: the enroll-admin client cannot write the registry and the cert-registry client cannot create keys.
// New coverage.
func TestE19TenantKey(t *testing.T) {
	s := newScenario(t, "E-19")
	s.claimCert("agent-a", "agent-b", "agent-d", "agent-c")
	k := s.newKey(map[string]any{"kind": "tenant", "max_uses": 2})
	uses := func(want int) {
		t.Helper()
		if used, st := keyUses(t, k.ID); used != want {
			t.Fatalf("used_count %d (%s), want %d", used, st, want)
		}
	}
	must(t, enrollCall(t, "agent-a", "k8", k.Token, NewUUID()), 200, "agent-a")
	uses(1)
	mark := auditMark(t)
	must(t, enrollCall(t, "agent-unregistered", "k8", k.Token, NewUUID()), 403, "agent-unregistered")
	must(t, enrollCall(t, "agent-c", "k8", k.Token, NewUUID()), 403, "agent-c (retail)")
	uses(1)
	var reasons []string
	for _, r := range auditSince(t, mark) {
		if r.Action == "enroll" && r.Result == "denied" {
			reasons = append(reasons, r.Reason)
		}
	}
	must(t, enrollCall(t, "agent-b", "k8", k.Token, NewUUID()), 200, "agent-b")
	uses(2)
	must(t, enrollCall(t, "agent-d", "k8", k.Token, NewUUID()), 401, "agent-d on the exhausted key")
	uses(2)
	_, status := keyUses(t, k.ID)
	if status != "used" || len(reasons) != 2 {
		t.Errorf("status %s, audit reasons %v", status, reasons)
	}
	s.res.Measure("a 200, unregistered 403, c 403 (audit: %s), b 200, d 401; used_count 2 exactly, status %s", strings.Join(reasons, ", "), status)

	i, n := registryKey(t, "agent-a")
	if r := svc(t, "svc-enroll", "PATCH", "/client-certs/"+i+"/"+n, map[string]any{"status": "disabled"}); r.Status != 403 {
		t.Errorf("enroll-admin wrote the registry: %d", r.Status)
	}
	if r := svc(t, "svc-enroll", "POST", "/client-certs", map[string]any{"issuer_id": i, "serial": "01", "tenant_id": "payments", "not_after": "2030-01-01T00:00:00Z"}); r.Status != 403 {
		t.Errorf("enroll-admin registered a certificate: %d", r.Status)
	}
	if r := svc(t, "svc-registry", "POST", "/enrollment-tokens", map[string]any{"tenant_id": "payments", "cluster": "k8"}); r.Status != 403 {
		t.Errorf("cert-registry created a key: %d", r.Status)
	}
	s.res.Measure("R-10: enroll-admin registry write 403, cert-registry key creation 403")
}

// E-20: Replicated agent (D-15): three replicas of agent-d share one credential volume and certificate, no
// pre-enrollment. Exactly one enrollment succeeds; the others get 409 (or, with a one-time key, 401), wait, adopt the
// same UUID and credential; all three tunnels serve the endpoint; requests spread over the replicas; one agents row.
// The issuer is paused while the replicas start, so all three enrollment calls are in flight together. The Kubernetes
// Secret store is covered only by the agent's fake API server tests. New coverage.
func TestE20Replicas(t *testing.T) {
	s := newScenario(t, "E-20")
	for _, mode := range []string{"tenant key", "one-time key"} {
		// Both modes run and are reported, also when the first fails.
		outer := s.t
		outer.Run(mode, func(t *testing.T) {
			s.t = t
			defer func() { s.t = outer }()
			e20Replicas(t, s, mode)
		})
	}
}

func e20Replicas(t *testing.T, s *scenario, mode string) {
	s.claimCert("agent-d")
	tag := strings.ReplaceAll(strings.Fields(mode)[0], "-", "")
	ep := s.newEndpoint("rep"+tag, "payments", "k8")
	s.setRegistry("agent-d", map[string]any{"endpoints": []string{ep}})
	opts := map[string]any{}
	if mode == "tenant key" {
		opts = map[string]any{"kind": "tenant", "max_uses": 5}
	}
	k := s.newKey(opts)
	vol := s.newVolume("shared-" + tag)
	mark := auditMark(t)
	restore(t, func() { _, _ = dc.Run("unpause", "issuer") })
	if _, err := dc.Run("pause", "issuer"); err != nil {
		t.Fatal(err)
	}
	var replicas []*agent
	// The replicas of one mode are gone before the next mode resets the agent.
	defer func() {
		for _, a := range replicas {
			a.remove()
		}
	}()
	for i := range 3 {
		replicas = append(replicas, s.startAgent(agentOpts{cert: "agent-d", endpoint: ep, key: k.Token, volume: vol,
			name: tag + "-r" + string(rune('1'+i)), args: []string{"--enroll-timeout=60s"}}))
	}
	eventually(t, 8*time.Second, "all three replicas to have called enroll", func() bool {
		for _, a := range replicas {
			if !strings.Contains(a.logs(), `"starting"`) && !strings.Contains(a.logs(), "msg=starting") {
				return false
			}
		}
		return true
	})
	time.Sleep(time.Second)
	if _, err := dc.Run("unpause", "issuer"); err != nil {
		t.Fatal(err)
	}
	eventually(t, 45*time.Second, "the replicas to serve or exit", func() bool {
		for _, a := range replicas {
			if a.running() && a.metric("tunnel_listeners") < 1 {
				return false
			}
		}
		return true
	})
	var exited []string
	adopted, conflicts := 0, 0
	for _, a := range replicas {
		if !a.running() {
			exited = append(exited, a.name)
			continue
		}
		adopted += int(a.metric(`tunnel_enrollments_total{result="adopted"}`))
		conflicts += int(a.metric(`tunnel_enrollments_total{result="conflict"}`))
	}
	var rows []auditRow
	for _, r := range auditSince(t, mark) {
		if r.Action == "enroll" {
			rows = append(rows, r)
		}
	}
	ok, denied := 0, []string{}
	for _, r := range rows {
		if r.Result == "ok" {
			ok++
		} else {
			denied = append(denied, r.Reason)
		}
	}
	used, _ := keyUses(t, k.ID)
	agents := agentsOf(t, "agent-d")
	s.res.Measure("%s: enroll ok=%d, refused=%v, replicas exited=%d, adopted=%d, used_count=%d, agents rows=%d",
		mode, ok, denied, len(exited), adopted, used, len(agents))
	if len(exited) > 0 {
		for _, a := range replicas {
			if !a.running() {
				t.Errorf("%s exited with code %d", a.name, a.waitExit(time.Second))
			}
		}
		return
	}
	if ok != 1 || used != 1 || len(agents) != 1 || adopted != 2 {
		t.Errorf("enroll ok=%d used=%d rows=%d adopted=%d (conflict metric %d)", ok, used, len(agents), adopted, conflicts)
	}
	uuid := volumeFile(t, vol, "credential.uuid")
	if len(agents) == 1 && agents[0].ID != uuid {
		t.Errorf("shared UUID %s, agents row %s", uuid, agents[0].ID)
	}
	replicas[0].waitTunnel(ep)
	var wg sync.WaitGroup
	var mu sync.Mutex
	bad := 0
	for range 90 {
		wg.Add(1)
		time.Sleep(20 * time.Millisecond)
		go func() {
			defer wg.Done()
			if st, _, err := proxyGet(context.Background(), proxyK8, ep, "/spread"); err != nil || st != 200 {
				mu.Lock()
				bad++
				mu.Unlock()
			}
		}()
	}
	wg.Wait()
	var spread []int
	for _, a := range replicas {
		spread = append(spread, int(a.metric("tunnel_requests_total")))
	}
	s.res.Measure("%s: 90 requests spread over the replicas %v, failed=%d", mode, spread, bad)
	if slices.Min(spread) == 0 {
		t.Errorf("a replica got no request: %v", spread)
	}
	if bad > 1 {
		t.Errorf("%d failed requests", bad)
	}
}

// E-21: UUID conflict (D-15): agent-c enrolls with the UUID already used by agent-a. Expected: 403, uuid_conflict in
// the audit, nothing changes for agent-a. New coverage.
func TestE21UUIDConflict(t *testing.T) {
	s := newScenario(t, "E-21")
	s.claimCert("agent-a", "agent-c")
	uuid := NewUUID()
	cred := must(t, enrollCall(t, "agent-a", "k8", s.newKey(nil).Token, uuid), 200, "agent-a").str("credential")
	before := agentsOf(t, "agent-a")
	k := s.newKey(map[string]any{"tenant_id": "retail"})
	mark := auditMark(t)
	r := enrollCall(t, "agent-c", "k8", k.Token, uuid)
	row, ok := findAudit(auditSince(t, mark), func(a auditRow) bool { return a.Action == "enroll" && a.Result == "denied" })
	used, _ := keyUses(t, k.ID)
	if r.Status != 403 || r.Body != forbiddenBody || !ok || row.Reason != "uuid_conflict" || used != 0 {
		t.Fatalf("status %d, audit %q, used %d", r.Status, row.Reason, used)
	}
	after := agentsOf(t, "agent-a")
	if len(after) != 1 || len(before) != 1 || after[0].Status != before[0].Status || after[0].TenantID != "payments" || !slices.Equal(after[0].Endpoints, before[0].Endpoints) {
		t.Errorf("agent-a changed: %+v -> %+v", before, after)
	}
	if len(agentsOf(t, "agent-c")) != 0 {
		t.Error("agent-c has an agent")
	}
	must(t, tokenCall(t, "agent-a", "k8", cred, nil), 200, "agent-a still gets tokens")
	s.res.Measure("403, audit uuid_conflict, key not counted, agent-a unchanged and still served")
}

// E-22: Single agent lost volume (D-15): delete the credential volume and restart. Expected: exit 78 on 409; after
// reset-enrollment and a new key it enrolls again; the old credential is refused. New coverage.
func TestE22LostVolume(t *testing.T) {
	s := newScenario(t, "E-22")
	e := s.enrolledAgent("agent-a", "payments")
	e.a.remove()
	if _, err := Docker("volume", "rm", "-f", e.a.volume); err != nil {
		t.Fatal(err)
	}
	lost := s.newVolume("fresh")
	a := s.startAgent(agentOpts{cert: "agent-a", endpoint: e.endpoint, key: s.newKey(nil).Token, volume: lost, name: "lost"})
	code := a.waitExit(30 * time.Second)
	if code != 78 || !strings.Contains(a.logs(), "409") {
		t.Fatalf("exit %d", code)
	}
	a.remove()
	must(t, svc(t, "svc-admin", "POST", "/agents/"+e.id+"/reset-enrollment", nil), 200, "reset-enrollment")
	b := s.startAgent(agentOpts{cert: "agent-a", endpoint: e.endpoint, key: s.newKey(nil).Token, volume: lost, name: "again"})
	b.waitTunnel(e.endpoint)
	newCred := volumeFile(t, lost, "credential")
	old := tokenCall(t, "agent-a", "k8", e.cred, nil)
	if old.Status != 401 || newCred == e.cred {
		t.Errorf("old credential: %d", old.Status)
	}
	must(t, tokenCall(t, "agent-a", "k8", newCred, nil), 200, "new credential")
	s.res.Measure("lost volume: exit 78 (409); after reset-enrollment and a new key the tunnel is back; old credential %d", old.Status)
}

// E-23: Registry change (D-15): set agent-b's row to disabled, then move it to tenant retail. Expected: the bound agent
// is disabled in the same call; the next token call is issuer JSON 403; the tunnel ends within one lifetime; refresh
// makes no registry read. New coverage.
func TestE23RegistryChange(t *testing.T) {
	s := newScenario(t, "E-23")
	reads := func() float64 {
		v, err := metric(opsURL, "issuer_registry_reads_total")
		if err != nil {
			t.Fatal(err)
		}
		return v
	}
	atStart := reads()
	e := s.enrolledAgent("agent-b", "payments")
	afterEnroll := reads()
	if afterEnroll <= atStart {
		t.Fatalf("control: enrollment did not count a registry read (%v -> %v)", atStart, afterEnroll)
	}
	for range 5 {
		must(t, tokenCall(t, "agent-b", "k8", e.cred, nil), 200, "refresh")
	}
	before := e.a.metric("tunnel_renewals_total")
	eventually(t, 30*time.Second, "an agent renewal", func() bool { return e.a.metric("tunnel_renewals_total") > before })
	if now := reads(); now != afterEnroll {
		t.Errorf("token refresh read the registry: %v -> %v", afterEnroll, now)
	}
	s.res.Measure("registry reads: +%v at enrollment, +0 across 5 token calls and an agent renewal", afterEnroll-atStart)

	check := func(t *testing.T, a enrolled, change map[string]any, name string) {
		l := steadyLoad(t, a.endpoint)
		time.Sleep(3 * time.Second)
		changed := time.Now()
		must(t, patchRegistry(t, "agent-b", change), 200, name)
		rows := agentsOf(t, "agent-b")
		if len(rows) != 1 || rows[0].Status != "disabled" {
			t.Fatalf("%s: agent not disabled in the same call: %+v", name, rows)
		}
		r := tokenCall(t, "agent-b", "k8", a.cred, nil)
		if r.Status != 403 || r.Body != forbiddenBody || !strings.HasPrefix(r.Type, "application/json") {
			t.Fatalf("%s: token call %d %q", name, r.Status, r.Body)
		}
		s.res.Measure("%s: agent disabled in the same call, next token call JSON 403", name)
		checkTunnelEnds(t, s, l, changed)
	}
	mark := auditMark(t)
	s.step("row disabled", func(t *testing.T) { check(t, e, map[string]any{"status": "disabled"}, "row disabled") })
	s.step("row moved to tenant retail", func(t *testing.T) {
		e.a.remove()
		must(t, patchRegistry(t, "agent-b", map[string]any{"status": "active"}), 200, "row active again")
		must(t, svc(t, "svc-admin", "PATCH", "/agents/"+e.id, map[string]any{"status": "active"}), 200, "agent active again")
		a := s.startAgent(agentOpts{cert: "agent-b", endpoint: e.endpoint, volume: e.a.volume, name: "moved"})
		a.waitTunnel(e.endpoint)
		e2 := e
		e2.a = a
		check(t, e2, map[string]any{"tenant_id": "retail", "endpoints": []string{"shop-api"}}, "row moved to retail")
	})
	if _, ok := findAudit(auditSince(t, mark), func(a auditRow) bool { return a.Action == "agent.disable_cascade" }); !ok {
		t.Error("no agent.disable_cascade audit row")
	}
}
