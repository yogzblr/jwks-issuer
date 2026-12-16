//go:build e2e

package scenarios

import (
	"testing"
	"time"
)

// E-12: Stop PostgreSQL. Expected: fail-closed audit, 503, no token issued, no new credential; recovery without restart.
// The second step makes only the audit insert fail, which is the fail-closed rule itself.
// The first step supersedes check.sh "runtime role has no DDL" and "flyway applied the migrations up to V3".
func TestE12PostgresDown(t *testing.T) {
	s := newScenario(t, "E-12")
	s.step("database roles and migrations", func(t *testing.T) {
		out := psql(t, "SELECT has_schema_privilege('piko_issuer','public','CREATE')")
		if out != "f" {
			t.Errorf("the runtime role may create objects in the schema: %q", out)
		}
		if v := psql(t, "SELECT version FROM flyway_schema_history ORDER BY installed_rank DESC LIMIT 1"); v != "3" {
			t.Errorf("flyway is at %q, want 3", v)
		}
	})
	s.claimCert("agent-a", "agent-b")
	cred := must(t, enrollCall(t, "agent-a", "k8", s.newKey(nil).Token, NewUUID()), 200, "enroll agent-a").str("credential")
	key := s.newKey(nil)
	started := startedAt(t, "issuer")
	refused := func(t *testing.T) {
		t.Helper()
		r := tokenCall(t, "agent-a", "k8", cred, nil)
		if r.Status != 503 || r.str("access_token") != "" {
			t.Errorf("token call: %d", r.Status)
		}
		r = enrollCall(t, "agent-b", "k8", key.Token, NewUUID())
		if r.Status != 503 || r.str("credential") != "" || r.str("access_token") != "" {
			t.Errorf("enroll: %d", r.Status)
		}
	}
	nothingCreated := func(t *testing.T) {
		t.Helper()
		if used, _ := keyUses(t, key.ID); used != 0 {
			t.Errorf("the key was counted")
		}
		if n := len(agentsOf(t, "agent-b")); n != 0 {
			t.Errorf("%d agent rows for agent-b", n)
		}
	}
	s.step("audit insert fails", func(t *testing.T) {
		grant := func() { psql(s.root, "GRANT INSERT ON audit TO piko_issuer") }
		restore(s.root, grant)
		psql(t, "REVOKE INSERT ON audit FROM piko_issuer")
		refused(t)
		nothingCreated(t)
		grant()
		must(t, tokenCall(t, "agent-a", "k8", cred, nil), 200, "token after the grant")
		s.res.Measure("audit insert revoked: token call 503, enroll 503, no credential, key not counted")
	})
	s.step("PostgreSQL stopped", func(t *testing.T) {
		restore(s.root, func() {
			_, _ = dc.Run("start", "postgres")
			eventually(s.root, 90*time.Second, "the issuer to be ready again", issuerReady)
		})
		stopped := time.Now()
		if _, err := dc.Run("stop", "postgres"); err != nil {
			t.Fatal(err)
		}
		refused(t)
		d := eventually(t, 60*time.Second, "readiness to fail", func() bool { return !issuerReady() })
		s.res.Measure("stopped: token call 503, enroll 503; readiness failed %s after the check started (%s after the stop)", secs(d), secs(time.Since(stopped)))
		if _, err := dc.Run("start", "postgres"); err != nil {
			t.Fatal(err)
		}
		ready := eventually(t, 90*time.Second, "the issuer to be ready", issuerReady)
		nothingCreated(t)
		must(t, tokenCall(t, "agent-a", "k8", cred, nil), 200, "token after recovery")
		must(t, enrollCall(t, "agent-b", "k8", key.Token, NewUUID()), 200, "the key still works")
		s.res.Measure("recovery: ready %s after the start, issuer not restarted, key still usable", secs(ready))
		if startedAt(t, "issuer") != started {
			t.Error("the issuer was restarted")
		}
	})
}
