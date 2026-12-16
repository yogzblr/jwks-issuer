//go:build e2e

package scenarios

import (
	"strings"
	"testing"
	"time"
)

// E-05: Revoke the serial in ocsp-stub. Expected: token call and tunnel upgrade both 403 from NGINX (not JSON); works
// again after un-revoking; stop ocsp-stub: refused (fail closed). NGINX turns an unreachable status service into 500
// (docs/NOTES.md, session 0), so "refused" is 500 there.
// Supersedes check.sh: "revoked serial refused", "other (unrevoked) agent still reaches the gateway", "after
// un-revoking", "ocsp-stub stopped: fail closed", "ocsp-stub back".
func TestE05Revocation(t *testing.T) {
	s := newScenario(t, "E-05")
	e := s.enrolledAgent("agent-a", "payments")
	jwt := must(t, tokenCall(t, "agent-a", "k8", e.cred, nil), 200, "token before").str("access_token")
	if got := upgrade(t, "agent-a", "k8", e.extra, jwt).Status; got != 101 {
		t.Fatalf("control upgrade: %d", got)
	}
	refused := func(t *testing.T, want int) {
		t.Helper()
		fresh := jwt // the token itself is still valid: the refusal is NGINX's
		for name, r := range map[string]reply{
			"token call":     tokenCall(t, "agent-a", "k8", e.cred, nil),
			"tunnel upgrade": upgrade(t, "agent-a", "k8", e.extra, fresh),
		} {
			if r.Status != want || strings.Contains(r.Type, "json") || r.JSON != nil {
				t.Errorf("%s: %d %s, want %d and not JSON", name, r.Status, r.Type, want)
			}
		}
	}
	s.step("revoked", func(t *testing.T) {
		s.revoke("agent-a")
		refused(t, 403)
		must(t, tokenCall(t, "agent-b", "k8", "pkc_probe", nil), 401, "another certificate still reaches the issuer")
		s.res.Measure("revoked: token call and upgrade 403 (not JSON); agent-b unaffected")
		ocspCtl(t, "DELETE", "agent-a")
		r := must(t, tokenCall(t, "agent-a", "k8", e.cred, nil), 200, "after un-revoking")
		if got := upgrade(t, "agent-a", "k8", e.extra, r.str("access_token")).Status; got != 101 {
			t.Errorf("upgrade after un-revoking: %d", got)
		}
		s.res.Measure("un-revoked: token 200, upgrade 101")
		jwt = r.str("access_token")
	})
	s.step("ocsp-stub stopped", func(t *testing.T) {
		restore(s.root, func() {
			_, _ = dc.Run("start", "ocsp-stub")
			eventually(s.root, 30*time.Second, "revocation checks to work again", func() bool {
				r, err := lbTry(s.root, "agent-a", "/proxy/k8/v1/token", e.cred, "", nil)
				return err == nil && r.Status == 200
			})
		})
		if _, err := dc.Run("stop", "ocsp-stub"); err != nil {
			t.Fatal(err)
		}
		refused(t, 500)
		s.res.Measure("ocsp-stub stopped: 500 (auth_request error, not forwarded)")
		if _, err := dc.Run("start", "ocsp-stub"); err != nil {
			t.Fatal(err)
		}
		d := eventually(t, 30*time.Second, "service again", func() bool { return tokenCall(t, "agent-a", "k8", e.cred, nil).Status == 200 })
		s.res.Measure("ocsp-stub back: token 200 after %s", secs(d))
	})
	e.a.waitTunnel(e.endpoint)
}
