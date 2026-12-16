//go:build e2e

package scenarios

import (
	"encoding/base64"
	"strings"
	"testing"
	"time"
)

func lastSuccess(l *Load) time.Time {
	var t time.Time
	for _, x := range l.Samples() {
		if x.OK() && x.End.After(t) {
			t = x.End
		}
	}
	return t
}

// E-11: Stop OpenBao. Expected: issuer readiness fails, token calls 503, existing tunnels survive until their token
// expires; recovery without restarting the issuer. The first step checks what the issuer's OpenBao tokens may do.
// Supersedes check.sh: "Transit signs with the issuer's periodic token", "issuer token is periodic", "issuer token cannot
// rotate the key", "rotation token cannot sign", "key piko-jwt is ecdsa-p256, not exportable".
func TestE11OpenBaoDown(t *testing.T) {
	s := newScenario(t, "E-11")
	s.step("OpenBao tokens are scoped", checkOpenBaoTokens)
	e := s.enrolledAgent("agent-a", "payments")
	s.claimCert("agent-b")
	key := s.newKey(nil)
	started := startedAt(t, "issuer")
	l := steadyLoad(t, e.endpoint)
	time.Sleep(3 * time.Second)
	restore(t, func() {
		_, _ = dc.Run("start", "openbao")
		eventually(t, 90*time.Second, "the issuer to be ready again", issuerReady)
	})
	stopped := time.Now()
	// kill, not stop: the test entrypoint does not pass SIGTERM on, so "stop" takes about 10 s during which OpenBao
	// still signs, and the outage would have no defined start.
	if _, err := dc.Run("kill", "openbao"); err != nil {
		t.Fatal(err)
	}
	down := time.Now()
	r := must(t, tokenCall(t, "agent-a", "k8", e.cred, nil), 503, "token call")
	if r.str("access_token") != "" {
		t.Fatal("a token was issued")
	}
	must(t, enrollCall(t, "agent-b", "k8", key.Token, NewUUID()), 503, "enroll")
	notReady := eventually(t, 60*time.Second, "readiness to fail", func() bool { return !issuerReady() })
	s.res.Measure("token call 503 and enroll 503 at once; readiness failed %s after the stop (30 s grace)", secs(down.Add(notReady).Sub(stopped)))
	// The tunnel lives until its token expires: the agent renews at 60 %, so 40 to 100 % of 20 s is left at the stop.
	time.Sleep(time.Until(stopped.Add(tokenLifetime + lifetimeMargin)))
	survived := lastSuccess(l).Sub(stopped)
	s.res.Measure("existing tunnel served for %s after the stop (bound: more than 6 s, at most %s)", secs(survived), secs(tokenLifetime+lifetimeMargin))
	if survived < 6*time.Second || survived > tokenLifetime+lifetimeMargin {
		t.Errorf("tunnel survived %s", secs(survived))
	}
	if proxyStatus(e.endpoint) == 200 {
		t.Error("the tunnel is still up after its token expired")
	}
	if used, _ := keyUses(t, key.ID); used != 0 {
		t.Errorf("the refused enrollment used the key")
	}
	l.Stop()
	back := time.Now()
	if _, err := dc.Run("start", "openbao"); err != nil {
		t.Fatal(err)
	}
	ready := eventually(t, 90*time.Second, "the issuer to be ready", issuerReady)
	must(t, tokenCall(t, "agent-a", "k8", e.cred, nil), 200, "token after recovery")
	eventually(t, 90*time.Second, "the agent's tunnel to come back by itself", func() bool { return proxyStatus(e.endpoint) == 200 })
	s.res.Measure("recovery: ready after %s, agent tunnel back after %s, issuer not restarted", secs(ready), secs(time.Since(back)))
	if startedAt(t, "issuer") != started {
		t.Error("the issuer was restarted")
	}
	must(t, enrollCall(t, "agent-b", "k8", key.Token, NewUUID()), 200, "the key was not burnt")
}

// checkOpenBaoTokens runs the bao CLI with the token files the issuer mounts.
func checkOpenBaoTokens(t *testing.T) {
	bao := func(script string) string {
		out, err := Docker("run", "--rm", "--network", Network, "-v", Project+"_openbao-tokens:/tokens:ro", "-e", "BAO_ADDR=http://openbao:8200",
			"--entrypoint", "sh", "openbao/openbao:2.7.3", "-c", script+" 2>&1; true")
		if err != nil {
			t.Fatal(err)
		}
		return strings.Join(strings.Fields(out), "")
	}
	const as, rot = "BAO_TOKEN=$(cat /tokens/issuer.token) bao ", "BAO_TOKEN=$(cat /tokens/rotate.token) bao "
	in := base64.StdEncoding.EncodeToString([]byte("e2e"))
	if out := bao(as + "write -format=json transit/sign/piko-jwt/sha2-256 marshaling_algorithm=jws input=" + in); !strings.Contains(out, `"signature":"vault:v`) {
		t.Error("the issuer token cannot sign")
	}
	// The lookup output holds the token itself, so it is never printed.
	if out := bao(as + "token lookup -format=json"); !strings.Contains(out, `"period":2592000`) || !strings.Contains(out, `"policies":["piko-issuer"]`) {
		t.Error("the issuer token is not periodic (720h) with only the piko-issuer policy")
	}
	if out := bao(as + "write -f transit/keys/piko-jwt/rotate"); !strings.Contains(out, "permissiondenied") {
		t.Error("the issuer token can rotate the key")
	}
	if out := bao(rot + "write transit/sign/piko-jwt/sha2-256 input=" + in); !strings.Contains(out, "permissiondenied") {
		t.Error("the rotation token can sign")
	}
	if out := bao(as + "read -format=json transit/keys/piko-jwt"); !strings.Contains(out, `"type":"ecdsa-p256"`) || !strings.Contains(out, `"exportable":false`) {
		t.Error("key piko-jwt is not a non-exportable ecdsa-p256 key")
	}
}
