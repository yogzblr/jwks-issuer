//go:build e2e

package scenarios

import (
	"strings"
	"testing"
	"time"
)

// archiveService keeps a compose service's log before its container is removed (for the secrets scan).
func archiveService(c Compose, service string) {
	if out, err := c.Run("logs", "--no-color", "--no-log-prefix", service); err == nil {
		archive(service, out)
	}
}

func containerName(t *testing.T, c Compose, service string) string {
	t.Helper()
	id, err := c.Run("ps", "-q", service)
	if err != nil || strings.TrimSpace(id) == "" {
		t.Fatalf("container of %s: %v", service, err)
	}
	n, err := Docker("inspect", "-f", "{{.Name}}", strings.TrimSpace(id))
	if err != nil {
		t.Fatal(err)
	}
	return strings.TrimPrefix(strings.TrimSpace(n), "/")
}

func startedAt(t *testing.T, service string) string {
	t.Helper()
	out, err := Docker("inspect", "-f", "{{.State.StartedAt}}", containerName(t, dc, service))
	if err != nil {
		t.Fatal(err)
	}
	return strings.TrimSpace(out)
}

// The replicas are started and stopped with plain "docker": "docker compose start issuer" also re-runs the one-shot
// jobs the issuer depends on, and certgen would write a new CA under the running stack.

// E-15: Two issuer replicas (profile ha). Expected: tokens from either verify with Piko; the JWKS of both are byte
// identical; enroll through one and renew through the other. Which replica answers is forced by stopping the other: the
// gateway resolves the name "issuer", which both carry. New coverage.
func TestE15TwoReplicas(t *testing.T) {
	s := newScenario(t, "E-15")
	s.claimCert("agent-a")
	ep := s.newEndpoint("ha", "payments", "k8")
	s.setRegistry("agent-a", map[string]any{"endpoints": []string{ep}})
	key := s.newKey(nil)
	ha := Compose{Dir: composeDir, Profiles: []string{"ha"}}
	one := containerName(t, dc, "issuer")
	restore(t, func() {
		_, _ = Docker("start", one)
		archiveService(ha, "issuer-2")
		_, _ = ha.Run("stop", "issuer-2")
		_, _ = ha.Run("rm", "-f", "issuer-2")
		eventually(t, 60*time.Second, "the issuer to be ready again", issuerReady)
	})
	if _, err := ha.Run("up", "-d", "--no-deps", "issuer-2"); err != nil {
		t.Fatal(err)
	}
	two := containerName(t, ha, "issuer-2")
	eventually(t, 60*time.Second, "issuer-2 healthy", func() bool {
		out, _ := Docker("inspect", "-f", "{{.State.Health.Status}}", two)
		return strings.TrimSpace(out) == "healthy"
	})
	s.step("identical JWKS", func(t *testing.T) {
		a, b := jwksRaw(t, "piko-k8", "http://"+one+":8081"), jwksRaw(t, "piko-k8", "http://"+two+":8081")
		if a != b || a == "" {
			t.Fatalf("JWKS differ (%d and %d bytes)", len(a), len(b))
		}
		s.res.Measure("JWKS of both replicas byte-identical (%d bytes)", len(a))
	})
	// only leaves one replica running and waits until the gateway reaches it.
	only := func(t *testing.T, name, other string) {
		if _, err := Docker("start", name); err != nil {
			t.Fatal(err)
		}
		eventually(t, 60*time.Second, name+" healthy", func() bool {
			out, _ := Docker("inspect", "-f", "{{.State.Health.Status}}", name)
			return strings.TrimSpace(out) == "healthy"
		})
		if _, err := Docker("stop", other); err != nil {
			t.Fatal(err)
		}
		eventually(t, 30*time.Second, "the gateway to reach "+name, func() bool {
			r, err := lbTry(t, "agent-a", "/proxy/k8/v1/token", "pkc_probe", "", nil)
			return err == nil && r.Status == 401
		})
	}
	var cred string
	s.step("enroll through the second replica, token verifies with Piko", func(t *testing.T) {
		only(t, two, one)
		r := must(t, enrollCall(t, "agent-a", "k8", key.Token, NewUUID()), 200, "enroll via issuer-2")
		cred = r.str("credential")
		if got := upgrade(t, "agent-a", "k8", ep, r.str("access_token")).Status; got != 101 {
			t.Fatalf("Piko: %d", got)
		}
	})
	s.step("renew through the first replica, token verifies with Piko", func(t *testing.T) {
		only(t, one, two)
		r := must(t, tokenCall(t, "agent-a", "k8", cred, nil), 200, "token via issuer")
		if got := upgrade(t, "agent-a", "k8", ep, r.str("access_token")).Status; got != 101 {
			t.Fatalf("Piko: %d", got)
		}
		s.res.Measure("enrolled via replica 2, renewed via replica 1; both tokens accepted by Piko (101)")
	})
}
