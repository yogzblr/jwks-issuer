//go:build e2e

package scenarios

import (
	"os/exec"
	"slices"
	"strconv"
	"strings"
	"testing"
	"time"
)

// wgetStatus sends a request from inside a compose service (busybox wget) and returns the status of the answer.
func wgetStatus(t *testing.T, service, url string, post bool) int {
	t.Helper()
	cmd := []string{"exec", "-T", service, "wget", "-S", "-qO/dev/null", "-T", "5"}
	if post {
		cmd = append(cmd, "--post-data=")
	}
	// wget exits non-zero for a 4xx and prints the status line on stderr.
	full := exec.Command("docker", dc.Args(append(cmd, url)...)...)
	full.Dir = composeDir
	out, _ := full.CombinedOutput()
	for _, l := range strings.Split(string(out), "\n") {
		if f := strings.Fields(l); len(f) >= 2 && strings.HasPrefix(f[0], "HTTP/") {
			n, _ := strconv.Atoi(f[1])
			return n
		}
	}
	t.Fatalf("no HTTP status from %s via %s", url, service)
	return 0
}

// E-13: Legacy listener: /proxy/*/v1/token and /v1/enroll on the legacy Piko port answer 404, and the issuer's non-edge
// listeners are not reachable from the LB path.
// Supersedes check.sh: the four "legacy port ... -> 404" checks.
func TestE13LegacyListener(t *testing.T) {
	s := newScenario(t, "E-13")
	s.step("legacy port answers 404", func(t *testing.T) {
		for _, p := range []string{"/proxy/k8/v1/token", "/proxy/k8/v1/enroll", "/proxy/agent/v1/token", "/proxy/agent/v1/enroll", "/v1/token", "/v1/enroll"} {
			for _, post := range []bool{true, false} {
				if got := wgetStatus(t, "edge", "http://127.0.0.1:8082"+p, post); got != 404 {
					t.Errorf("%s post=%v: %d", p, post, got)
				}
			}
		}
	})
	s.step("service, JWKS and ops routes are not reachable through the LB", func(t *testing.T) {
		for _, p := range []string{"/internal/v1/agents", "/internal/v1/enrollment-tokens", "/v1/token", "/v1/enroll", "/.well-known/jwks.json", "/metrics", "/readyz", "/proxy/k8/internal/v1/agents"} {
			r := lb(t, "agent-a", p, "", "", nil)
			// /proxy/k8/... goes to Piko, which has no such route either.
			if r.Status != 404 && !(strings.HasPrefix(p, "/proxy/k8/") && r.Status >= 400) {
				t.Errorf("%s through the LB: %d", p, r.Status)
			}
			if strings.Contains(r.Body, `"agents"`) || strings.Contains(r.Body, `"keys"`) {
				t.Errorf("%s through the LB returned issuer data", p)
			}
		}
	})
	s.step("the JWKS and ops listeners have no token route", func(t *testing.T) {
		for _, port := range []string{"8081", "9090"} {
			for _, p := range []string{"/v1/token", "/v1/enroll"} {
				if got := wgetStatus(t, "edge", "http://issuer:"+port+p, true); got != 404 && got != 405 {
					t.Errorf("issuer:%s%s: %d", port, p, got)
				}
			}
		}
	})
	s.res.Measure("legacy port 8082: 404 for the 6 token/enroll paths (GET and POST); service/JWKS/ops paths through the LB: not served")
}

// E-14: Proxy port (D-14). Expected: reachable without a token only inside the compose network; the published test port
// is bound to 127.0.0.1 only; no 0.0.0.0 binding of 8000 to 8003. New coverage.
func TestE14ProxyPort(t *testing.T) {
	s := newScenario(t, "E-14")
	e := s.enrolledAgent("agent-a", "payments")
	s.step("no token needed inside the network", func(t *testing.T) {
		out, err := Docker("run", "--rm", "--network", Network, alpineImage, "wget", "-qO-", "--header", "x-piko-endpoint: "+e.endpoint, "http://piko-k8:8000/inside")
		if err != nil || !strings.Contains(out, `"path":"/inside"`) {
			t.Fatal(err)
		}
	})
	s.step("published ports are loopback only", func(t *testing.T) {
		out, err := dc.Run("port", "piko-k8", "8000")
		if err != nil || strings.TrimSpace(out) != "127.0.0.1:18000" {
			t.Fatalf("compose port: %q %v", out, err)
		}
		ps, err := Docker("ps", "--filter", "label=com.docker.compose.project="+Project, "--format", "{{.Names}}|{{.Ports}}")
		if err != nil {
			t.Fatal(err)
		}
		var published []string
		for _, l := range strings.Split(strings.TrimSpace(ps), "\n") {
			name, ports, _ := strings.Cut(l, "|")
			for _, p := range strings.Split(ports, ", ") {
				if host, _, ok := strings.Cut(p, "->"); ok {
					published = append(published, name+" "+host)
					if !strings.HasPrefix(host, "127.0.0.1:") {
						t.Errorf("%s publishes %s", name, p)
					}
				}
			}
		}
		for _, p := range []string{"8000", "8001", "8002", "8003"} {
			for _, x := range published {
				if strings.HasSuffix(x, ":"+p) {
					t.Errorf("Piko port %s is published as itself: %s", p, x)
				}
			}
		}
		ss, err := exec.Command("ss", "-ltnH").Output()
		if err != nil {
			t.Fatal("ss: ", err)
		}
		var ours []string
		for _, x := range published {
			ours = append(ours, x[strings.LastIndex(x, ":")+1:])
		}
		for _, l := range strings.Split(string(ss), "\n") {
			f := strings.Fields(l)
			if len(f) < 4 {
				continue
			}
			i := strings.LastIndex(f[3], ":")
			if slices.Contains(ours, f[3][i+1:]) && f[3][:i] != "127.0.0.1" {
				t.Errorf("host listens on %s", f[3])
			}
		}
		s.res.Measure("published: %s", strings.Join(published, ", "))
	})
	s.res.Note("inside the compose network piko-k8:8000 answers without a token (D-14). A production NetworkPolicy must allow ingress to the Piko ports 8000 (and 8002 admin) only from the internal workloads and monitoring that need them, and 8001 only from the edge")
}

// E-16: Agent restart reuses the stored credential (no re-enrollment); deleting the credential file without a new key
// makes the agent exit 78. New coverage.
func TestE16AgentRestart(t *testing.T) {
	s := newScenario(t, "E-16")
	e := s.enrolledAgent("agent-a", "payments")
	s.step("restart reuses the credential", func(t *testing.T) {
		mark := auditMark(t)
		e.a.stop()
		e.a.start()
		start := time.Now()
		e.a.waitTunnel(e.endpoint)
		rows := auditSince(t, mark)
		if _, ok := findAudit(rows, func(a auditRow) bool { return a.Action == "enroll" }); ok {
			t.Error("an enrollment call happened after the restart")
		}
		if volumeFile(t, e.a.volume, "credential") != e.cred {
			t.Error("the stored credential changed")
		}
		s.res.Measure("restart: tunnel back after %s, enroll audit rows=0, token rows=%d", secs(time.Since(start)), countAudit(rows, "token.issue", "ok"))
	})
	s.step("without the credential file and without a key: exit 78", func(t *testing.T) {
		e.a.remove()
		if _, err := Docker("run", "--rm", "-v", e.a.volume+":/v", alpineImage, "rm", "/v/credential"); err != nil {
			t.Fatal(err)
		}
		a := s.startAgent(agentOpts{cert: "agent-a", endpoint: e.endpoint, volume: e.a.volume, name: "nokey"})
		code := a.waitExit(30 * time.Second)
		if code != 78 || !strings.Contains(a.logs(), "no credential is stored and no enrollment token") {
			t.Errorf("exit %d", code)
		}
		s.res.Measure("credential deleted, no key: exit %d (no credential, no enrollment token)", code)
	})
	s.step("with a new key the single agent gets 409: exit 78", func(t *testing.T) {
		k := s.newKey(nil)
		a := s.startAgent(agentOpts{cert: "agent-a", endpoint: e.endpoint, volume: e.a.volume, key: k.Token, name: "newkey"})
		code := a.waitExit(30 * time.Second)
		if code != 78 || !strings.Contains(a.logs(), "409") {
			t.Errorf("exit %d", code)
		}
		if used, _ := keyUses(t, k.ID); used != 0 {
			t.Errorf("the refused enrollment counted a use")
		}
		s.res.Measure("with a new key: exit %d (409 already_enrolled), key use not counted", code)
	})
}

// E-17: Agent through forward-proxy (CONNECT). Expected: the tunnel works through CONNECT; credentials in the proxy URL
// are rejected at start. The agent runs on a network that has only the proxy and the backend, so lb and piko-k8 are
// reachable through the proxy alone. New coverage.
func TestE17ForwardProxy(t *testing.T) {
	s := newScenario(t, "E-17")
	s.claimCert("agent-a")
	ep := s.newEndpoint("app", "payments", "k8")
	s.setRegistry("agent-a", map[string]any{"endpoints": []string{ep}})
	proxied := Compose{Dir: composeDir, Profiles: []string{"proxy"}}
	restore(t, func() {
		archiveService(proxied, "forward-proxy")
		_, _ = proxied.Run("stop", "forward-proxy")
		_, _ = proxied.Run("rm", "-f", "forward-proxy")
	})
	if _, err := proxied.Run("up", "-d", "--build", "forward-proxy"); err != nil {
		t.Fatal(err)
	}
	net := "e2e-proxy-" + s.sfx
	if _, err := Docker("network", "create", net); err != nil {
		t.Fatal(err)
	}
	restore(t, func() { _, _ = Docker("network", "rm", net) })
	for _, svcName := range []string{"forward-proxy", "echo"} {
		id, err := proxied.Run("ps", "-q", svcName)
		if err != nil || strings.TrimSpace(id) == "" {
			t.Fatalf("container of %s: %v", svcName, err)
		}
		c := strings.TrimSpace(id)
		if _, err := Docker("network", "connect", "--alias", svcName, net, c); err != nil {
			t.Fatal(err)
		}
		restore(t, func() { _, _ = Docker("network", "disconnect", "-f", net, c) })
	}
	k := s.newKey(map[string]any{"kind": "tenant", "max_uses": 2})
	s.step("credentials in the proxy URL are rejected", func(t *testing.T) {
		const pass = "s3cret-proxy-pass"
		secrets.Add("proxy password", pass)
		for name, o := range map[string]agentOpts{
			"flag":     {args: []string{"--proxy=http://user:" + pass + "@forward-proxy:3128"}},
			"variable": {env: map[string]string{"PIKO_PROXY": "http://user:" + pass + "@forward-proxy:3128"}},
		} {
			o.cert, o.endpoint, o.network, o.metrics, o.name = "agent-a", ep, net, true, "cred-"+name
			a := s.startAgent(o)
			code := a.waitExit(20 * time.Second)
			logs := a.logs()
			if code != 78 || !strings.Contains(logs, "credentials in the proxy URL") {
				t.Errorf("%s: exit %d", name, code)
			}
			if strings.Contains(logs, pass) || strings.Contains(logs, "@forward-proxy") {
				t.Errorf("%s: the log shows the proxy URL", name)
			}
			s.res.Measure("credentials in the proxy URL (%s): exit %d, URL not printed", name, code)
		}
	})
	s.step("without the proxy nothing is reachable (control)", func(t *testing.T) {
		a := s.startAgent(agentOpts{cert: "agent-a", endpoint: ep, key: k.Token, network: net, metrics: true, name: "direct", args: []string{"--enroll-timeout=8s"}})
		if code := a.waitExit(40 * time.Second); code == 0 {
			t.Errorf("exit %d", code)
		}
		if used, _ := keyUses(t, k.ID); used != 0 {
			t.Error("the direct agent reached the issuer")
		}
	})
	s.step("through CONNECT", func(t *testing.T) {
		a := s.startAgent(agentOpts{cert: "agent-a", endpoint: ep, key: k.Token, network: net, metrics: true, name: "proxied", args: []string{"--proxy=http://forward-proxy:3128"}})
		a.waitTunnel(ep)
		before := a.metric("tunnel_renewals_total")
		eventually(t, 30*time.Second, "a renewal through the proxy", func() bool { return a.metric("tunnel_renewals_total") > before })
		if proxyStatus(ep) != 200 {
			t.Error("no answer after the renewal")
		}
		s.res.Measure("tunnel, enrollment and a renewal through CONNECT; a direct agent on the same network reaches nothing")
	})
}
