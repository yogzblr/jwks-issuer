//go:build e2e

package scenarios

import (
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
	"time"
)

type agentOpts struct {
	cert     string
	endpoint string
	cluster  string // default k8
	key      string // enrollment key; "" mounts no key
	volume   string // credential volume; "" creates one for this agent
	network  string // default the compose network
	metrics  bool   // publish the metrics port (not possible on every network)
	env      map[string]string
	args     []string // extra flags
	name     string   // suffix of the container name
}

type agent struct {
	s       *scenario
	name    string
	volume  string
	metrics string
	removed bool
}

// newVolume creates a credential volume that is removed at the end.
func (s *scenario) newVolume(name string) string {
	s.t.Helper()
	v := "e2e-" + name + "-" + s.sfx
	if _, err := Docker("volume", "create", v); err != nil {
		s.t.Fatal(err)
	}
	restore(s.root, func() { _, _ = Docker("volume", "rm", "-f", v) })
	return v
}

// mountDir makes a directory the agent's user (65532) can read.
func mountDir(t *testing.T, files map[string][]byte) string {
	t.Helper()
	d := t.TempDir()
	if err := os.Chmod(d, 0o755); err != nil {
		t.Fatal(err)
	}
	for n, b := range files {
		p := filepath.Join(d, n)
		if err := os.WriteFile(p, b, 0o644); err != nil {
			t.Fatal(err)
		}
		if err := os.Chmod(p, 0o644); err != nil {
			t.Fatal(err)
		}
	}
	return d
}

func readCert(t *testing.T, f string) []byte {
	t.Helper()
	b, err := os.ReadFile(filepath.Join(certDir, f))
	if err != nil {
		t.Fatal(err)
	}
	return b
}

// startAgent runs the real agent image in JWT mode with mTLS against the LB. The container is removed at the end
// (its logs are kept for the secrets scan).
func (s *scenario) startAgent(o agentOpts) *agent {
	s.t.Helper()
	t := s.root // temporary directories and cleanup must outlive the current step
	if o.cluster == "" {
		o.cluster = "k8"
	}
	if o.network == "" {
		o.network, o.metrics = Network, true
	}
	if o.name == "" {
		o.name = o.cert
	}
	if o.volume == "" {
		o.volume = s.newVolume("cred-" + o.name)
	}
	a := &agent{s: s, name: "e2e-" + o.name + "-" + s.sfx, volume: o.volume}
	mtls := mountDir(t, map[string][]byte{"tls.crt": readCert(t, o.cert+".pem"), "tls.key": readCert(t, o.cert+".key"), "ca.crt": readCert(t, "piko-test-ca.pem")})
	run := []string{"run", "-d", "--name", a.name, "--network", o.network, "--read-only", "--cap-drop", "ALL",
		"-v", mtls + ":/mtls:ro", "-v", o.volume + ":/var/lib/piko-tunnel"}
	args := []string{"--piko-url=https://lb:8443/proxy/" + o.cluster, "--tls-server-name=lb", "--tenant-id=" + selector,
		"--endpoint-id=" + o.endpoint, "--endpoint-url=http://echo:9000", "--mtls=true", "--mtls-dir=/mtls",
		"--metrics-addr=:9100", "--drain-timeout=5s"}
	if o.key != "" {
		secrets.Add("enrollment key", o.key)
		run = append(run, "-v", mountDir(t, map[string][]byte{"key": []byte(o.key)})+":/enroll:ro")
		args = append(args, "--enrollment-token-file=/enroll/key")
	}
	if o.metrics {
		run = append(run, "-p", "127.0.0.1::9100")
	}
	for k, v := range o.env {
		run = append(run, "-e", k+"="+v)
	}
	restore(s.root, func() { a.remove() })
	if _, err := Docker(append(append(run, agentImage), append(args, o.args...)...)...); err != nil {
		s.t.Fatal(err)
	}
	if o.metrics {
		// An agent that exits at once has no port any more; that is for the caller to judge.
		if out, err := Docker("port", a.name, "9100/tcp"); err == nil {
			a.metrics = "http://" + strings.TrimSpace(strings.SplitN(out, "\n", 2)[0])
		}
	}
	return a
}

func (a *agent) logs() string {
	out, err := Logs(a.name)
	if err != nil {
		a.s.t.Logf("logs of %s: %v", a.name, err)
	}
	return out
}

func (a *agent) stop() {
	if _, err := Docker("stop", "-t", "20", a.name); err != nil {
		a.s.t.Fatal(err)
	}
}

func (a *agent) start() {
	if _, err := Docker("start", a.name); err != nil {
		a.s.t.Fatal(err)
	}
	if a.metrics != "" { // the published port changes with every start
		if out, err := Docker("port", a.name, "9100/tcp"); err == nil {
			a.metrics = "http://" + strings.TrimSpace(strings.SplitN(out, "\n", 2)[0])
		}
	}
}

// remove stops the container, keeps its logs and removes it.
func (a *agent) remove() {
	if a.removed {
		return
	}
	a.removed = true
	_, _ = Docker("stop", "-t", "10", a.name)
	out, err := Logs(a.name)
	if err != nil {
		return // it was never created
	}
	archive(a.name, out)
	if a.s.root.Failed() || a.s.t.Failed() {
		lines := strings.Split(strings.TrimSpace(out), "\n")
		if len(lines) > 25 {
			lines = lines[len(lines)-25:]
		}
		text := strings.Join(lines, "\n")
		if f := secrets.Scan(a.name, text); len(f) == 0 {
			a.s.root.Logf("last log lines of %s:\n%s", a.name, text)
		} else {
			a.s.root.Logf("log of %s not printed: it holds %v", a.name, f)
		}
	}
	_, _ = Docker("rm", "-f", a.name)
}

// waitExit waits for the container to end and returns its exit code.
func (a *agent) waitExit(timeout time.Duration) int {
	a.s.t.Helper()
	code := -1
	eventually(a.s.t, timeout, a.name+" to exit", func() bool {
		out, err := Docker("inspect", "-f", "{{.State.Running}} {{.State.ExitCode}}", a.name)
		f := strings.Fields(out)
		if err != nil || len(f) != 2 || f[0] == "true" {
			return false
		}
		code, _ = strconv.Atoi(f[1])
		return true
	})
	return code
}

func (a *agent) metric(name string) float64 {
	v, _ := metric(a.metrics, name)
	return v
}

// waitTunnel waits until a request to the endpoint answers 200.
func (a *agent) waitTunnel(endpoint string) {
	a.s.t.Helper()
	eventually(a.s.t, 30*time.Second, "the tunnel for "+endpoint, func() bool { return proxyStatus(endpoint) == 200 })
}

// volumeFile reads a file of a credential volume.
func volumeFile(t *testing.T, volume, name string) string {
	t.Helper()
	out, err := Docker("run", "--rm", "-v", volume+":/v:ro", alpineImage, "cat", "/v/"+name)
	if err != nil {
		t.Fatalf("read %s of the credential volume: %v", name, err)
	}
	v := strings.TrimSpace(out)
	if strings.HasPrefix(v, "pkc_") {
		secrets.Add("credential", v)
	}
	return v
}

// enrolled is an agent with a running tunnel on an endpoint of its own.
type enrolled struct {
	a        *agent
	endpoint string // carries the load
	extra    string // a second assigned endpoint, unused by any tunnel, for upgrade probes
	cred     string
	id       string
}

// enrolledAgent gives the certificate two endpoints of this scenario, enrolls a real agent with a one-time key and
// waits for its tunnel.
func (s *scenario) enrolledAgent(cert, tenant string) enrolled {
	s.t.Helper()
	s.claimCert(cert)
	e := enrolled{endpoint: s.newEndpoint("app", tenant, "k8"), extra: s.newEndpoint("probe", tenant, "k8")}
	s.setRegistry(cert, map[string]any{"endpoints": []string{e.endpoint, e.extra}})
	k := s.newKey(map[string]any{"tenant_id": tenant})
	e.a = s.startAgent(agentOpts{cert: cert, endpoint: e.endpoint, key: k.Token})
	e.a.waitTunnel(e.endpoint)
	e.cred = volumeFile(s.t, e.a.volume, "credential")
	e.id = volumeFile(s.t, e.a.volume, "credential.uuid")
	return e
}

func (a *agent) running() bool {
	out, err := Docker("inspect", "-f", "{{.State.Running}}", a.name)
	return err == nil && strings.TrimSpace(out) == "true"
}
