package app

import (
	"bytes"
	"context"
	"io"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/yogzblr/jwks-issuer/agent/test/fakebackend"
)

const enrollKey = "pke_AbC-123_xyz"

type runner struct {
	t     *testing.T
	f     *fakebackend.Fake
	dir   string
	envm  map[string]string
	unset []string
}

func newRunner(t *testing.T) *runner {
	f := fakebackend.New(t)
	f.AddEnrollKey(enrollKey)
	return &runner{t: t, f: f, dir: t.TempDir(), envm: map[string]string{}}
}

func (r *runner) args(extra ...string) []string {
	return append([]string{"--endpoint-id", "orders-api", "--endpoint-url", "http://127.0.0.1:3000",
		"--piko-url", r.f.URL + "/proxy/k8", "--allow-insecure-piko", "--tenant-id", "piko-jwt",
		"--credential-file", filepath.Join(r.dir, "credential"), "--metrics-addr", "127.0.0.1:0"}, extra...)
}

func (r *runner) env() Env {
	return Env{
		Get: func(k string) string { return r.envm[k] },
		All: func() []string {
			var o []string
			for k, v := range r.envm {
				o = append(o, k+"="+v)
			}
			return o
		},
		Unset: func(k string) { r.unset = append(r.unset, k); delete(r.envm, k) },
	}
}

func (r *runner) run(args []string, run RunFunc) (code int, out, errOut string) {
	var o, e bytes.Buffer
	code = Run(context.Background(), args, r.env(), &o, &e, run)
	return code, o.String(), e.String()
}

// P-01: validation failures exit 78 with a one-line message on stderr and nothing is called.
func TestExit78OnBadConfig(t *testing.T) {
	r := newRunner(t)
	code, _, errOut := r.run([]string{"--piko-url", "https://h/p"}, nil)
	if code != 78 || strings.Count(strings.TrimSpace(errOut), "\n") != 0 || !strings.Contains(errOut, "--endpoint-id") {
		t.Fatalf("code=%d err=%q", code, errOut)
	}
	if len(r.f.Requests()) != 0 {
		t.Fatal("the backend was called")
	}
}

// P-26: --help and --version print no secret, and there is no flag for the enrollment token.
func TestHelpVersionAndNoTokenFlag(t *testing.T) {
	r := newRunner(t)
	r.envm["PIKO_ENROLLMENT_TOKEN"] = enrollKey
	for _, a := range [][]string{{"--help"}, {"--version"}} {
		code, out, errOut := r.run(a, nil)
		if code != 0 || strings.Contains(out+errOut, enrollKey) {
			t.Fatalf("%v: code=%d", a, code)
		}
	}
	code, _, errOut := r.run(r.args("--enrollment-token="+enrollKey), nil)
	if code != 78 || !strings.Contains(errOut, "unknown flag") || strings.Contains(errOut, enrollKey) {
		t.Fatalf("code=%d %q", code, errOut)
	}
}

// P-24, P-17, P-14: enrollment from the environment; the variable is unset; a canary scan of all
// output finds no token, credential or access token.
func TestEnrollFromEnvironmentAndCanary(t *testing.T) {
	r := newRunner(t)
	r.envm["PIKO_ENROLLMENT_TOKEN"] = enrollKey
	var seen *Deps
	code, out, errOut := r.run(r.args("--log-level", "debug"), func(_ context.Context, d *Deps) error { seen = d; return nil })
	if code != 0 {
		t.Fatalf("code=%d out=%s err=%s", code, out, errOut)
	}
	if len(r.unset) != 1 || r.unset[0] != "PIKO_ENROLLMENT_TOKEN" {
		t.Fatalf("the variable was not unset: %v", r.unset)
	}
	cred, _ := os.ReadFile(filepath.Join(r.dir, "credential"))
	credStr := strings.TrimSpace(string(cred))
	if !strings.HasPrefix(credStr, "pkc_") {
		t.Fatalf("credential file: %q", cred)
	}
	if seen == nil || seen.FirstTok == nil {
		t.Fatal("the run function did not get the enrollment token")
	}
	for _, secret := range []string{enrollKey, credStr, seen.FirstTok.Access.Reveal()} {
		if strings.Contains(out+errOut, secret) {
			t.Fatalf("secret leaked into the output: %q", secret)
		}
	}
	if !strings.Contains(out, `"component":"agent"`) || !strings.Contains(out, `"endpoint_id":"orders-api"`) {
		t.Fatalf("fixed log fields missing: %s", out)
	}
}

// P-25 at process level: both sources set exits 78 before any call.
func TestBothTokenSourcesExit78(t *testing.T) {
	r := newRunner(t)
	r.envm["PIKO_ENROLLMENT_TOKEN"] = enrollKey
	tf := filepath.Join(r.dir, "t")
	os.WriteFile(tf, []byte(enrollKey), 0o600)
	code, _, errOut := r.run(r.args("--enrollment-token-file", tf), nil)
	if code != 78 || !strings.Contains(errOut, "twice") || len(r.f.Requests()) != 0 {
		t.Fatalf("code=%d %q", code, errOut)
	}
	if strings.Contains(errOut, enrollKey) {
		t.Fatal("echoed the token")
	}
}

// P-38: --enroll-only enrolls, saves, exits 0 without running a tunnel; with a credential present it does
// nothing and exits 0.
func TestEnrollOnly(t *testing.T) {
	r := newRunner(t)
	r.envm["PIKO_ENROLLMENT_TOKEN"] = enrollKey
	called := false
	run := func(context.Context, *Deps) error { called = true; return nil }
	code, out, errOut := r.run(r.args("--enroll-only"), run)
	if code != 0 || called {
		t.Fatalf("code=%d called=%v %s %s", code, called, out, errOut)
	}
	if r.f.Enrollments() != 1 || r.f.Count("/v1/token") != 0 {
		t.Fatalf("enrollments=%d token calls=%d", r.f.Enrollments(), r.f.Count("/v1/token"))
	}
	n := len(r.f.Requests())
	code, _, _ = r.run(r.args("--enroll-only"), run)
	if code != 0 || called || len(r.f.Requests()) != n {
		t.Fatalf("second run: code=%d called=%v extra requests=%d", code, called, len(r.f.Requests())-n)
	}
}

// P-20: restart after enrollment uses the stored credential; the token is not needed any more.
func TestRestartUsesStoredCredential(t *testing.T) {
	r := newRunner(t)
	r.envm["PIKO_ENROLLMENT_TOKEN"] = enrollKey
	if code, o, e := r.run(r.args("--enroll-only"), nil); code != 0 {
		t.Fatalf("%d %s %s", code, o, e)
	}
	delete(r.envm, "PIKO_ENROLLMENT_TOKEN")
	var got *Deps
	code, out, errOut := r.run(r.args(), func(_ context.Context, d *Deps) error { got = d; return nil })
	if code != 0 || got == nil || got.FirstTok != nil {
		t.Fatalf("code=%d %s %s", code, out, errOut)
	}
	tok, err := got.Client.Mint(context.Background())
	if err != nil || tok.Access.Empty() {
		t.Fatalf("mint with the stored credential: %v", err)
	}
	if r.f.Enrollments() != 1 {
		t.Fatal("re-enrolled")
	}
}

// Without a credential and without a token: exit 78 with a clear message.
func TestNoCredentialNoToken(t *testing.T) {
	r := newRunner(t)
	code, out, _ := r.run(r.args(), nil)
	if code != 78 || !strings.Contains(out, "no enrollment token") {
		t.Fatalf("code=%d %s", code, out)
	}
}

// P-18 at process level: unwritable credential directory exits 78 before /v1/enroll.
func TestUnwritableCredentialDirExit78(t *testing.T) {
	r := newRunner(t)
	r.envm["PIKO_ENROLLMENT_TOKEN"] = enrollKey
	blocker := filepath.Join(r.dir, "afile")
	os.WriteFile(blocker, nil, 0o600)
	code, _, _ := r.run(r.args("--credential-file", filepath.Join(blocker, "credential")), nil)
	if code != 78 || len(r.f.Requests()) != 0 {
		t.Fatalf("code=%d requests=%d", code, len(r.f.Requests()))
	}
}

// The k8s-secret store refuses to start outside a cluster (exit 78, one line). P-31 is in the enroll and
// tokenclient tests, which drive the store against the fake API server.
func TestK8sStoreOutsideCluster(t *testing.T) {
	r := newRunner(t)
	code, out, _ := r.run(r.args("--credential-store", "k8s-secret", "--credential-secret-name", "acme-cred"), nil)
	if code != 78 || !strings.Contains(out, "not running in a Kubernetes cluster") {
		t.Fatalf("outside a cluster: code=%d %s", code, out)
	}
}

// P-26 / P-14: a child process does not inherit the unset token (the real os.Unsetenv path).
func TestUnsetenvReallyRemovesFromChildren(t *testing.T) {
	t.Setenv("PIKO_ENROLLMENT_TOKEN", enrollKey)
	e := OSEnv()
	e.Unset("PIKO_ENROLLMENT_TOKEN")
	out, err := exec.Command("sh", "-c", "echo \"[$PIKO_ENROLLMENT_TOKEN]\"").Output()
	if err != nil {
		t.Skip("no sh")
	}
	if strings.TrimSpace(string(out)) != "[]" {
		t.Fatalf("child saw the token: %q", out)
	}
}

// K-6: the enrollment outcome is counted in tunnel_enrollments_total on /metrics. Enrollment runs before the tunnel
// phase creates the metrics, so the results have to be carried over.
func TestEnrollmentIsCountedInMetrics(t *testing.T) {
	r := newRunner(t)
	r.envm["PIKO_ENROLLMENT_TOKEN"] = enrollKey
	addr := freePort(t)
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	var out safeBuf
	done := make(chan int, 1)
	go func() {
		done <- Run(ctx, r.args("--metrics-addr", addr), r.env(), &out, &out, func(ctx context.Context, d *Deps) error {
			d.FirstTok = nil
			d.Client.BaseURL = "http://127.0.0.1:1" // token calls fail and are retried, so the status server stays up
			return RunTunnel(ctx, d)
		})
	}()
	waitUntil(t, "tunnel_enrollments_total", 10*time.Second, func() bool {
		resp, err := http.Get("http://" + addr + "/metrics")
		if err != nil {
			return false
		}
		defer resp.Body.Close()
		b, _ := io.ReadAll(resp.Body)
		return strings.Contains(string(b), `tunnel_enrollments_total{result="success"} 1`)
	})
	cancel()
	<-done
}
