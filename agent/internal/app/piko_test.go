package app

import (
	"bytes"
	"context"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/yogzblr/jwks-issuer/agent/test/fakebackend"
	"github.com/yogzblr/jwks-issuer/agent/test/pikoserver"
)

// Real Piko server tests (PIKO_BIN); skipped, and reported as skipped, without it.

type safeBuf struct {
	mu sync.Mutex
	b  bytes.Buffer
}

func (s *safeBuf) Write(p []byte) (int, error) { s.mu.Lock(); defer s.mu.Unlock(); return s.b.Write(p) }
func (s *safeBuf) String() string              { s.mu.Lock(); defer s.mu.Unlock(); return s.b.String() }

func freePort(t *testing.T) string {
	l, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer l.Close()
	return l.Addr().String()
}

func echoBackend(t *testing.T) *httptest.Server {
	b := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = io.WriteString(w, "echo:"+r.Method+":"+r.URL.Path+":"+r.Header.Get("X-Piko-Endpoint"))
	}))
	t.Cleanup(b.Close)
	return b
}

func through(piko *pikoserver.Server, path string) (int, string, error) {
	req, _ := http.NewRequest("GET", piko.ProxyURL()+path, nil)
	req.Header.Set("x-piko-endpoint", "orders-api")
	resp, err := (&http.Client{Timeout: 5 * time.Second}).Do(req)
	if err != nil {
		return 0, "", err
	}
	defer resp.Body.Close()
	b, _ := io.ReadAll(resp.Body)
	return resp.StatusCode, string(b), nil
}

func waitUntil(t *testing.T, what string, d time.Duration, f func() bool) {
	t.Helper()
	end := time.Now().Add(d)
	for time.Now().Before(end) {
		if f() {
			return
		}
		time.Sleep(25 * time.Millisecond)
	}
	t.Fatalf("timed out waiting for %s", what)
}

// The whole agent against a real Piko server: enrollment through the fake edge, a real JWT, the
// tunnel through a front that strips /proxy/k8, forwarding to a backend, status endpoints, a canary
// scan of everything the agent printed, and a clean stop (exit 0).
func TestRealPikoFullAgent(t *testing.T) {
	iss := pikoserver.NewIssuer(t, "https://issuer.piko.test", "piko-k8")
	piko := pikoserver.Start(t, iss)
	front := pikoserver.NewFront(t, piko, "/proxy/k8")
	edge := fakebackend.New(t)
	edge.AddEnrollKey(enrollKey)
	edge.Minter = func() (string, time.Time) { return iss.Token([]string{"orders-api"}, 8*time.Second) }
	backend := echoBackend(t)
	dir := t.TempDir()
	metrics := freePort(t)

	args := []string{"--endpoint-id", "orders-api", "--endpoint-url", backend.URL,
		"--piko-url", front.URL + "/proxy/k8", "--token-url", edge.URL + "/proxy/k8", "--allow-insecure-piko",
		"--tenant-id", pikoserver.TenantID, "--credential-file", filepath.Join(dir, "credential"),
		"--metrics-addr", metrics, "--drain-timeout", "2s", "--log-level", "debug"}
	envm := map[string]string{"PIKO_ENROLLMENT_TOKEN": enrollKey}
	e := Env{Get: func(k string) string { return envm[k] }, All: func() []string { return nil }, Unset: func(k string) { delete(envm, k) }}

	ctx, cancel := context.WithCancel(context.Background())
	var out, errOut safeBuf
	done := make(chan int, 1)
	go func() { done <- Run(ctx, args, e, &out, &errOut, nil) }()

	waitUntil(t, "traffic through Piko", 20*time.Second, func() bool {
		c, b, err := through(piko, "/hello")
		return err == nil && c == 200 && b == "echo:GET:/hello:"
	})
	// The platform headers added by Piko/edge never reach the backend (x-piko-endpoint was sent).
	// Status endpoints.
	get := func(p string) (int, string) {
		resp, err := http.Get("http://" + metrics + p)
		if err != nil {
			t.Fatal(err)
		}
		defer resp.Body.Close()
		b, _ := io.ReadAll(resp.Body)
		return resp.StatusCode, string(b)
	}
	if c, _ := get("/healthz"); c != 200 {
		t.Fatalf("healthz %d", c)
	}
	waitUntil(t, "readyz", 5*time.Second, func() bool { c, _ := get("/readyz"); return c == 200 })
	_, m := get("/metrics")
	for _, want := range []string{`tunnel_state{state="Ready"} 1`, "tunnel_listeners 1", `tunnel_requests_total{code="200"}`, "tunnel_build_info", "tunnel_cert_not_after_seconds -1"} {
		if !strings.Contains(m, want) {
			t.Errorf("metrics lack %q", want)
		}
	}

	cancel()
	select {
	case code := <-done:
		if code != 0 {
			t.Fatalf("exit %d\n%s\n%s", code, out.String(), errOut.String())
		}
	case <-time.After(10 * time.Second):
		t.Fatal("no exit after cancel")
	}

	// Canary (P-14, P-26): no credential, enrollment key or token in logs, metrics or errors.
	credB, _ := os.ReadFile(filepath.Join(dir, "credential"))
	secrets := append([]string{enrollKey, strings.TrimSpace(string(credB))}, iss.MintedTokens()...)
	all := out.String() + errOut.String() + m
	for _, s := range secrets {
		if s != "" && strings.Contains(all, s) {
			t.Fatalf("secret leaked: %.12s...", s)
		}
	}
	if edge.Enrollments() != 1 {
		t.Fatalf("enrollments %d", edge.Enrollments())
	}
}

// P-11: static mode against a Piko server with a static key; the migration warning is logged; no
// token call is made.
func TestRealPikoStaticMode(t *testing.T) {
	iss := pikoserver.NewIssuer(t, "https://issuer.piko.test", "piko-k8")
	piko := pikoserver.Start(t, iss)
	front := pikoserver.NewFront(t, piko, "/proxy/k8")
	edge := fakebackend.New(t)
	backend := echoBackend(t)
	dir := t.TempDir()
	tok, _ := iss.Token([]string{"orders-api"}, time.Hour)
	tf := filepath.Join(dir, "token")
	_ = os.WriteFile(tf, []byte(tok+"\n"), 0o600)

	args := []string{"--endpoint-id", "orders-api", "--endpoint-url", backend.URL,
		"--piko-url", front.URL + "/proxy/k8", "--token-url", edge.URL, "--allow-insecure-piko",
		"--tenant-id", pikoserver.TenantID, "--auth-mode", "static", "--token-file", tf,
		"--metrics-addr", freePort(t), "--drain-timeout", "1s"}
	e := Env{Get: func(string) string { return "" }, All: func() []string { return nil }, Unset: func(string) {}}
	ctx, cancel := context.WithCancel(context.Background())
	var out, errOut safeBuf
	done := make(chan int, 1)
	go func() { done <- Run(ctx, args, e, &out, &errOut, nil) }()
	waitUntil(t, "traffic through Piko", 20*time.Second, func() bool {
		c, b, err := through(piko, "/s")
		return err == nil && c == 200 && b == "echo:GET:/s:"
	})
	cancel()
	if code := <-done; code != 0 {
		t.Fatalf("exit %d", code)
	}
	if !strings.Contains(out.String(), "static auth mode is for migration only") {
		t.Fatalf("no migration warning:\n%s", out.String())
	}
	if len(edge.Requests()) != 0 {
		t.Fatalf("static mode called the token endpoint %d times", len(edge.Requests()))
	}
	if strings.Contains(out.String()+errOut.String(), tok) {
		t.Fatal("the static token was logged")
	}
}
