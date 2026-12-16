// Package pikoserver starts a real Piko server (built from the pinned commit) for tests, and mints
// ES256 tokens it accepts. The binary path comes from PIKO_BIN; without it the tests that need it
// are skipped and reported as skipped.
package pikoserver

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"crypto/x509"
	"encoding/base64"
	"encoding/json"
	"encoding/pem"
	"fmt"
	"io"
	"log"
	"net"
	"net/http"
	"net/http/httptest"
	"net/http/httputil"
	"net/url"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/yogzblr/jwks-issuer/agent/test/fakebackend"
)

// Issuer signs tokens with a fresh ES256 key.
type Issuer struct {
	key      *ecdsa.PrivateKey
	Issuer   string
	Audience string
	mu       sync.Mutex
	Minted   []string
}

// NewIssuer creates a key.
func NewIssuer(t testing.TB, iss, aud string) *Issuer {
	k, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	return &Issuer{key: k, Issuer: iss, Audience: aud}
}

// PublicPEM returns the public key for Piko's ecdsa-public-key setting.
func (i *Issuer) PublicPEM() string {
	der, _ := x509.MarshalPKIXPublicKey(&i.key.PublicKey)
	return string(pem.EncodeToMemory(&pem.Block{Type: "PUBLIC KEY", Bytes: der}))
}

func b64(b []byte) string { return base64.RawURLEncoding.EncodeToString(b) }

// Token mints a JWT that expires after lifetime and allows the given endpoints (empty = all).
func (i *Issuer) Token(endpoints []string, lifetime time.Duration) (string, time.Time) {
	now := time.Now()
	exp := now.Add(lifetime)
	claims := map[string]any{
		"iss": i.Issuer, "aud": []string{i.Audience}, "iat": now.Unix(), "nbf": now.Add(-time.Minute).Unix(),
		"exp": exp.Unix(), "jti": b64(sha256Sum(fmt.Sprint(now.UnixNano()))[:8]),
		"piko": map[string]any{"endpoints": endpoints},
	}
	h, _ := json.Marshal(map[string]string{"alg": "ES256", "typ": "JWT"})
	c, _ := json.Marshal(claims)
	signing := b64(h) + "." + b64(c)
	d := sha256.Sum256([]byte(signing))
	r, s, err := ecdsa.Sign(rand.Reader, i.key, d[:])
	if err != nil {
		panic(err)
	}
	sig := make([]byte, 64)
	r.FillBytes(sig[:32])
	s.FillBytes(sig[32:])
	tok := signing + "." + b64(sig)
	i.mu.Lock()
	i.Minted = append(i.Minted, tok)
	i.mu.Unlock()
	return tok, exp
}

func sha256Sum(s string) []byte { d := sha256.Sum256([]byte(s)); return d[:] }

// MintedTokens returns every token minted so far.
func (i *Issuer) MintedTokens() []string {
	i.mu.Lock()
	defer i.mu.Unlock()
	return append([]string(nil), i.Minted...)
}

// Server is a running Piko server.
type Server struct {
	ProxyAddr, UpstreamAddr, AdminAddr string
	cmd                                *exec.Cmd
	exited                             chan struct{} // closed when cmd has been waited for (set by tryStart)
}

// ProxyURL is the base URL of the proxy port.
func (s *Server) ProxyURL() string { return "http://" + s.ProxyAddr }

// UpstreamURL is the base URL of the upstream port (no path prefix).
func (s *Server) UpstreamURL() string { return "http://" + s.UpstreamAddr }

func freeAddr(t testing.TB) string {
	l, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer l.Close()
	return l.Addr().String()
}

// Start launches the server verifying tokens from iss. It skips the test when PIKO_BIN is unset.
func Start(t testing.TB, iss *Issuer) *Server {
	t.Helper()
	bin := os.Getenv("PIKO_BIN")
	if bin == "" {
		t.Skip("SKIPPED: PIKO_BIN is not set (path of a piko binary built from commit 5582231); this test needs a real Piko server")
	}
	// The ports are picked free and released before Piko binds them, so another process (or another
	// test in the same run) can take one in between: Piko then exits with "address already in use".
	// That is a property of this helper, not of the code under test, so retry with fresh ports.
	const attempts = 5
	var last string
	for i := 0; i < attempts; i++ {
		s, out, retry := tryStart(t, bin, iss)
		if s != nil {
			return s
		}
		last = out
		if !retry {
			break
		}
		t.Logf("piko start attempt %d of %d: port already in use, retrying with new ports", i+1, attempts)
	}
	t.Fatalf("piko did not become healthy:\n%s", last)
	return nil
}

// tryStart launches one server on fresh ports. It returns the server when healthy; otherwise nil,
// the server output, and whether the failure was a port collision (worth retrying).
func tryStart(t testing.TB, bin string, iss *Issuer) (*Server, string, bool) {
	s := &Server{ProxyAddr: freeAddr(t), UpstreamAddr: freeAddr(t), AdminAddr: freeAddr(t)}
	args := []string{"server",
		"--proxy.bind-addr", s.ProxyAddr, "--upstream.bind-addr", s.UpstreamAddr, "--admin.bind-addr", s.AdminAddr,
		"--cluster.gossip.bind-addr", freeAddr(t),
		"--config.path", writeConfig(t, iss),
		"--log.level", logLevel(), "--grace-period", "1s",
	}
	s.cmd = exec.Command(bin, args...)
	out := &lockedBuf{}
	s.cmd.Stdout, s.cmd.Stderr = out, out
	if err := s.cmd.Start(); err != nil {
		t.Fatal(err)
	}
	exited := make(chan struct{})
	s.exited = exited
	go func() { _ = s.cmd.Wait(); close(exited) }()
	kill := func() { _ = s.cmd.Process.Kill(); <-exited }
	t.Cleanup(func() {
		kill()
		if t.Failed() {
			t.Logf("piko output:\n%s", out.String())
		}
	})
	deadline := time.Now().Add(10 * time.Second)
	for time.Now().Before(deadline) {
		select {
		case <-exited:
			return nil, out.String(), strings.Contains(out.String(), "address already in use")
		default:
		}
		resp, err := http.Get("http://" + s.AdminAddr + "/health")
		if err == nil {
			resp.Body.Close()
			if resp.StatusCode == 200 {
				return s, "", false
			}
		}
		time.Sleep(50 * time.Millisecond)
	}
	kill()
	return nil, out.String(), false
}

// Restart kills the server and starts it again on the same ports (simulates a Piko outage).
func (s *Server) Restart(t testing.TB, iss *Issuer, down time.Duration) {
	t.Helper()
	_ = s.cmd.Process.Kill()
	if s.exited != nil {
		<-s.exited // the waiting goroutine of tryStart owns Wait
	} else {
		_, _ = s.cmd.Process.Wait()
	}
	s.exited = nil
	time.Sleep(down)
	args := s.cmd.Args[1:]
	s.cmd = exec.Command(s.cmd.Path, args...)
	if err := s.cmd.Start(); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = s.cmd.Process.Kill(); _, _ = s.cmd.Process.Wait() })
	deadline := time.Now().Add(10 * time.Second)
	for time.Now().Before(deadline) {
		if resp, err := http.Get("http://" + s.AdminAddr + "/health"); err == nil {
			resp.Body.Close()
			if resp.StatusCode == 200 {
				return
			}
		}
		time.Sleep(50 * time.Millisecond)
	}
	t.Fatal("piko did not come back")
}

// Front is a stand-in for NGINX: it strips prefix and forwards (including WebSocket upgrades) to the
// Piko upstream port, and records every path it saw.
type Front struct {
	*httptest.Server
	mu    sync.Mutex
	paths []string
}

// Paths returns the request paths seen, prefix included.
func (f *Front) Paths() []string {
	f.mu.Lock()
	defer f.mu.Unlock()
	return append([]string(nil), f.paths...)
}

// NewFront starts the front end for prefix (for example "/proxy/k8").
func NewFront(t testing.TB, s *Server, prefix string) *Front {
	target, _ := url.Parse(s.UpstreamURL())
	rp := httputil.NewSingleHostReverseProxy(target)
	rp.ErrorLog = log.New(io.Discard, "", 0)
	f := &Front{}
	f.Server = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		f.mu.Lock()
		f.paths = append(f.paths, r.URL.Path)
		f.mu.Unlock()
		if !strings.HasPrefix(r.URL.Path, prefix+"/") {
			http.NotFound(w, r)
			return
		}
		r.URL.Path = strings.TrimPrefix(r.URL.Path, prefix)
		rp.ServeHTTP(w, r)
	}))
	t.Cleanup(f.Server.Close)
	return f
}

// TokenHook answers /v1/token with a real ES256 JWT for the credential cred.
func (i *Issuer) TokenHook(cred string, lifetime time.Duration, endpoints ...string) func(*fakebackend.Request) *fakebackend.Response {
	return func(r *fakebackend.Request) *fakebackend.Response {
		if r.Header.Get("Authorization") != "Bearer "+cred {
			return &fakebackend.Response{Status: 401, Body: `{"error":"unauthorized"}`}
		}
		tok, exp := i.Token(endpoints, lifetime)
		b, _ := json.Marshal(map[string]any{"access_token": tok, "token_type": "Bearer",
			"expires_at": exp.UTC().Format(time.RFC3339), "expires_in": int(lifetime.Seconds())})
		return &fakebackend.Response{Status: 200, Body: string(b)}
	}
}

type lockedBuf struct {
	mu sync.Mutex
	b  strings.Builder
}

func (l *lockedBuf) Write(p []byte) (int, error) {
	l.mu.Lock()
	defer l.mu.Unlock()
	return l.b.Write(p)
}
func (l *lockedBuf) String() string { l.mu.Lock(); defer l.mu.Unlock(); return l.b.String() }

func logLevel() string {
	if v := os.Getenv("PIKO_LOG_LEVEL"); v != "" {
		return v
	}
	return "error"
}

// TenantID is the Piko tenant selector the test server accepts. Piko only accepts an
// x-piko-tenant-id header for a tenant listed under upstream.tenants; with just upstream.auth
// (the default tenant) any non-empty tenant id is refused as an unknown tenant.
const TenantID = "piko-jwt"

func writeConfig(t testing.TB, iss *Issuer) string {
	pemKey := strings.ReplaceAll(strings.TrimSpace(iss.PublicPEM()), "\n", "\n          ")
	cfg := "upstream:\n  tenants:\n    - id: " + TenantID + "\n      auth:\n        ecdsa_public_key: |\n          " + pemKey +
		"\n        issuer: " + iss.Issuer + "\n        audience: " + iss.Audience + "\n"
	p := filepath.Join(t.TempDir(), "piko.yaml")
	if err := os.WriteFile(p, []byte(cfg), 0o600); err != nil {
		t.Fatal(err)
	}
	return p
}
