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
	"net"
	"net/http"
	"os"
	"os/exec"
	"strings"
	"sync"
	"testing"
	"time"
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
	s := &Server{ProxyAddr: freeAddr(t), UpstreamAddr: freeAddr(t), AdminAddr: freeAddr(t)}
	args := []string{"server",
		"--proxy.bind-addr", s.ProxyAddr, "--upstream.bind-addr", s.UpstreamAddr, "--admin.bind-addr", s.AdminAddr,
		"--cluster.gossip.bind-addr", freeAddr(t),
		"--upstream.auth.ecdsa-public-key", iss.PublicPEM(),
		"--upstream.auth.issuer", iss.Issuer, "--upstream.auth.audience", iss.Audience,
		"--log.level", "warn", "--grace-period", "1s",
	}
	s.cmd = exec.Command(bin, args...)
	var out strings.Builder
	s.cmd.Stdout, s.cmd.Stderr = &out, &out
	if err := s.cmd.Start(); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		_ = s.cmd.Process.Kill()
		_, _ = s.cmd.Process.Wait()
		if t.Failed() {
			t.Logf("piko output:\n%s", out.String())
		}
	})
	deadline := time.Now().Add(10 * time.Second)
	for time.Now().Before(deadline) {
		resp, err := http.Get("http://" + s.AdminAddr + "/health")
		if err == nil {
			resp.Body.Close()
			if resp.StatusCode == 200 {
				return s
			}
		}
		time.Sleep(50 * time.Millisecond)
	}
	t.Fatalf("piko did not become healthy:\n%s", out.String())
	return nil
}
