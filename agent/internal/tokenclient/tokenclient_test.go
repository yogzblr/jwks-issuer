package tokenclient

import (
	"bufio"
	"context"
	"crypto/tls"
	"errors"
	"io"
	"net"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/yogzblr/jwks-issuer/agent/internal/credstore"
	"github.com/yogzblr/jwks-issuer/agent/internal/redact"
	"github.com/yogzblr/jwks-issuer/agent/test/fakebackend"
	"github.com/yogzblr/jwks-issuer/agent/test/fakek8s"
	"github.com/yogzblr/jwks-issuer/agent/test/pki"
)

var ctx = context.Background()

func newClient(t *testing.T, f *fakebackend.Fake, prefix string, cred redact.Secret) *Client {
	return &Client{
		BaseURL: f.URL + prefix, TenantID: "piko-jwt", EndpointID: "orders-api",
		HTTP: NewHTTPClient(&tls.Config{MinVersion: tls.VersionTLS12}, nil), Creds: StaticCredentials{cred},
	}
}

// P-33: the token call goes to <prefix>/v1/token and the enroll call to <prefix>/v1/enroll.
func TestPaths(t *testing.T) {
	f := fakebackend.New(t)
	f.AddCredential("pkc_good")
	f.AddEnrollKey("pke_one")
	c := newClient(t, f, "/proxy/k8", "pkc_good")
	if _, err := c.Mint(ctx); err != nil {
		t.Fatal(err)
	}
	if _, err := c.Enroll(ctx, "pke_one", "123e4567-e89b-42d3-a456-426614174000"); err != nil {
		t.Fatal(err)
	}
	reqs := f.Requests()
	if reqs[0].Path != "/proxy/k8/v1/token" || reqs[1].Path != "/proxy/k8/v1/enroll" {
		t.Fatalf("paths: %s %s", reqs[0].Path, reqs[1].Path)
	}
}

// P-34: the agent never sends X-Piko-Tenant-Id (the --tenant-id value is the Piko selector, not the
// customer tenant), X-Client-* or X-Piko-Cluster; only X-Piko-Endpoint-Id is informational; the secret
// is only in Authorization. Checked on both /v1/token and /v1/enroll.
func TestHeaders(t *testing.T) {
	f := fakebackend.New(t)
	f.AddCredential("pkc_good")
	c := newClient(t, f, "/proxy/k8", "pkc_good")
	f.AddEnrollKey("pke_one")
	if _, err := c.Mint(ctx); err != nil {
		t.Fatal(err)
	}
	if _, err := c.Enroll(ctx, "pke_one", "123e4567-e89b-42d3-a456-426614174000"); err != nil {
		t.Fatal(err)
	}
	for i, r := range f.Requests() {
		h := r.Header
		if h.Get("X-Piko-Endpoint-Id") != "orders-api" {
			t.Fatalf("request %d: endpoint header: %v", i, h)
		}
		if i == 0 && h.Get("Authorization") != "Bearer pkc_good" {
			t.Fatal("authorization header")
		}
		for k := range h {
			lk := strings.ToLower(k)
			if lk == "x-piko-tenant-id" || strings.HasPrefix(lk, "x-client-") || strings.HasPrefix(lk, "x-lb-") || lk == "x-piko-cluster" {
				t.Fatalf("request %d (%s): forbidden header sent: %s", i, r.Path, k)
			}
		}
	}
}

// K-4: the real issuer compares a present X-Piko-Tenant-Id with the agent's real (registry) tenant.
// The agent is configured with the Piko selector (--tenant-id piko-jwt) and its real tenant is
// payments: enrollment never compared the header, so the first token worked and the first renewal
// was refused. The client must therefore never send the header.
func TestRenewalWithPikoSelectorConfigured(t *testing.T) {
	f := fakebackend.New(t)
	f.RealTenant = "payments"
	f.AddEnrollKey("pke_one")
	c := newClient(t, f, "/proxy/k8", "")
	res, err := c.Enroll(ctx, "pke_one", "123e4567-e89b-42d3-a456-426614174000")
	if err != nil {
		t.Fatalf("enroll: %v", err)
	}
	c.Creds = StaticCredentials{res.Credential}
	for i := 1; i <= 2; i++ {
		if _, err := c.Mint(ctx); err != nil {
			t.Fatalf("renewal %d: %v", i, err)
		}
	}
}

func TestMintParsesLifetime(t *testing.T) {
	f := fakebackend.New(t)
	f.AddCredential("pkc_good")
	f.Lifetime = 20 * time.Second
	c := newClient(t, f, "", "pkc_good")
	tok, err := c.Mint(ctx)
	if err != nil {
		t.Fatal(err)
	}
	if tok.Lifetime < 17*time.Second || tok.Lifetime > 20*time.Second || tok.Disagreed {
		t.Fatalf("lifetime %s disagreed=%v", tok.Lifetime, tok.Disagreed)
	}
	if tok.Access.Empty() || tok.Access.String() != redact.Placeholder {
		t.Fatal("token not redacted when printed")
	}
}

func TestMintExpiresInDisagreement(t *testing.T) {
	f := fakebackend.New(t)
	f.AddCredential("pkc_good")
	f.TokenHook = func(*fakebackend.Request) *fakebackend.Response {
		// expires_at an hour away, expires_in 600: more than 60 s apart, so expires_in wins.
		return &fakebackend.Response{Status: 200, Body: `{"access_token":"a.b.c","token_type":"Bearer","expires_at":"` +
			time.Now().Add(time.Hour).UTC().Format(time.RFC3339) + `","expires_in":600}`}
	}
	c := newClient(t, f, "", "pkc_good")
	tok, err := c.Mint(ctx)
	if err != nil || !tok.Disagreed || tok.Lifetime > 600*time.Second || tok.Lifetime < 590*time.Second {
		t.Fatalf("%+v %v", tok, err)
	}
}

// P-21 (classification half) and P-08: every failure kind is told apart.
func TestClassification(t *testing.T) {
	cases := []struct {
		name string
		resp fakebackend.Response
		want Kind
	}{
		{"401", fakebackend.Response{Status: 401, Body: `{"error":"unauthorized"}`}, KindUnauthorized},
		{"json 403", fakebackend.Response{Status: 403, Body: `{"error":"forbidden"}`}, KindRevoked},
		{"html 403", fakebackend.Response{Status: 403, ContentType: "text/html", Body: "<html>403</html>"}, KindEdge},
		{"html 400", fakebackend.Response{Status: 400, ContentType: "text/html", Body: "<html>400 The SSL certificate error</html>"}, KindEdge},
		{"495", fakebackend.Response{Status: 495, ContentType: "text/html"}, KindEdge},
		{"496", fakebackend.Response{Status: 496, ContentType: "text/html"}, KindEdge},
		{"json 400", fakebackend.Response{Status: 400, Body: `{"error":"bad_request"}`}, KindBadRequest},
		{"429", fakebackend.Response{Status: 429, Body: `{}`, RetryAfter: "7"}, KindRateLimited},
		{"500", fakebackend.Response{Status: 500, ContentType: "text/plain", Body: "oops"}, KindTransient},
		{"503", fakebackend.Response{Status: 503, Body: `{}`}, KindTransient},
		{"418", fakebackend.Response{Status: 418, Body: `{}`}, KindOther},
		{"200 bad body", fakebackend.Response{Status: 200, Body: `not json`}, KindOther},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			f := fakebackend.New(t)
			resp := tc.resp
			f.TokenHook = func(*fakebackend.Request) *fakebackend.Response { return &resp }
			c := newClient(t, f, "", "pkc_x")
			_, err := c.Mint(ctx)
			if KindOf(err) != tc.want {
				t.Fatalf("kind %v, want %v (%v)", KindOf(err), tc.want, err)
			}
			var te *Error
			if tc.want == KindRateLimited && errors.As(err, &te) && te.RetryAfter != 7*time.Second {
				t.Fatalf("Retry-After %v", te.RetryAfter)
			}
			if strings.Contains(err.Error(), "oops") || strings.Contains(err.Error(), "html") {
				t.Fatalf("error text echoes the body: %v", err)
			}
		})
	}
}

// P-21: a TLS rejection is a certificate problem, not a transient error and not "revoked".
func TestTLSRejectionIsEdge(t *testing.T) {
	ca := pki.NewCA(t, "ca")
	srv := ca.Server(t)
	f := fakebackend.NewTLS(t, srv.CertPEM, srv.KeyPEM, ca.PEM)
	// The client does not trust the server's CA: certificate verification fails.
	c := &Client{BaseURL: f.URL, HTTP: NewHTTPClient(&tls.Config{MinVersion: tls.VersionTLS12}, nil), Creds: StaticCredentials{"pkc_x"}}
	_, err := c.Mint(ctx)
	if KindOf(err) != KindEdge {
		t.Fatalf("kind %v (%v)", KindOf(err), err)
	}
	if strings.Contains(err.Error(), f.URL) {
		t.Fatal("the error includes the URL")
	}
	// A connection refused is transient.
	l, _ := net.Listen("tcp", "127.0.0.1:0")
	addr := l.Addr().String()
	l.Close()
	c2 := &Client{BaseURL: "http://" + addr, HTTP: NewHTTPClient(nil, nil), Creds: StaticCredentials{"pkc_x"}}
	if _, err := c2.Mint(ctx); KindOf(err) != KindTransient {
		t.Fatalf("refused connection: %v", err)
	}
}

// P-09: a 401 followed by a replaced credential file succeeds; an unchanged file is not retried.
func TestMint401ThenReplacedCredential(t *testing.T) {
	f := fakebackend.New(t)
	f.AddCredential("pkc_new")
	path := filepath.Join(t.TempDir(), "credential")
	os.WriteFile(path, []byte("pkc_old\n"), 0o600)
	store := credstore.NewFile(path)
	c := newClient(t, f, "", "")
	c.Creds = &StoreCredentials{Store: store}

	// First call: the file holds a stale credential; nobody replaces it: one request, 401.
	if _, err := c.Mint(ctx); KindOf(err) != KindUnauthorized {
		t.Fatalf("stale credential: %v", err)
	}
	if n := f.Count("/v1/token"); n != 1 {
		t.Fatalf("an unchanged credential was retried: %d requests", n)
	}
	// An operator replaces the file between two renewals: the next call reads it afresh.
	os.WriteFile(path, []byte("pkc_new\n"), 0o600)
	if _, err := c.Mint(ctx); err != nil {
		t.Fatalf("after replacement: %v", err)
	}

	// Replaced while the call is in flight (after the first read): retried once with the new content.
	f2 := fakebackend.New(t)
	f2.AddCredential("pkc_new")
	var swapped atomic.Bool
	f2.TokenHook = func(r *fakebackend.Request) *fakebackend.Response {
		if swapped.CompareAndSwap(false, true) {
			os.WriteFile(path, []byte("pkc_new\n"), 0o600)
		}
		return nil
	}
	os.WriteFile(path, []byte("pkc_old\n"), 0o600)
	c2 := newClient(t, f2, "", "")
	c2.Creds = &StoreCredentials{Store: store}
	if _, err := c2.Mint(ctx); err != nil {
		t.Fatalf("retry with the replaced credential: %v", err)
	}
	if n := f2.Count("/v1/token"); n != 2 {
		t.Fatalf("expected 2 requests, got %d", n)
	}
}

// A caching store (Kubernetes) is not read again until a 401.
func TestCachingStoreReadOnlyOn401(t *testing.T) {
	f := fakebackend.New(t)
	f.AddCredential("pkc_v1")
	m := &countingStore{Memory: credstore.NewMemory(true), cache: true}
	m.Set(credstore.Record{Credential: "pkc_v1"})
	c := newClient(t, f, "", "")
	c.Creds = &StoreCredentials{Store: m}
	for i := 0; i < 3; i++ {
		if _, err := c.Mint(ctx); err != nil {
			t.Fatal(err)
		}
	}
	if m.Loads != 1 {
		t.Fatalf("loads=%d, want 1", m.Loads)
	}
	// Rotated in the store: the cached value now gets a 401, which triggers exactly one more Load.
	m.Set(credstore.Record{Credential: "pkc_v2"})
	f.AddCredential("pkc_v2")
	f.TokenHook = func(r *fakebackend.Request) *fakebackend.Response {
		if r.Header.Get("Authorization") == "Bearer pkc_v1" {
			return &fakebackend.Response{Status: 401, Body: `{"error":"unauthorized"}`}
		}
		return nil
	}
	if _, err := c.Mint(ctx); err != nil {
		t.Fatal(err)
	}
	if m.Loads != 2 {
		t.Fatalf("loads=%d, want 2", m.Loads)
	}
}

type countingStore struct {
	*credstore.Memory
	cache bool
}

func (c *countingStore) CacheCredential() bool { return c.cache }

// No redirects are followed: the Authorization header must never leave for another host.
func TestRedirectNotFollowed(t *testing.T) {
	var hits atomic.Int32
	other := newTestServer(t, func(w http.ResponseWriter, r *http.Request) { hits.Add(1) })
	f := fakebackend.New(t)
	f.TokenHook = func(*fakebackend.Request) *fakebackend.Response { return nil }
	redir := newTestServer(t, func(w http.ResponseWriter, r *http.Request) {
		http.Redirect(w, r, other+"/steal", http.StatusTemporaryRedirect)
	})
	c := &Client{BaseURL: redir, HTTP: NewHTTPClient(nil, nil), Creds: StaticCredentials{"pkc_x"}}
	_, err := c.Mint(ctx)
	if err == nil || hits.Load() != 0 {
		t.Fatalf("redirect followed: hits=%d err=%v", hits.Load(), err)
	}
}

func newTestServer(t *testing.T, h http.HandlerFunc) string {
	s := httptestServer(t, h)
	return s
}

// P-05 (token call half): all token calls use the proxy when one is set, none when it is not.
func TestProxyUsedForTokenCalls(t *testing.T) {
	f := fakebackend.New(t)
	f.AddCredential("pkc_good")
	var mu sync.Mutex
	var connects []string
	pl, _ := net.Listen("tcp", "127.0.0.1:0")
	t.Cleanup(func() { pl.Close() })
	go func() {
		for {
			c, err := pl.Accept()
			if err != nil {
				return
			}
			go func() {
				defer c.Close()
				br := bufio.NewReader(c)
				req, err := http.ReadRequest(br)
				if err != nil || req.Method != http.MethodConnect {
					return
				}
				mu.Lock()
				connects = append(connects, req.Host)
				mu.Unlock()
				up, err := net.Dial("tcp", req.Host)
				if err != nil {
					return
				}
				defer up.Close()
				io.WriteString(c, "HTTP/1.1 200 Connection established\r\n\r\n")
				go io.Copy(up, br)
				io.Copy(c, up)
			}()
		}
	}()
	proxyURL, _ := url.Parse("http://" + pl.Addr().String())
	target := strings.Replace(f.URL, "http://", "https://", 1)
	_ = target
	// An http target is not tunneled by Go (plain proxying); use the fake TLS server for CONNECT.
	ca := pki.NewCA(t, "ca")
	srv := ca.Server(t)
	tf := fakebackend.NewTLS(t, srv.CertPEM, srv.KeyPEM, nil)
	tf.AddCredential("pkc_good")
	caPath := filepath.Join(t.TempDir(), "ca.pem")
	os.WriteFile(caPath, ca.PEM, 0o644)
	cfg := tlsWithCA(t, caPath)

	c := &Client{BaseURL: tf.URL, HTTP: NewHTTPClient(cfg, func(*url.URL) (*url.URL, error) { return proxyURL, nil }), Creds: StaticCredentials{"pkc_good"}}
	if _, err := c.Mint(ctx); err != nil {
		t.Fatal(err)
	}
	mu.Lock()
	n := len(connects)
	mu.Unlock()
	if n != 1 || connects[0] != strings.TrimPrefix(tf.URL, "https://") {
		t.Fatalf("CONNECTs through the proxy: %v", connects)
	}
	c2 := &Client{BaseURL: tf.URL, HTTP: NewHTTPClient(cfg, nil), Creds: StaticCredentials{"pkc_good"}}
	if _, err := c2.Mint(ctx); err != nil {
		t.Fatal(err)
	}
	mu.Lock()
	defer mu.Unlock()
	if len(connects) != 1 {
		t.Fatalf("the proxy was used with no proxy configured: %v", connects)
	}
}

// P-31: with the Kubernetes store, a restart reads the Secret (one GET) and never calls /v1/enroll;
// a running agent makes no regular API calls; a 401 triggers exactly one GET.
func TestK8sStoreRestartAndNoRegularCalls(t *testing.T) {
	api := fakek8s.New(t)
	api.Data["credential"] = fakek8s.B64("pkc_v1")
	api.Data["agent_uuid"] = fakek8s.B64("12345678-1234-4234-8234-123456789012")
	store, err := credstore.NewK8s(credstore.K8sConfig{BaseURL: api.BaseURL, TokenFile: api.TokenFile, CAFile: api.CAFile,
		NSFile: api.NSFile, Name: fakek8s.SecretName, Key: "credential"})
	if err != nil {
		t.Fatal(err)
	}
	f := fakebackend.New(t)
	f.AddCredential("pkc_v1")
	c := newClient(t, f, "/proxy/k8", "")
	c.Creds = &StoreCredentials{Store: store}
	for i := 0; i < 5; i++ {
		if _, err := c.Mint(ctx); err != nil {
			t.Fatal(err)
		}
	}
	if n := api.Count("GET"); n != 1 {
		t.Fatalf("%d GETs for 5 renewals, want 1 (at start)", n)
	}
	if api.Count("PUT")+api.Count("PATCH") != 0 || f.Count("/v1/enroll") != 0 {
		t.Fatal("unexpected writes or enrollment")
	}
	// The operator rotates the credential in the Secret: the cached one now gets a 401.
	api.Data["credential"] = fakek8s.B64("pkc_v2")
	f.AddCredential("pkc_v2")
	f.TokenHook = func(r *fakebackend.Request) *fakebackend.Response {
		if r.Header.Get("Authorization") == "Bearer pkc_v1" {
			return &fakebackend.Response{Status: 401, Body: `{"error":"unauthorized"}`}
		}
		return nil
	}
	if _, err := c.Mint(ctx); err != nil {
		t.Fatal(err)
	}
	if n := api.Count("GET"); n != 2 {
		t.Fatalf("%d GETs after the 401, want exactly one more", n)
	}
}
