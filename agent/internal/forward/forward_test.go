package forward

import (
	"bufio"
	"crypto/tls"
	"io"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/gorilla/websocket"

	"github.com/yogzblr/jwks-issuer/agent/test/pki"
)

type obs struct {
	mu    sync.Mutex
	codes map[int]int
	inf   float64
}

func (o *obs) RequestDone(c int)     { o.mu.Lock(); o.codes[c]++; o.mu.Unlock() }
func (o *obs) InflightAdd(d float64) { o.mu.Lock(); o.inf += d; o.mu.Unlock() }

func front(t *testing.T, backend string, mod func(*Config)) (*httptest.Server, *obs) {
	t.Helper()
	u, _ := url.Parse(backend)
	o := &obs{codes: map[int]int{}}
	c := Config{Target: u, Obs: o, RequestTimeout: 2 * time.Second}
	if mod != nil {
		mod(&c)
	}
	h, err := NewHandler(c)
	if err != nil {
		t.Fatal(err)
	}
	s := httptest.NewServer(h)
	t.Cleanup(s.Close)
	return s, o
}

// P-12: GET keeps path and query, Host is the backend's, x-piko-* headers are dropped.
func TestGetPathQueryHostAndPlatformHeaders(t *testing.T) {
	var got *http.Request
	b := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		got = r.Clone(r.Context())
		_, _ = io.WriteString(w, "backend")
	}))
	defer b.Close()
	f, _ := front(t, b.URL, nil)
	req, _ := http.NewRequest("GET", f.URL+"/a/b?x=1&y=2", nil)
	req.Host = "public.example.com"
	req.Header.Set("X-Piko-Endpoint", "orders")
	req.Header.Set("X-Piko-Tenant-Id", "t")
	req.Header.Set("X-Request-Id", "req-42")
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	body, _ := io.ReadAll(resp.Body)
	if string(body) != "backend" || got.URL.Path != "/a/b" || got.URL.RawQuery != "x=1&y=2" {
		t.Fatalf("%q %v", body, got.URL)
	}
	if got.Host != strings.TrimPrefix(b.URL, "http://") {
		t.Fatalf("Host %q", got.Host)
	}
	for k := range got.Header {
		if strings.HasPrefix(strings.ToLower(k), "x-piko-") {
			t.Fatalf("platform header forwarded: %s", k)
		}
	}
	if got.Header.Get("X-Request-Id") != "req-42" {
		t.Fatal("request id not passed through")
	}
}

func TestPreserveHost(t *testing.T) {
	var host string
	b := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { host = r.Host }))
	defer b.Close()
	f, _ := front(t, b.URL, func(c *Config) { c.PreserveHost = true })
	req, _ := http.NewRequest("GET", f.URL+"/", nil)
	req.Host = "public.example.com"
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	resp.Body.Close()
	if host != "public.example.com" {
		t.Fatalf("Host %q", host)
	}
}

// A target path prefix is joined with the request path.
func TestTargetPathPrefix(t *testing.T) {
	var path string
	b := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { path = r.URL.Path }))
	defer b.Close()
	f, _ := front(t, b.URL+"/base", nil)
	resp, err := http.Get(f.URL + "/x")
	if err != nil {
		t.Fatal(err)
	}
	resp.Body.Close()
	if path != "/base/x" {
		t.Fatalf("path %q", path)
	}
}

func TestLargePost(t *testing.T) {
	b := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		n, _ := io.Copy(io.Discard, r.Body)
		_, _ = io.WriteString(w, strings.Repeat("y", int(n%100)+1))
		w.Header().Set("X-Len", "ok")
	}))
	defer b.Close()
	f, o := front(t, b.URL, nil)
	payload := strings.NewReader(strings.Repeat("x", 8<<20))
	resp, err := http.Post(f.URL+"/up", "application/octet-stream", payload)
	if err != nil {
		t.Fatal(err)
	}
	resp.Body.Close()
	if resp.StatusCode != 200 {
		t.Fatalf("%d", resp.StatusCode)
	}
	waitCode(t, o, 200)
}

// P-12: streaming and server-sent events arrive as they are produced, not at the end.
func TestStreamingAndSSE(t *testing.T) {
	b := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "text/event-stream")
		fl := w.(http.Flusher)
		for i := 0; i < 3; i++ {
			_, _ = io.WriteString(w, "data: tick\n\n")
			fl.Flush()
			time.Sleep(150 * time.Millisecond)
		}
	}))
	defer b.Close()
	f, _ := front(t, b.URL, nil)
	resp, err := http.Get(f.URL + "/events")
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	br := bufio.NewReader(resp.Body)
	t0 := time.Now()
	line, err := br.ReadString('\n')
	if err != nil || line != "data: tick\n" {
		t.Fatalf("%q %v", line, err)
	}
	if time.Since(t0) > 120*time.Millisecond {
		t.Fatalf("first event after %s: output is buffered", time.Since(t0))
	}
}

// P-12: WebSocket upgrade passes through.
func TestWebSocketUpgrade(t *testing.T) {
	up := websocket.Upgrader{}
	b := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		c, err := up.Upgrade(w, r, nil)
		if err != nil {
			return
		}
		defer c.Close()
		for {
			mt, m, err := c.ReadMessage()
			if err != nil {
				return
			}
			_ = c.WriteMessage(mt, append([]byte("echo:"), m...))
		}
	}))
	defer b.Close()
	f, o := front(t, b.URL, nil)
	c, _, err := websocket.DefaultDialer.Dial("ws"+strings.TrimPrefix(f.URL, "http")+"/ws", nil)
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	_ = c.WriteMessage(websocket.TextMessage, []byte("hi"))
	_, m, err := c.ReadMessage()
	if err != nil || string(m) != "echo:hi" {
		t.Fatalf("%q %v", m, err)
	}
	c.Close()
	waitCode(t, o, 101)
}

func waitCode(t *testing.T, o *obs, code int) {
	t.Helper()
	deadline := time.Now().Add(2 * time.Second)
	for time.Now().Before(deadline) {
		o.mu.Lock()
		n := o.codes[code]
		o.mu.Unlock()
		if n > 0 {
			return
		}
		time.Sleep(10 * time.Millisecond)
	}
	t.Fatalf("no request recorded with code %d", code)
}

// P-12: backend down gives 502 with a generic body that says nothing about the backend.
func TestBackendDown502(t *testing.T) {
	b := httptest.NewServer(http.NotFoundHandler())
	url := b.URL
	b.Close()
	f, o := front(t, url, nil)
	resp, err := http.Get(f.URL + "/secret-path?token=abc")
	if err != nil {
		t.Fatal(err)
	}
	body, _ := io.ReadAll(resp.Body)
	if resp.StatusCode != 502 || string(body) != `{"error":"bad gateway"}` {
		t.Fatalf("%d %q", resp.StatusCode, body)
	}
	if strings.Contains(string(body), "127.0.0.1") || strings.Contains(string(body), "refused") {
		t.Fatalf("body leaks backend detail: %s", body)
	}
	waitCode(t, o, 502)
}

func TestBackendSlowGives502(t *testing.T) {
	b := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { time.Sleep(600 * time.Millisecond) }))
	defer b.Close()
	f, _ := front(t, b.URL, func(c *Config) { c.RequestTimeout = 100 * time.Millisecond })
	resp, err := http.Get(f.URL + "/")
	if err != nil {
		t.Fatal(err)
	}
	resp.Body.Close()
	if resp.StatusCode != 502 {
		t.Fatalf("%d", resp.StatusCode)
	}
}

// An https backend is verified: an unknown CA is a 502, the right --backend-ca-file works. There is no
// way to switch verification off.
func TestHTTPSBackendVerification(t *testing.T) {
	ca := pki.NewCA(t, "backend-ca")
	srvPair := ca.Server(t)
	cert, _ := tls.X509KeyPair(srvPair.CertPEM, srvPair.KeyPEM)
	b := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { _, _ = io.WriteString(w, "secure") }))
	b.TLS = &tls.Config{Certificates: []tls.Certificate{cert}}
	b.StartTLS()
	defer b.Close()
	f, _ := front(t, b.URL, nil)
	resp, err := http.Get(f.URL + "/")
	if err != nil {
		t.Fatal(err)
	}
	resp.Body.Close()
	if resp.StatusCode != 502 {
		t.Fatalf("an unverified backend was used: %d", resp.StatusCode)
	}
	caFile := filepath.Join(t.TempDir(), "ca.pem")
	_ = os.WriteFile(caFile, ca.PEM, 0o644)
	f2, _ := front(t, b.URL, func(c *Config) { c.BackendCAFile = caFile })
	resp, err = http.Get(f2.URL + "/")
	if err != nil {
		t.Fatal(err)
	}
	body, _ := io.ReadAll(resp.Body)
	if resp.StatusCode != 200 || string(body) != "secure" {
		t.Fatalf("%d %q", resp.StatusCode, body)
	}
	if _, err := NewHandler(Config{Target: mustURL(b.URL), BackendCAFile: "/nope"}); err == nil {
		t.Fatal("missing CA file accepted")
	}
}

func mustURL(s string) *url.URL { u, _ := url.Parse(s); return u }

func TestServerLimits(t *testing.T) {
	s := NewServer(http.NotFoundHandler())
	if s.MaxHeaderBytes != 64<<10 {
		t.Fatalf("MaxHeaderBytes %d", s.MaxHeaderBytes)
	}
}
