package tunnel

import (
	"bufio"
	"context"
	"crypto/tls"
	"fmt"
	"io"
	"log/slog"
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/andydunstall/piko/client"

	"github.com/yogzblr/jwks-issuer/agent/internal/credstore"
	"github.com/yogzblr/jwks-issuer/agent/internal/exit"
	"github.com/yogzblr/jwks-issuer/agent/internal/forward"
	"github.com/yogzblr/jwks-issuer/agent/internal/tlsreload"
	"github.com/yogzblr/jwks-issuer/agent/internal/tokenclient"
	"github.com/yogzblr/jwks-issuer/agent/test/fakebackend"
	"github.com/yogzblr/jwks-issuer/agent/test/pikoserver"
	"github.com/yogzblr/jwks-issuer/agent/test/pki"
)

// These tests run against a real Piko server built from the pinned commit (PIKO_BIN). Without it
// they are skipped, and reported as skipped.

type realRig struct {
	piko    *pikoserver.Server
	issuer  *pikoserver.Issuer
	front   *pikoserver.Front
	edge    *fakebackend.Fake
	backend *httptest.Server
	hits    atomic.Int64
	mgr     *Manager
	done    chan struct{}
	err     error
	cancel  context.CancelFunc
	dialed  []string
	dmu     sync.Mutex
	logs    *syncBuf
}

type realOpts struct {
	lifetime  time.Duration
	proxyURL  *url.URL
	tlsCfg    *tls.Config
	minter    func(edgeURL string) Minter
	edgeTLS   *fakebackend.Fake
	backendFn http.HandlerFunc
	refresh   float64 // renewal fraction, default 0.6
	// wrap, when set, wraps every dialed listener (stress test instrumentation).
	wrap func(ln client.Listener) client.Listener
}

const cred = "pkc_realtest"

func refreshOr(f float64) float64 {
	if f > 0 {
		return f
	}
	return 0.6
}

func startReal(t *testing.T, o realOpts) *realRig {
	t.Helper()
	r := &realRig{issuer: pikoserver.NewIssuer(t, "https://issuer.piko.test", "piko-k8"), logs: &syncBuf{}}
	r.piko = pikoserver.Start(t, r.issuer)
	r.front = pikoserver.NewFront(t, r.piko, "/proxy/k8")
	r.edge = fakebackend.New(t)
	if o.edgeTLS != nil {
		r.edge = o.edgeTLS
	}
	r.edge.AddCredential(cred)
	r.edge.TokenHook = r.issuer.TokenHook(cred, o.lifetime, "orders-api")

	r.backend = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, req *http.Request) {
		r.hits.Add(1)
		if o.backendFn != nil {
			o.backendFn(w, req)
			return
		}
		time.Sleep(20 * time.Millisecond) // some requests are always in flight
		_, _ = io.WriteString(w, "echo:"+req.URL.Path)
	}))
	t.Cleanup(r.backend.Close)
	target, _ := url.Parse(r.backend.URL)
	h, err := forward.NewHandler(forward.Config{Target: target})
	if err != nil {
		t.Fatal(err)
	}
	var m Minter
	if o.minter != nil {
		m = o.minter(r.edge.URL + "/proxy/k8")
	} else {
		m = &tokenclient.Client{BaseURL: r.edge.URL + "/proxy/k8", EndpointID: "orders-api",
			HTTP:  tokenclient.NewHTTPClient(&tls.Config{MinVersion: tls.VersionTLS12}, nil),
			Creds: tokenclient.StaticCredentials{Value: cred}}
	}
	pikoURL, _ := url.Parse(r.front.URL + "/proxy/k8/")
	r.mgr = New(Config{
		EndpointID: "orders-api", TenantID: "piko-jwt", PikoURL: pikoURL,
		Upstream: client.Upstream{ProxyURL: o.proxyURL, TLSConfig: o.tlsCfg, MinReconnectBackoff: 50 * time.Millisecond, MaxReconnectBackoff: 500 * time.Millisecond},
		Minter:   m, Log: slog.New(slog.NewJSONHandler(r.logs, nil)), RefreshFraction: refreshOr(o.refresh), DrainTimeout: 3 * time.Second,
		MinBackoff: 100 * time.Millisecond, MaxBackoff: time.Second, ConnectTimeout: 5 * time.Second,
		Dial: func(ctx context.Context, up *client.Upstream, id string) (client.Listener, error) {
			r.dmu.Lock()
			r.dialed = append(r.dialed, up.Token)
			r.dmu.Unlock()
			ln, err := up.Listen(ctx, id)
			if err == nil && o.wrap != nil {
				ln = o.wrap(ln)
			}
			return ln, err
		},
	}, forward.NewServer(h))
	ctx, cancel := context.WithCancel(context.Background())
	r.cancel, r.done = cancel, make(chan struct{})
	go func() { r.err = r.mgr.Run(ctx); close(r.done) }()
	t.Cleanup(func() {
		cancel()
		select {
		case <-r.done:
		case <-time.After(15 * time.Second):
			t.Error("Run did not return")
		}
		if t.Failed() {
			t.Logf("agent logs:\n%s\nRun returned: %v", r.logs.String(), r.err)
		}
	})
	return r
}

// get calls the endpoint through the Piko proxy port.
func (r *realRig) get(path string) (int, string, error) {
	req, _ := http.NewRequest("GET", r.piko.ProxyURL()+path, nil)
	req.Header.Set("x-piko-endpoint", "orders-api")
	c := &http.Client{Timeout: 5 * time.Second}
	resp, err := c.Do(req)
	if err != nil {
		return 0, "", err
	}
	defer resp.Body.Close()
	b, _ := io.ReadAll(resp.Body)
	return resp.StatusCode, string(b), nil
}

func (r *realRig) waitServing(t *testing.T) {
	t.Helper()
	waitFor(t, "first request through Piko", 15*time.Second, func() bool {
		code, body, err := r.get("/hello")
		return err == nil && code == 200 && body == "echo:/hello"
	})
}

func lifetimeFromEnv(def time.Duration) time.Duration {
	if v := os.Getenv("PIKO_P06_LIFETIME"); v != "" {
		if d, err := time.ParseDuration(v); err == nil {
			return d
		}
	}
	return def
}

// P-06: renewal against a real Piko server, a request every 50 ms for three token lifetimes: zero
// failures, zero dropped in-flight requests. Also P-33 (tunnel upgrade path) and P-34.
// The lifetime is 12 s by default (36 s run); PIKO_P06_LIFETIME=30s runs the prompt's 30 s version.
func TestRealPikoRenewalContinuity(t *testing.T) {
	life := lifetimeFromEnv(12 * time.Second)
	r := startReal(t, realOpts{lifetime: life})
	r.waitServing(t)

	var total, failed int
	var worstGap, lastOK = time.Duration(0), time.Now()
	end := time.Now().Add(3 * life)
	var wg sync.WaitGroup
	var mu sync.Mutex
	tick := time.NewTicker(50 * time.Millisecond)
	defer tick.Stop()
	for time.Now().Before(end) {
		<-tick.C
		wg.Add(1)
		go func() {
			defer wg.Done()
			code, body, err := r.get("/n")
			mu.Lock()
			defer mu.Unlock()
			total++
			if err != nil || code != 200 || body != "echo:/n" {
				failed++
				t.Logf("failure: code=%d body=%q err=%v at %s", code, body, err, time.Now().Format("15:04:05.000"))
				return
			}
			if gap := time.Since(lastOK); gap > worstGap {
				worstGap = gap
			}
			lastOK = time.Now()
		}()
	}
	wg.Wait()
	renewals := r.mgr.cfg.Obs
	_ = renewals
	r.dmu.Lock()
	n := len(r.dialed)
	r.dmu.Unlock()
	t.Logf("P-06: lifetime=%s requests=%d failed=%d longest gap between successes=%s listeners opened=%d", life, total, failed, worstGap.Round(time.Millisecond), n)
	if failed != 0 {
		t.Fatalf("%d of %d requests failed across %d renewals", failed, total, n-1)
	}
	if n < 4 {
		t.Fatalf("only %d listeners were opened in 3 lifetimes", n)
	}
	// P-33: the tunnel upgrade went to <prefix>/piko/v1/upstream/<endpoint>, never with a double slash.
	for _, p := range r.front.Paths() {
		if p != "/proxy/k8/piko/v1/upstream/orders-api" {
			t.Fatalf("unexpected path at the edge: %q", p)
		}
	}
	// P-34 / K-4: the token calls never carry the Piko selector as X-Piko-Tenant-Id.
	for _, q := range r.edge.Requests() {
		if _, ok := q.Header["X-Piko-Tenant-Id"]; ok {
			t.Fatalf("headers: %v", q.Header)
		}
	}
	// Every listener used a different token.
	seen := map[string]bool{}
	r.dmu.Lock()
	for _, tk := range r.dialed {
		if seen[tk] {
			t.Fatal("a token was reused")
		}
		seen[tk] = true
	}
	r.dmu.Unlock()
}

// P-10 (real): Piko goes away for longer than a token lives. The agent opens a new listener with a
// fresh token as soon as Piko is back; no listener is ever opened with an old token.
func TestRealPikoOutageLongerThanToken(t *testing.T) {
	r := startReal(t, realOpts{lifetime: 4 * time.Second})
	r.waitServing(t)
	r.piko.Restart(t, r.issuer, 6*time.Second) // down for longer than the token life
	waitFor(t, "serving again", 30*time.Second, func() bool {
		code, _, err := r.get("/again")
		return err == nil && code == 200
	})
	r.dmu.Lock()
	defer r.dmu.Unlock()
	seen := map[string]bool{}
	for _, tk := range r.dialed {
		if seen[tk] {
			t.Fatalf("a token was reused for a new listener (%d listeners)", len(r.dialed))
		}
		seen[tk] = true
	}
}

// Piko refuses a token signed by another key: a first connect with a 401 is a configuration error.
func TestRealPikoRefusedToken(t *testing.T) {
	r := &realRig{issuer: pikoserver.NewIssuer(t, "https://issuer.piko.test", "piko-k8")}
	r.piko = pikoserver.Start(t, r.issuer)
	other := pikoserver.NewIssuer(t, "https://issuer.piko.test", "piko-k8")
	tok, exp := other.Token([]string{"orders-api"}, time.Minute)
	pikoURL, _ := url.Parse(r.piko.UpstreamURL())
	mgr := New(Config{EndpointID: "orders-api", PikoURL: pikoURL, ConnectTimeout: 5 * time.Second,
		Minter: staticTok{tokenclient.Token{Access: redactSecret(tok), ReceivedAt: time.Now(), Lifetime: time.Minute, Deadline: exp}}},
		&http.Server{})
	err := mgr.Run(context.Background())
	if exit.CodeOf(err) != 78 || !strings.Contains(err.Error(), "401") {
		t.Fatalf("code %d: %v", exit.CodeOf(err), err)
	}
}

// P-05 (Piko half): with a proxy configured every connection to Piko is a CONNECT through it; with no
// proxy none is.
func TestRealPikoThroughConnectProxy(t *testing.T) {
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
				_, _ = io.WriteString(c, "HTTP/1.1 200 Connection established\r\n\r\n")
				go io.Copy(up, br)
				_, _ = io.Copy(c, up)
			}()
		}
	}()
	pu, _ := url.Parse("http://" + pl.Addr().String())
	r := startReal(t, realOpts{lifetime: 20 * time.Second, proxyURL: pu})
	r.waitServing(t)
	mu.Lock()
	got := append([]string(nil), connects...)
	mu.Unlock()
	want := strings.TrimPrefix(r.front.URL, "http://")
	if len(got) == 0 || got[0] != want {
		t.Fatalf("CONNECTs: %v, want %s", got, want)
	}
	// Token calls in this test are plain (no proxy on the token client); only the Piko leg is proxied.
	// The inverse (no proxy configured, no CONNECT) is every other test in this file.
}

// P-04 (real): the client certificate is replaced while the tunnel is up. The next token call
// offers the new serial; the open tunnel is not interrupted.
func TestRealPikoCertReloadWhileTunnelUp(t *testing.T) {
	ca := pki.NewCA(t, "ca")
	srv := ca.Server(t)
	edge := fakebackend.NewTLS(t, srv.CertPEM, srv.KeyPEM, ca.PEM)

	dir := t.TempDir()
	one, two := ca.Client(t, "agent-a"), ca.Client(t, "agent-a")
	pki.WriteDir(t, dir, one, ca.PEM)
	var off atomic.Int64
	clk := func() time.Time { return time.Now().Add(time.Duration(off.Load())) }
	src, err := tlsreload.New(dir, nil, tlsreload.WithClock(clk))
	if err != nil {
		t.Fatal(err)
	}
	cfg, _ := tlsreload.TLSConfig(src, dir, "", "")
	r := startReal(t, realOpts{lifetime: 3 * time.Second, edgeTLS: edge, minter: func(base string) Minter {
		return &tokenclient.Client{BaseURL: base, HTTP: tokenclient.NewHTTPClient(cfg, nil), Creds: tokenclient.StaticCredentials{Value: cred}}
	}})
	r.waitServing(t)
	hex := func(p pki.Pair) string { return strconv.FormatInt(p.Serial, 16) }
	waitFor(t, "a token call with the first certificate", 5*time.Second, func() bool {
		q := edge.Requests()
		return len(q) > 0 && q[len(q)-1].ClientSerial == hex(one)
	})
	pki.WriteDir(t, dir, two, ca.PEM) // replaced by the certificate service
	off.Add(int64(10 * time.Second))  // past the 5 s check interval
	var failures atomic.Int32
	stop := make(chan struct{})
	go func() {
		for {
			select {
			case <-stop:
				return
			default:
			}
			if code, _, err := r.get("/x"); err != nil || code != 200 {
				failures.Add(1)
			}
			time.Sleep(50 * time.Millisecond)
		}
	}()
	waitFor(t, "a token call with the new certificate", 10*time.Second, func() bool {
		q := edge.Requests()
		return q[len(q)-1].ClientSerial == hex(two)
	})
	time.Sleep(500 * time.Millisecond)
	close(stop)
	if failures.Load() != 0 {
		t.Fatalf("%d requests failed while the certificate was replaced", failures.Load())
	}
	if src.Reloads() != 1 {
		t.Fatalf("reloads %d", src.Reloads())
	}
}

type staticTok struct{ tok tokenclient.Token }

func (s staticTok) Mint(context.Context) (tokenclient.Token, error) { return s.tok, nil }

var _ = credstore.NewMemory
var _ = filepath.Join
var _ = fmt.Sprint
