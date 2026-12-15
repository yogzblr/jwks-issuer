package tunnel

import (
	"bytes"
	"context"
	"errors"
	"io"
	"log/slog"
	"net"
	"net/http"
	"net/url"
	"os"
	"runtime"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/andydunstall/piko/client"

	"github.com/yogzblr/jwks-issuer/agent/internal/exit"
	"github.com/yogzblr/jwks-issuer/agent/internal/redact"
	"github.com/yogzblr/jwks-issuer/agent/internal/tokenclient"
)

// ---- fakes ----

type fakeListener struct {
	token  string
	conns  chan net.Conn
	fail   chan error
	shut   chan struct{}
	goAway atomic.Bool
	once   sync.Once
}

func newFakeListener(token string) *fakeListener {
	return &fakeListener{token: token, conns: make(chan net.Conn, 8), fail: make(chan error, 1), shut: make(chan struct{})}
}

func (l *fakeListener) Accept() (net.Conn, error) {
	select {
	case c := <-l.conns:
		return c, nil
	case err := <-l.fail:
		return nil, err
	case <-l.shut:
		return nil, client.ErrClosed
	}
}
func (l *fakeListener) Close() error       { l.goAway.Store(true); return nil }
func (l *fakeListener) Shutdown() error    { l.once.Do(func() { close(l.shut) }); return nil }
func (l *fakeListener) Addr() net.Addr     { return addrString("fake") }
func (l *fakeListener) EndpointID() string { return "orders-api" }
func (l *fakeListener) isShut() bool {
	select {
	case <-l.shut:
		return true
	default:
		return false
	}
}

type fakeDial struct {
	mu        sync.Mutex
	listeners []*fakeListener
	failNext  error
	failAll   error
}

func (d *fakeDial) dial(ctx context.Context, up *client.Upstream, id string) (client.Listener, error) {
	d.mu.Lock()
	defer d.mu.Unlock()
	if d.failAll != nil {
		return nil, d.failAll
	}
	if d.failNext != nil {
		err := d.failNext
		d.failNext = nil
		return nil, err
	}
	if up.URL == nil || strings.HasSuffix(up.URL.Path, "/") {
		return nil, errors.New("bad URL")
	}
	l := newFakeListener(up.Token)
	d.listeners = append(d.listeners, l)
	return l, nil
}

func (d *fakeDial) tokens() []string {
	d.mu.Lock()
	defer d.mu.Unlock()
	var t []string
	for _, l := range d.listeners {
		t = append(t, l.token)
	}
	return t
}

func (d *fakeDial) at(i int) *fakeListener { d.mu.Lock(); defer d.mu.Unlock(); return d.listeners[i] }
func (d *fakeDial) count() int             { d.mu.Lock(); defer d.mu.Unlock(); return len(d.listeners) }
func (d *fakeDial) last() *fakeListener {
	d.mu.Lock()
	defer d.mu.Unlock()
	return d.listeners[len(d.listeners)-1]
}

type fakeMinter struct {
	mu       sync.Mutex
	n        int
	lifetime time.Duration
	err      error // returned while set
	calls    []time.Time
}

func (m *fakeMinter) Mint(ctx context.Context) (tokenclient.Token, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.calls = append(m.calls, time.Now())
	if m.err != nil {
		return tokenclient.Token{}, m.err
	}
	m.n++
	now := time.Now()
	return tokenclient.Token{Access: redact.Secret("jwt-" + string(rune('A'+m.n%26)) + itoa(m.n)), ReceivedAt: now, Lifetime: m.lifetime, Deadline: now.Add(m.lifetime)}, nil
}

func (m *fakeMinter) setErr(err error) { m.mu.Lock(); m.err = err; m.mu.Unlock() }
func (m *fakeMinter) callCount() int   { m.mu.Lock(); defer m.mu.Unlock(); return len(m.calls) }

func itoa(n int) string {
	if n == 0 {
		return "0"
	}
	s := ""
	for n > 0 {
		s = string(rune('0'+n%10)) + s
		n /= 10
	}
	return s
}

type obs struct {
	mu       sync.Mutex
	states   []string
	renewals map[string]int
	reasons  map[string]int
}

func newObs() *obs { return &obs{renewals: map[string]int{}, reasons: map[string]int{}} }
func (o *obs) SetState(s string) {
	o.mu.Lock()
	defer o.mu.Unlock()
	if len(o.states) == 0 || o.states[len(o.states)-1] != s {
		o.states = append(o.states, s)
	}
}
func (o *obs) Renewal(r string)      { o.mu.Lock(); o.renewals[r]++; o.mu.Unlock() }
func (o *obs) RenewFailure(r string) { o.mu.Lock(); o.reasons[r]++; o.mu.Unlock() }
func (o *obs) Listeners(int)         {}
func (o *obs) renew(r string) int    { o.mu.Lock(); defer o.mu.Unlock(); return o.renewals[r] }
func (o *obs) reason(r string) int   { o.mu.Lock(); defer o.mu.Unlock(); return o.reasons[r] }

type rig struct {
	mgr    *Manager
	dial   *fakeDial
	minter *fakeMinter
	obs    *obs
	logs   *bytes.Buffer
	cancel context.CancelFunc
	done   chan struct{} // closed when Run returned
	err    error
}

type syncBuf struct {
	mu sync.Mutex
	b  bytes.Buffer
}

func (s *syncBuf) Write(p []byte) (int, error) { s.mu.Lock(); defer s.mu.Unlock(); return s.b.Write(p) }
func (s *syncBuf) String() string              { s.mu.Lock(); defer s.mu.Unlock(); return s.b.String() }

func newRig(t *testing.T, lifetime time.Duration, mod func(*Config)) *rig {
	t.Helper()
	u, _ := url.Parse("https://piko.example.com/proxy/k8/")
	r := &rig{dial: &fakeDial{}, minter: &fakeMinter{lifetime: lifetime}, obs: newObs()}
	sb := &syncBuf{}
	r.logs = &bytes.Buffer{}
	cfg := Config{
		EndpointID: "orders-api", TenantID: "piko-jwt", PikoURL: u, Minter: r.minter, Obs: r.obs,
		Log: slog.New(slog.NewJSONHandler(sb, nil)), RefreshFraction: 0.6, DrainTimeout: 100 * time.Millisecond,
		MinBackoff: 5 * time.Millisecond, MaxBackoff: 40 * time.Millisecond, RevokedPoll: 50 * time.Millisecond,
		ConnectTimeout: time.Second, Dial: r.dial.dial,
		Handler: http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) { _, _ = io.WriteString(w, "ok") }),
	}
	if mod != nil {
		mod(&cfg)
	}
	srv := &http.Server{Handler: cfg.Handler}
	r.mgr = New(cfg, srv)
	ctx, cancel := context.WithCancel(context.Background())
	r.cancel = cancel
	r.done = make(chan struct{})
	go func() { r.err = r.mgr.Run(ctx); close(r.done) }()
	t.Cleanup(func() {
		cancel()
		select {
		case <-r.done:
		case <-time.After(5 * time.Second):
			t.Error("Run did not return after cancel")
		}
	})
	t.Cleanup(func() {
		if t.Failed() {
			t.Logf("logs:\n%s", sb.String())
		}
	})
	return r
}

func waitFor(t *testing.T, what string, d time.Duration, cond func() bool) {
	t.Helper()
	deadline := time.Now().Add(d)
	for time.Now().Before(deadline) {
		if cond() {
			return
		}
		time.Sleep(2 * time.Millisecond)
	}
	t.Fatalf("timed out waiting for %s", what)
}

// ---- tests ----

// P-06 (logic): renewal at the configured fraction, a new listener connected before the old one is
// retired, every token distinct, never fewer than one active listener.
func TestRenewalHandoff(t *testing.T) {
	r := newRig(t, 400*time.Millisecond, nil)
	waitFor(t, "first listener", time.Second, func() bool { return r.dial.count() >= 1 && r.mgr.State() == Ready })
	start := time.Now()
	waitFor(t, "3 renewals", 5*time.Second, func() bool { return r.dial.count() >= 4 })
	elapsed := time.Since(start)
	// 3 renewals at 60 % (+-10 %) of 400 ms: between 3*0.54*400 and 3*0.66*400 ms plus slack.
	if elapsed < 3*200*time.Millisecond || elapsed > 3*400*time.Millisecond {
		t.Fatalf("renewals took %s, expected about 3 x 240 ms", elapsed)
	}
	toks := r.dial.tokens()
	seen := map[string]bool{}
	for _, tk := range toks {
		if seen[tk] {
			t.Fatalf("token reused: %v", toks)
		}
		seen[tk] = true
	}
	// While renewing there is always an active listener that is not shut down.
	for i := 0; i < 50; i++ {
		if r.mgr.State() != Ready {
			t.Fatalf("state %s during renewals", r.mgr.State())
		}
		time.Sleep(10 * time.Millisecond)
	}
	// Old listeners are shut down once idle. No GoAway at handoff: Piko turns the first request it
	// routes to a GoAway'd session into a 502 (see retire).
	waitFor(t, "old listener shut", time.Second, func() bool { return r.dial.at(0).isShut() })
	if r.dial.at(0).goAway.Load() {
		t.Fatal("GoAway was sent at handoff")
	}
	if r.obs.renew("success") < 3 {
		t.Fatalf("renewals metric %d", r.obs.renew("success"))
	}
}

// A retired listener keeps delivering in-flight connections until it is shut down.
func TestRetiredListenerKeepsDelivering(t *testing.T) {
	r := newRig(t, 300*time.Millisecond, func(c *Config) { c.DrainTimeout = 2 * time.Second })
	waitFor(t, "first", time.Second, func() bool { return r.dial.count() >= 1 })
	old := r.dial.at(0)
	waitFor(t, "second", 2*time.Second, func() bool { return r.dial.count() >= 2 })
	if old.goAway.Load() {
		t.Fatal("GoAway sent to the old listener")
	}
	// The old session keeps serving: a stream accepted after the handoff is still answered, and a
	// request in flight on it keeps the session open past the idle check.
	c1, c2 := net.Pipe()
	old.conns <- c1
	go func() { _, _ = io.WriteString(c2, "GET / HTTP/1.1\r\nHost: x\r\n\r\n") }() // keep-alive: stays open
	resp, err := http.ReadResponse(bufioReader(c2), nil)
	if err != nil {
		t.Fatal(err)
	}
	b, _ := io.ReadAll(resp.Body)
	if string(b) != "ok" {
		t.Fatalf("body %q", b)
	}
	// Idle keep-alive connection: the session is released.
	waitFor(t, "released when idle", 2*time.Second, func() bool { return old.isShut() })
}

// P-07: a failing or hanging token endpoint during renewal leaves the current listener serving;
// recovery when it returns.
func TestRenewalFailureKeepsCurrentListener(t *testing.T) {
	r := newRig(t, 600*time.Millisecond, nil)
	waitFor(t, "first", time.Second, func() bool { return r.dial.count() == 1 })
	first := r.dial.at(0)
	r.minter.setErr(&tokenclient.Error{Kind: tokenclient.KindTransient, Status: 500})
	time.Sleep(450 * time.Millisecond) // past the renewal point, before exp
	if first.isShut() || first.goAway.Load() || r.dial.count() != 1 {
		t.Fatalf("the current listener was disturbed (shut=%v goaway=%v listeners=%d)", first.isShut(), first.goAway.Load(), r.dial.count())
	}
	if r.obs.reason("transient") == 0 {
		t.Fatal("failure not counted")
	}
	r.minter.setErr(nil)
	waitFor(t, "recovery", 2*time.Second, func() bool { return r.dial.count() >= 2 })
	if r.mgr.State() != Ready {
		t.Fatalf("state %s", r.mgr.State())
	}
}

// Backoff and jitter: while the endpoint fails the agent does not retry in a tight loop.
func TestBackoffNoTightLoop(t *testing.T) {
	r := newRig(t, 200*time.Millisecond, func(c *Config) { c.MinBackoff, c.MaxBackoff = 20*time.Millisecond, 200*time.Millisecond })
	waitFor(t, "first", time.Second, func() bool { return r.dial.count() == 1 })
	r.minter.setErr(&tokenclient.Error{Kind: tokenclient.KindTransient, Status: 503})
	before := r.minter.callCount()
	time.Sleep(1500 * time.Millisecond)
	calls := r.minter.callCount() - before
	// Without backoff this would be thousands; with 20 ms doubling to 200 ms it is a few dozen at most.
	if calls > 25 || calls < 3 {
		t.Fatalf("%d mint attempts in 1.5 s", calls)
	}
}

// P-08: a JSON 403 enters Revoked, stops renewing (only polls), /readyz would be false, the tunnel is
// not touched until exp, and flipping the answer back recovers without a restart.
func TestRevokedAndRecovery(t *testing.T) {
	r := newRig(t, 400*time.Millisecond, func(c *Config) { c.RevokedPoll = 80 * time.Millisecond })
	waitFor(t, "first", time.Second, func() bool { return r.dial.count() == 1 })
	r.minter.setErr(&tokenclient.Error{Kind: tokenclient.KindRevoked, Status: 403})
	waitFor(t, "Revoked", 2*time.Second, func() bool { return r.mgr.State() == Revoked })
	if s := r.mgr.Snapshot(); s.State != "Revoked" {
		t.Fatalf("snapshot %+v", s)
	}
	polls := r.minter.callCount()
	time.Sleep(500 * time.Millisecond) // past exp: the tunnel ends, nothing else happens
	if r.dial.count() != 1 {
		t.Fatalf("a listener was opened while revoked: %d", r.dial.count())
	}
	if n := r.minter.callCount() - polls; n < 3 || n > 10 {
		t.Fatalf("expected a slow poll, got %d calls in 0.5 s", n)
	}
	if r.mgr.State() != Revoked {
		t.Fatalf("state flipped to %s", r.mgr.State())
	}
	r.minter.setErr(nil)
	waitFor(t, "recovery", 2*time.Second, func() bool { return r.mgr.State() == Ready && r.dial.count() >= 2 })
}

// P-09: three 401s in a row exit 78; one 401 followed by success does not.
func TestThree401Exit78(t *testing.T) {
	r := newRig(t, 200*time.Millisecond, nil)
	waitFor(t, "first", time.Second, func() bool { return r.dial.count() == 1 })
	r.minter.setErr(&tokenclient.Error{Kind: tokenclient.KindUnauthorized, Status: 401})
	select {
	case <-r.done:
		if exit.CodeOf(r.err) != 78 {
			t.Fatalf("exit code %d (%v)", exit.CodeOf(r.err), r.err)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("did not exit")
	}
	// A 401 that clears: not fatal.
	r2 := newRig(t, 200*time.Millisecond, nil)
	waitFor(t, "first", time.Second, func() bool { return r2.dial.count() == 1 })
	r2.minter.setErr(&tokenclient.Error{Kind: tokenclient.KindUnauthorized, Status: 401})
	time.Sleep(110 * time.Millisecond)
	r2.minter.setErr(nil)
	waitFor(t, "renewal", 2*time.Second, func() bool { return r2.dial.count() >= 2 })
	select {
	case <-r2.done:
		t.Fatalf("exited: %v", r2.err)
	default:
	}
}

func TestBootThree401Exit78(t *testing.T) {
	u, _ := url.Parse("https://h/p")
	m := &fakeMinter{lifetime: time.Second, err: &tokenclient.Error{Kind: tokenclient.KindUnauthorized, Status: 401}}
	mgr := New(Config{EndpointID: "e", PikoURL: u, Minter: m, MinBackoff: time.Millisecond, MaxBackoff: 2 * time.Millisecond,
		Dial: (&fakeDial{}).dial}, &http.Server{})
	err := mgr.Run(context.Background())
	if exit.CodeOf(err) != 78 || m.callCount() != 3 {
		t.Fatalf("code %d calls %d (%v)", exit.CodeOf(err), m.callCount(), err)
	}
}

// P-10: when the active listener ends unexpectedly, a fresh token and a new listener are made at once;
// the old token is never reused.
func TestListenerDiesGetsNewTokenAndListener(t *testing.T) {
	r := newRig(t, 10*time.Second, nil) // far from exp: only the failure triggers the new listener
	waitFor(t, "first", time.Second, func() bool { return r.dial.count() == 1 })
	first := r.dial.at(0)
	first.fail <- errors.New("connect: 401: unauthorized") // the SDK gave up
	waitFor(t, "replacement", time.Second, func() bool { return r.dial.count() == 2 })
	toks := r.dial.tokens()
	if toks[0] == toks[1] {
		t.Fatalf("the old token was reused: %v", toks)
	}
	waitFor(t, "ready", time.Second, func() bool { return r.mgr.State() == Ready })
	if !first.isShut() {
		t.Fatal("the dead listener was not released")
	}
}

// At exp the manager closes its own side first, so the SDK does not reconnect with an expired token.
func TestListenerClosedAtExp(t *testing.T) {
	r := newRig(t, 300*time.Millisecond, nil)
	r.minter.setErr(nil)
	waitFor(t, "first", time.Second, func() bool { return r.dial.count() == 1 })
	r.minter.setErr(&tokenclient.Error{Kind: tokenclient.KindTransient, Status: 503})
	first := r.dial.at(0)
	waitFor(t, "goaway at exp", time.Second, func() bool { return first.goAway.Load() })
	waitFor(t, "degraded", time.Second, func() bool { return r.mgr.State() == Degraded })
}

// A failing Listen on renewal leaves the current listener alone and is retried.
func TestListenFailureOnRenewal(t *testing.T) {
	r := newRig(t, 600*time.Millisecond, nil)
	waitFor(t, "first", time.Second, func() bool { return r.dial.count() == 1 })
	r.dial.mu.Lock()
	r.dial.failNext = errors.New("401: nope")
	r.dial.mu.Unlock()
	waitFor(t, "second", 3*time.Second, func() bool { return r.dial.count() >= 2 })
	if r.dial.at(0).isShut() && r.dial.count() < 2 {
		t.Fatal("old listener retired before the new one connected")
	}
	if r.obs.reason("listen") == 0 {
		t.Fatal("listen failure not counted")
	}
}

// P-21 (loop half): an edge rejection reloads the certificates and backs off; it never enters Revoked;
// a JSON 403 does.
func TestEdgeRejectionReloadsCertsAndDoesNotRevoke(t *testing.T) {
	var reloads atomic.Int32
	r := newRig(t, 200*time.Millisecond, func(c *Config) { c.ReloadCerts = func() { reloads.Add(1) } })
	waitFor(t, "first", time.Second, func() bool { return r.dial.count() == 1 })
	r.minter.setErr(&tokenclient.Error{Kind: tokenclient.KindEdge, Status: 403})
	waitFor(t, "reload", 2*time.Second, func() bool { return reloads.Load() >= 2 })
	if r.mgr.State() == Revoked {
		t.Fatal("an edge 403 was treated as a revoked agent")
	}
	before := r.minter.callCount()
	time.Sleep(500 * time.Millisecond)
	if n := r.minter.callCount() - before; n > 20 {
		t.Fatalf("tight loop: %d attempts in 0.5 s", n)
	}
}

// P-13: cancel with a request in flight: it completes, Run returns nil within the drain time.
func TestGracefulStopWithRequestInFlight(t *testing.T) {
	started := make(chan struct{})
	h := http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		close(started)
		time.Sleep(300 * time.Millisecond)
		_, _ = io.WriteString(w, "done")
	})
	r := newRig(t, 10*time.Second, func(c *Config) { c.Handler = h; c.DrainTimeout = 2 * time.Second })
	waitFor(t, "first", time.Second, func() bool { return r.dial.count() == 1 })
	c1, c2 := net.Pipe()
	r.dial.last().conns <- c1
	go func() { _, _ = io.WriteString(c2, "GET / HTTP/1.1\r\nHost: x\r\nConnection: close\r\n\r\n") }()
	<-started
	t0 := time.Now()
	r.cancel()
	resp, err := http.ReadResponse(bufioReader(c2), nil)
	if err != nil {
		t.Fatal(err)
	}
	b, _ := io.ReadAll(resp.Body)
	if string(b) != "done" {
		t.Fatalf("in-flight request was cut: %q", b)
	}
	select {
	case <-r.done:
		if r.err != nil {
			t.Fatal(r.err)
		}
	case <-time.After(3 * time.Second):
		t.Fatal("Run did not return")
	}
	if time.Since(t0) > 2*time.Second {
		t.Fatalf("took %s", time.Since(t0))
	}
	if r.mgr.State() != Stopped {
		t.Fatalf("state %s", r.mgr.State())
	}
	if !r.dial.at(0).goAway.Load() || !r.dial.at(0).isShut() {
		t.Fatal("listeners not closed")
	}
}

// Static mode: no renewal; the token is read again for each new listener.
func TestStaticModeNoRenewal(t *testing.T) {
	r := newRig(t, 0, func(c *Config) { c.Static = true })
	waitFor(t, "first", time.Second, func() bool { return r.dial.count() == 1 })
	time.Sleep(200 * time.Millisecond)
	if r.dial.count() != 1 || r.minter.callCount() != 1 {
		t.Fatalf("static mode renewed: dials=%d mints=%d", r.dial.count(), r.minter.callCount())
	}
	r.dial.at(0).fail <- errors.New("connect: dead")
	waitFor(t, "new listener with a fresh read", time.Second, func() bool { return r.dial.count() == 2 })
	if r.minter.callCount() != 2 {
		t.Fatalf("token not re-read: %d", r.minter.callCount())
	}
}

// P-22: renewals are spread by jitter, not synchronized.
func TestJitterSpread(t *testing.T) {
	const n = 100
	life := 600 * time.Second
	min, max := time.Duration(1<<62), time.Duration(0)
	buckets := map[int]int{}
	for i := 0; i < n; i++ {
		d := RenewDelay(life, 0.6)
		if d < min {
			min = d
		}
		if d > max {
			max = d
		}
		buckets[int(d/(5*time.Second))]++
	}
	base := time.Duration(float64(life) * 0.6)
	if min < time.Duration(float64(base)*0.9)-time.Second || max > time.Duration(float64(base)*1.1)+time.Second {
		t.Fatalf("outside +-10 %%: %s..%s", min, max)
	}
	if max-min < base/10 {
		t.Fatalf("not spread: %s", max-min)
	}
	if len(buckets) < 5 {
		t.Fatalf("only %d distinct 5-second buckets for 100 agents: %v", len(buckets), buckets)
	}
}

// P-22: 1,000 renewals leak no goroutine and no file descriptor.
func TestThousandRenewalsNoLeak(t *testing.T) {
	r := newRig(t, 6*time.Millisecond, func(c *Config) { c.DrainTimeout = 4 * time.Millisecond })
	waitFor(t, "warm up", time.Second, func() bool { return r.dial.count() >= 5 })
	runtime.GC()
	g0, f0 := runtime.NumGoroutine(), openFDs()
	waitFor(t, "1000 renewals", 60*time.Second, func() bool { return r.obs.renew("success") >= 1000 })
	time.Sleep(100 * time.Millisecond)
	g1, f1 := runtime.NumGoroutine(), openFDs()
	if g1 > g0+10 {
		t.Fatalf("goroutines grew from %d to %d", g0, g1)
	}
	if f1 > f0+5 {
		t.Fatalf("file descriptors grew from %d to %d", f0, f1)
	}
	// Every old listener except the last few was shut down.
	r.dial.mu.Lock()
	live := 0
	for _, l := range r.dial.listeners {
		if !l.isShut() {
			live++
		}
	}
	r.dial.mu.Unlock()
	if live > 5 {
		t.Fatalf("%d listeners still open", live)
	}
	if r.mgr.Listeners() > 5 {
		t.Fatalf("manager tracks %d listeners", r.mgr.Listeners())
	}
}

func openFDs() int {
	ents, err := os.ReadDir("/proc/self/fd")
	if err != nil {
		return 0
	}
	return len(ents)
}

func TestScrubKeepsOnlyStatus(t *testing.T) {
	for in, want := range map[string]string{
		"401: invalid token": "401 from the server",
		"dial tcp 10.0.0.1:443: connection refused (token=abc)": "connection failed",
		"context deadline exceeded":                             "timed out",
	} {
		if got := scrub(in); got != want {
			t.Errorf("scrub(%q) = %q, want %q", in, got, want)
		}
	}
}
