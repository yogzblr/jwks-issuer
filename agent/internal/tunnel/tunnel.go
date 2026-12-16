// Package tunnel is the tunnel manager: it keeps one listener per live token on the Piko SDK,
// renews before the token expires by connecting a new listener first and only then retiring the
// old one, and tells apart the failures that need different reactions.
package tunnel

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"math/rand/v2"
	"net"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/andydunstall/piko/client"

	"github.com/yogzblr/jwks-issuer/agent/internal/exit"
	"github.com/yogzblr/jwks-issuer/agent/internal/status"
	"github.com/yogzblr/jwks-issuer/agent/internal/tokenclient"
)

// State of the tunnel.
type State int

const (
	Connecting State = iota
	Ready
	Degraded
	Revoked
	Stopped
)

func (s State) String() string { return status.States[s] }

// Minter obtains access tokens (tokenclient.Client in jwt mode, a file reader in static mode).
type Minter interface {
	Mint(ctx context.Context) (tokenclient.Token, error)
}

// Observer receives state and renewal events (status.Metrics implements it).
type Observer interface {
	SetState(state string)
	Renewal(result string)
	RenewFailure(reason string)
	Listeners(n int)
}

type nopObserver struct{}

func (nopObserver) SetState(string)     {}
func (nopObserver) Renewal(string)      {}
func (nopObserver) RenewFailure(string) {}
func (nopObserver) Listeners(int)       {}

// DialFunc opens a Piko listener. The default is Upstream.Listen.
type DialFunc func(ctx context.Context, up *client.Upstream, endpointID string) (client.Listener, error)

// Config configures the manager.
type Config struct {
	EndpointID string
	TenantID   string
	PikoURL    *url.URL // base URL including the cluster path; a trailing slash is trimmed
	Upstream   client.Upstream
	Handler    http.Handler
	Minter     Minter
	Static     bool // static mode: no renewal, token re-read for each listener
	Log        *slog.Logger
	Obs        Observer

	RefreshFraction float64
	DrainTimeout    time.Duration
	BootWindow      time.Duration // how long to retry the first token (default 5 m)
	MinBackoff      time.Duration // default 1 s
	MaxBackoff      time.Duration // default 60 s
	RevokedPoll     time.Duration // default 60 s
	MaxConnections  int           // cap on concurrent forwarded connections, 0 = unlimited
	ConnectTimeout  time.Duration // one Listen attempt, default 30 s

	// ReloadCerts is called after an edge rejection (certificate problem).
	ReloadCerts func()
	// Dial replaces Upstream.Listen (tests).
	Dial DialFunc
}

// Manager runs the tunnel.
type Manager struct {
	cfg Config
	log *slog.Logger
	obs Observer

	wrap *wrapper
	srv  *http.Server

	mu       sync.Mutex
	state    State
	tok      tokenclient.Token
	tokValid bool
	active   *gen
	gens     map[*gen]struct{}
	nextID   int

	events chan genEnd
	sem    chan struct{} // connection cap, nil when unlimited

	lastAcc     atomic.Pointer[gen] // the session that accepted the most recent stream
	lastAccTime atomic.Int64        // unix nanoseconds of that accept
}

type gen struct {
	id       int
	ln       client.Listener
	retired  bool
	busy     atomic.Int64  // connections currently serving a request (or hijacked)
	deadline time.Time     // the token's Deadline, zero when it has no expiry (static mode)
	expiry   *time.Timer   // guarded by Manager.mu. Active: GoAway at the deadline so the SDK never reconnects with an expired token. Retired: safety-net close after Piko has ended the session at exp
	wake     chan struct{} // nudges the retire loop when a stream is accepted or the session goes idle
}

type genEnd struct {
	g   *gen
	err error
}

// New builds a manager. srv serves the tunnel listener; it is created from cfg.Handler.
func New(cfg Config, srv *http.Server) *Manager {
	if cfg.Log == nil {
		cfg.Log = slog.New(slog.NewJSONHandler(discard{}, nil))
	}
	if cfg.Obs == nil {
		cfg.Obs = nopObserver{}
	}
	if cfg.BootWindow == 0 {
		cfg.BootWindow = 5 * time.Minute
	}
	if cfg.MinBackoff == 0 {
		cfg.MinBackoff = time.Second
	}
	if cfg.MaxBackoff == 0 {
		cfg.MaxBackoff = 60 * time.Second
	}
	if cfg.RevokedPoll == 0 {
		cfg.RevokedPoll = 60 * time.Second
	}
	if cfg.ConnectTimeout == 0 {
		cfg.ConnectTimeout = 30 * time.Second
	}
	if cfg.DrainTimeout == 0 {
		cfg.DrainTimeout = 30 * time.Second
	}
	if cfg.Dial == nil {
		cfg.Dial = func(ctx context.Context, up *client.Upstream, id string) (client.Listener, error) {
			return up.Listen(ctx, id)
		}
	}
	m := &Manager{
		cfg: cfg, log: cfg.Log.With("component", "tunnel", "endpoint_id", cfg.EndpointID), obs: cfg.Obs,
		wrap: newWrapper(), srv: srv, gens: map[*gen]struct{}{}, events: make(chan genEnd, 64),
	}
	if cfg.MaxConnections > 0 {
		m.sem = make(chan struct{}, cfg.MaxConnections)
	}
	// Track which connections are serving a request, so a retired listener is closed only when idle.
	prev := srv.ConnState
	srv.ConnState = func(c net.Conn, st http.ConnState) {
		if gc, ok := c.(*genConn); ok {
			switch st {
			case http.StateActive, http.StateHijacked: // a hijacked (WebSocket) connection stays busy until closed
				gc.setBusy(true)
			case http.StateIdle:
				gc.setBusy(false)
			}
		}
		if prev != nil {
			prev(c, st)
		}
	}
	return m
}

type discard struct{}

func (discard) Write(p []byte) (int, error) { return len(p), nil }

// ---- observable state ----

func (m *Manager) setState(s State) {
	m.mu.Lock()
	changed := m.state != s
	m.state = s
	m.mu.Unlock()
	if changed {
		m.log.Info("tunnel state", "state", s.String())
	}
	m.obs.SetState(s.String())
}

// State returns the current state.
func (m *Manager) State() State { m.mu.Lock(); defer m.mu.Unlock(); return m.state }

// Snapshot is used by /readyz and the token-expiry metric.
func (m *Manager) Snapshot() status.Snapshot {
	m.mu.Lock()
	defer m.mu.Unlock()
	s := status.Snapshot{State: m.state.String()}
	if m.tokValid && m.tok.Lifetime > 0 {
		left := time.Until(m.tok.Deadline)
		if left < 0 {
			left = 0
		}
		s.TokenExpiresIn = left
		s.TokenLeftFraction = float64(left) / float64(m.tok.Lifetime)
	} else if m.tokValid { // static mode: no expiry known
		s.TokenLeftFraction = 1
	}
	return s
}

// Listeners returns the number of open Piko listeners.
func (m *Manager) Listeners() int { m.mu.Lock(); defer m.mu.Unlock(); return len(m.gens) }

// ---- jitter and backoff ----

// RenewDelay returns when to renew: fraction of the lifetime, ±10 % jitter.
func RenewDelay(lifetime time.Duration, fraction float64) time.Duration {
	base := float64(lifetime) * fraction
	return time.Duration(base * (0.9 + 0.2*rand.Float64()))
}

func (m *Manager) backoff(attempt int) time.Duration {
	d := m.cfg.MinBackoff << min(attempt, 10)
	if d <= 0 || d > m.cfg.MaxBackoff {
		d = m.cfg.MaxBackoff
	}
	// Full jitter on the upper half: avoids lockstep after an outage.
	return d/2 + time.Duration(rand.Int64N(int64(d/2)+1))
}

// ---- the wrapper listener ----

type wrapper struct {
	ch   chan net.Conn
	done chan struct{}
	once sync.Once
	addr net.Addr
}

func newWrapper() *wrapper {
	return &wrapper{ch: make(chan net.Conn), done: make(chan struct{}), addr: addrString("piko-tunnel")}
}

type addrString string

func (a addrString) Network() string { return "piko" }
func (a addrString) String() string  { return string(a) }

func (w *wrapper) Accept() (net.Conn, error) {
	select {
	case c := <-w.ch:
		return c, nil
	case <-w.done:
		return nil, net.ErrClosed
	}
}
func (w *wrapper) Close() error   { w.once.Do(func() { close(w.done) }); return nil }
func (w *wrapper) Addr() net.Addr { return w.addr }

// genConn is an accepted stream that knows its generation and the connection cap.
type genConn struct {
	net.Conn
	g    *gen
	m    *Manager
	busy atomic.Bool
	once sync.Once
}

func (c *genConn) setBusy(b bool) {
	if c.busy.Swap(b) != b {
		if b {
			c.g.busy.Add(1)
		} else if c.g.busy.Add(-1) == 0 && c.g.wake != nil {
			select {
			case c.g.wake <- struct{}{}:
			default:
			}
		}
	}
}

func (c *genConn) Close() error {
	c.once.Do(func() {
		c.setBusy(false)
		if c.m.sem != nil {
			<-c.m.sem
		}
	})
	return c.Conn.Close()
}

// feed delivers accepted connections from one SDK listener until it fails.
func (m *Manager) feed(g *gen) {
	for {
		c, err := g.ln.Accept()
		if err != nil {
			select {
			case m.events <- genEnd{g: g, err: err}:
			default:
			}
			return
		}
		if m.sem != nil {
			select {
			case m.sem <- struct{}{}:
			case <-m.wrap.done:
				c.Close()
				return
			}
		}
		gc := &genConn{Conn: c, g: g, m: m}
		gc.setBusy(true) // busy from the moment the stream is accepted until the first response is done
		m.lastAcc.Store(g)
		m.lastAccTime.Store(time.Now().UnixNano())
		select {
		case m.wrap.ch <- gc:
		case <-m.wrap.done:
			gc.Close()
			return
		}
	}
}

// ---- running ----

// Run opens the tunnel and keeps it up until ctx is cancelled (graceful stop, nil) or a fatal
// error (exit-coded) occurs.
func (m *Manager) Run(ctx context.Context) error {
	m.setState(Connecting)
	serveErr := make(chan error, 1)
	go func() { serveErr <- m.srv.Serve(m.wrap) }()

	tok, err := m.bootToken(ctx)
	if err == nil {
		err = m.connect(ctx, tok, true)
	}
	if err != nil {
		m.stop(false)
		return err
	}
	err = m.loop(ctx)
	m.stop(ctx.Err() != nil && err == nil)
	return err
}

func (m *Manager) bootToken(ctx context.Context) (tokenclient.Token, error) {
	deadline := time.Now().Add(m.cfg.BootWindow)
	failures401 := 0
	for attempt := 0; ; attempt++ {
		tok, err := m.cfg.Minter.Mint(ctx)
		if err == nil {
			return tok, nil
		}
		if ctx.Err() != nil {
			return tokenclient.Token{}, nil
		}
		action, wait := m.classify(err, &failures401, attempt)
		switch action {
		case actFatal78:
			return tokenclient.Token{}, exit.Configf("the token endpoint refused the credential three times in a row (401); check or rotate the credential")
		case actRevoked:
			m.setState(Revoked)
			wait = m.cfg.RevokedPoll
		}
		if action != actRevoked && time.Now().Add(wait).After(deadline) {
			return tokenclient.Token{}, exit.Fatalf("could not get a first token within %s (%s)", m.cfg.BootWindow, err.Error())
		}
		if !sleep(ctx, wait) {
			return tokenclient.Token{}, nil
		}
		if ctx.Err() != nil {
			return tokenclient.Token{}, nil
		}
	}
}

type action int

const (
	actRetry action = iota
	actRevoked
	actFatal78
)

// classify decides how to react to a failed mint and logs it without any secret.
func (m *Manager) classify(err error, fails401 *int, attempt int) (action, time.Duration) {
	kind := tokenclient.KindOf(err)
	var te *tokenclient.Error
	errors.As(err, &te)
	reason := kind.String()
	m.obs.RenewFailure(reason)
	if kind != tokenclient.KindUnauthorized {
		*fails401 = 0
	}
	switch kind {
	case tokenclient.KindUnauthorized:
		*fails401++
		m.log.Error("token request refused with 401 (bad or rotated credential)", "consecutive", *fails401)
		if *fails401 >= 3 {
			return actFatal78, 0
		}
	case tokenclient.KindRevoked:
		m.log.Error("the issuer refused to mint a token (403): this agent, endpoint or tenant is revoked or not allowed; will poll again", "poll", m.cfg.RevokedPoll.String())
		return actRevoked, m.cfg.RevokedPoll
	case tokenclient.KindEdge:
		m.log.Error("the edge rejected the request: this is a certificate problem, not a revoked agent; reloading the certificate files and backing off", "status", te.Status)
		if m.cfg.ReloadCerts != nil {
			m.cfg.ReloadCerts()
		}
	case tokenclient.KindRateLimited:
		w := m.backoff(attempt)
		if te != nil && te.RetryAfter > w {
			w = te.RetryAfter
		}
		m.log.Warn("token request rate limited", "retry_in", w.String())
		return actRetry, w
	default:
		m.log.Warn("token request failed; will retry", "reason", reason)
	}
	return actRetry, m.backoff(attempt)
}

func sleep(ctx context.Context, d time.Duration) bool {
	t := time.NewTimer(d)
	defer t.Stop()
	select {
	case <-ctx.Done():
		return false
	case <-t.C:
		return true
	}
}

// connect opens a listener with tok and makes it the active one. boot: a failure is returned
// (fatal); otherwise the caller retries. The previous active listener is retired only after the
// new one is connected.
func (m *Manager) connect(ctx context.Context, tok tokenclient.Token, boot bool) error {
	if ctx.Err() != nil {
		return nil
	}
	up := m.cfg.Upstream // copy: an Upstream is never mutated, a new one is built per listener
	u := *m.cfg.PikoURL
	u.Path = strings.TrimRight(u.Path, "/") // the SDK appends blindly: "k8//piko" otherwise
	up.URL = &u
	up.Token = tok.Access.Reveal()
	up.TenantID = m.cfg.TenantID
	cctx, cancel := context.WithTimeout(ctx, m.cfg.ConnectTimeout)
	ln, err := m.cfg.Dial(cctx, &up, m.cfg.EndpointID)
	cancel()
	if err != nil {
		if ctx.Err() != nil {
			return nil
		}
		return classifyListen(err, boot)
	}
	m.mu.Lock()
	m.nextID++
	g := &gen{id: m.nextID, ln: ln, wake: make(chan struct{}, 1)}
	old := m.active
	m.active, m.tok, m.tokValid = g, tok, true
	m.gens[g] = struct{}{}
	n := len(m.gens)
	if tok.Lifetime > 0 {
		// The active listener: at exp Piko closes the tunnel. Closing our side first (GoAway, which
		// also cancels the SDK's reconnect) means the SDK never retries with an expired token. When
		// the listener is retired this timer is replaced (see retire).
		g.deadline = tok.Deadline
		g.expiry = time.AfterFunc(time.Until(tok.Deadline), func() { _ = ln.Close() })
	}
	m.mu.Unlock()
	m.obs.Listeners(n)
	go m.feed(g)
	m.setState(Ready)
	if old != nil {
		m.retire(old)
	}
	return nil
}

func classifyListen(err error, boot bool) error {
	msg := err.Error()
	if boot {
		if strings.Contains(msg, "401") {
			return exit.Configf("Piko refused the token (401); check the issuer and the cluster audience")
		}
		return exit.Fatalf("could not connect to Piko: %s", scrub(msg))
	}
	return fmt.Errorf("listen: %s", scrub(msg))
}

// scrub keeps the SDK's "<status>: <reason>" and drops everything that could carry a URL or token.
func scrub(msg string) string {
	if i := strings.Index(msg, ": "); i > 0 && i <= 4 {
		if _, err := strconv.Atoi(msg[:i]); err == nil {
			return msg[:i] + " from the server"
		}
	}
	if strings.Contains(msg, "context deadline exceeded") {
		return "timed out"
	}
	return "connection failed"
}

// expiryMargin is how long after the token's deadline a retired session is closed by us as a safety
// net. Piko ends the session itself at the token's exp, about 1 s after Deadline (the token client
// subtracts a 1 s skew guard).
const expiryMargin = 3 * time.Second

// quietAfterReady is how long a retired session is kept after its successor is Ready, so Piko has
// certainly registered the successor before the old session goes away (an empty registry would
// answer 502 "no available upstreams"). It is longer than the stream-open stalls seen under load.
const quietAfterReady = 300 * time.Millisecond

// sparseTraffic is how long without any accepted stream counts as "no traffic": nothing can be
// routed to the old session in that case, so it can be closed at any moment.
const sparseTraffic = 300 * time.Millisecond

// retire hands a listener over. The old session keeps serving (Piko balances across both) and is
// closed once it is safe, or after the drain time.
//
// There is deliberately no GoAway here. Measured against the pinned Piko commit: after a GoAway
// Piko only notices when it next dials that session, and that request fails with 502 "upstream
// unreachable" (no retry), so a GoAway handoff loses one request per renewal.
//
// Closing the session is not lossless either (K-5, measured): Piko keeps the session in its
// registry until it notices the close (about 1 to 2 ms), and a request it routes to the session in
// that window, or one already on its way when we close, fails with 502. Piko only ends a session
// without that window at the token's exp, and then cuts the requests in flight, which was measured
// to be worse. So the close is timed to make the window empty in the common case:
//
//   - not before quietAfterReady after the new session is Ready;
//   - the session is idle (no stream accepted and not finished);
//   - and Piko's round robin has just moved past it: the most recent stream (on any session) was
//     accepted by this session, so the next request goes to the other one and the one after that
//     arrives later than Piko needs to notice. With sparse traffic (nothing accepted for
//     sparseTraffic) the close is safe at any moment. With several old sessions open, or under
//     heavy concurrent load, the heuristic cannot hold and a small residual loss remains.
//
// The check runs when the session goes idle and every 25 ms; DrainTimeout is the upper limit.
func (m *Manager) retire(g *gen) {
	m.mu.Lock()
	g.retired = true
	// A retired session must not be GoAway'd at its deadline: Piko still routes to it until it ends it
	// itself at exp, and that request would fail with 502 (measured: the short-lifetime stress hit this
	// whenever the session was still open at the deadline). Piko closes it at exp; if it does not, we
	// close it expiryMargin later. The SDK's reconnect with the expired token is a non-retryable 401.
	if g.expiry != nil {
		g.expiry.Stop()
		g.expiry = nil
	}
	if !g.deadline.IsZero() {
		g.expiry = time.AfterFunc(time.Until(g.deadline)+expiryMargin, func() { m.drop(g) })
	}
	m.mu.Unlock()
	readyAt := time.Now()
	go func() {
		deadline := time.NewTimer(m.cfg.DrainTimeout)
		defer deadline.Stop()
		tick := time.NewTicker(25 * time.Millisecond)
		defer tick.Stop()
		idle := 0
		for {
			select {
			case <-deadline.C:
				m.drop(g)
				return
			case <-tick.C:
				if g.busy.Load() == 0 {
					idle++
				} else {
					idle = 0
				}
			case <-g.wake:
				if g.busy.Load() == 0 {
					idle++
				} else {
					idle = 0
				}
			}
			if idle >= 1 && time.Since(readyAt) >= quietAfterReady && m.safeToClose(g, idle) {
				m.drop(g)
				return
			}
		}
	}()
}

// safeToClose reports whether closing the idle retired session g now leaves the smallest window.
func (m *Manager) safeToClose(g *gen, idleLooks int) bool {
	m.mu.Lock()
	two := len(m.gens) == 2
	m.mu.Unlock()
	if !two {
		return idleLooks >= 2 // several sessions: Piko's order is not predictable, idle on two looks
	}
	if time.Since(time.Unix(0, m.lastAccTime.Load())) >= sparseTraffic {
		return true
	}
	return m.lastAcc.Load() == g
}

func (m *Manager) drop(g *gen) {
	m.mu.Lock()
	t := g.expiry
	g.expiry = nil
	delete(m.gens, g)
	n := len(m.gens)
	m.mu.Unlock()
	if t != nil {
		t.Stop()
	}
	_ = g.ln.Shutdown() // closes the yamux session only (no GoAway)
	m.obs.Listeners(n)
}

// loop is the renewal state machine.
func (m *Manager) loop(ctx context.Context) error {
	failures401 := 0
	attempt := 0
	nextRenew := m.nextRenewal()
	for {
		timer := time.NewTimer(time.Until(nextRenew))
		select {
		case <-ctx.Done():
			timer.Stop()
			return nil
		case ev := <-m.events:
			timer.Stop()
			if m.handleEnd(ev) {
				nextRenew = time.Now() // renew at once with a new token
			}
			continue
		case <-timer.C:
		}
		if m.cfg.Static && m.hasActive() {
			nextRenew = time.Now().Add(time.Hour) // no renewal in static mode; a dead listener is replaced
			continue
		}
		// Renew: mint, connect a new listener, then retire the old one.
		tok, err := m.cfg.Minter.Mint(ctx)
		if err == nil {
			if cerr := m.connect(ctx, tok, false); cerr == nil {
				m.obs.Renewal("success")
				failures401, attempt = 0, 0
				if ctx.Err() != nil {
					return nil
				}
				nextRenew = m.nextRenewal()
				m.mu.Lock()
				st := m.state
				m.mu.Unlock()
				if st != Ready {
					m.setState(Ready)
				}
				continue
			} else {
				err = &listenErr{cerr}
			}
		}
		if ctx.Err() != nil {
			return nil
		}
		var le *listenErr
		if errors.As(err, &le) {
			m.obs.Renewal("failure")
			m.obs.RenewFailure("listen")
			m.log.Warn("could not connect the new listener; the current one stays", "reason", le.Error())
			nextRenew = time.Now().Add(m.backoff(attempt))
			attempt++
			m.markDegradedIfExpired()
			continue
		}
		m.obs.Renewal("failure")
		act, wait := m.classify(err, &failures401, attempt)
		switch act {
		case actFatal78:
			return exit.Configf("the token endpoint refused the credential three times in a row (401); check or rotate the credential")
		case actRevoked:
			// Stop renewing; the tunnel ends at exp. Poll so re-enabling recovers.
			m.setState(Revoked)
			attempt = 0
			wait = m.cfg.RevokedPoll
		default:
			attempt++
			m.markDegradedIfExpired()
		}
		nextRenew = time.Now().Add(wait)
	}
}

type listenErr struct{ err error }

func (e *listenErr) Error() string { return e.err.Error() }

func (m *Manager) nextRenewal() time.Time {
	m.mu.Lock()
	defer m.mu.Unlock()
	if m.cfg.Static || m.tok.Lifetime <= 0 {
		return time.Now().Add(time.Hour)
	}
	return m.tok.ReceivedAt.Add(RenewDelay(m.tok.Lifetime, m.cfg.RefreshFraction))
}

func (m *Manager) hasActive() bool { m.mu.Lock(); defer m.mu.Unlock(); return m.active != nil }

// markDegradedIfExpired moves to Degraded once the active token has expired without a replacement.
func (m *Manager) markDegradedIfExpired() {
	m.mu.Lock()
	expired := m.tokValid && m.tok.Lifetime > 0 && !time.Now().Before(m.tok.Deadline)
	st := m.state
	m.mu.Unlock()
	if expired && st != Revoked {
		m.setState(Degraded)
	}
}

// handleEnd reacts to an SDK listener that stopped accepting. It returns true when the active
// listener died and a new token and listener are needed at once (P-10): the SDK already retried
// transient failures itself, so what reaches here is non-retryable, and the token may be expired,
// so it is never reused.
func (m *Manager) handleEnd(ev genEnd) bool {
	m.mu.Lock()
	g := ev.g
	_, known := m.gens[g]
	wasActive := m.active == g
	retired := g.retired
	m.mu.Unlock()
	if !known {
		return false
	}
	if retired {
		// Piko ended the old session (at the old token's exp) or its connection failed: the normal end
		// of a handoff. Forget it; it never counts as an auth failure and never mints a token.
		m.drop(g)
		return false
	}
	if errors.Is(ev.err, client.ErrClosed) || errors.Is(ev.err, net.ErrClosed) {
		if !wasActive {
			return false
		}
	}
	if wasActive {
		m.mu.Lock()
		m.active = nil
		m.tokValid = false
		revoked := m.state == Revoked
		m.mu.Unlock()
		m.drop(g)
		if revoked {
			// The tunnel ended at exp as expected after a revocation; the poll continues, no storm.
			m.log.Info("the tunnel ended; the agent is revoked, polling for re-enablement")
			return false
		}
		m.log.Warn("the active listener ended; getting a new token and listener", "reason", scrub(ev.err.Error()))
		m.setState(Degraded)
		return true
	}
	m.drop(g)
	return false
}

// stop shuts down: stop accepting, GoAway on every listener, wait for in-flight requests up to
// drain + 5 s, then close the sessions.
func (m *Manager) stop(graceful bool) {
	m.setState(Stopped)
	m.wrap.Close()
	m.mu.Lock()
	var all []*gen
	for g := range m.gens {
		all = append(all, g)
	}
	m.mu.Unlock()
	for _, g := range all {
		_ = g.ln.Close()
	}
	ctx, cancel := context.WithTimeout(context.Background(), m.cfg.DrainTimeout+5*time.Second)
	defer cancel()
	if err := m.srv.Shutdown(ctx); err != nil {
		_ = m.srv.Close()
		m.log.Warn("in-flight requests did not finish within the drain time")
	}
	for _, g := range all {
		m.drop(g)
	}
	_ = graceful
}
