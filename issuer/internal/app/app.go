// Package app wires the issuer: dependencies, listeners, readiness, background loops and shutdown.
package app

import (
	"context"
	"crypto/tls"
	"errors"
	"fmt"
	"log/slog"
	"net"
	"net/http"
	"sync"
	"sync/atomic"
	"time"

	"github.com/yogzblr/jwks-issuer/issuer/internal/clock"
	"github.com/yogzblr/jwks-issuer/issuer/internal/config"
	"github.com/yogzblr/jwks-issuer/issuer/internal/edge"
	"github.com/yogzblr/jwks-issuer/issuer/internal/events"
	"github.com/yogzblr/jwks-issuer/issuer/internal/jwks"
	"github.com/yogzblr/jwks-issuer/issuer/internal/keyring"
	"github.com/yogzblr/jwks-issuer/issuer/internal/obs"
	"github.com/yogzblr/jwks-issuer/issuer/internal/openbao"
	"github.com/yogzblr/jwks-issuer/issuer/internal/ops"
	"github.com/yogzblr/jwks-issuer/issuer/internal/service"
	"github.com/yogzblr/jwks-issuer/issuer/internal/store"
	"github.com/yogzblr/jwks-issuer/issuer/internal/token"
	"github.com/yogzblr/jwks-issuer/issuer/internal/version"
)

// Names of the listeners, used by Addr.
const (
	ListenerOps        = "ops"
	ListenerJWKS       = "jwks"
	ListenerService    = "service"
	ListenerEdge       = "edge"
	ListenerBreakGlass = "breakglass"
)

// App is the assembled issuer.
type App struct {
	Cfg     *config.Config
	Log     *slog.Logger
	Metrics *obs.Metrics
	DB      *store.DB
	Bao     *openbao.Client
	Ring    *keyring.Ring
	Tokens  *token.Issuer
	Ops     *ops.Handler
	Service *service.Server
	Edge    *edge.Server
	Events  *events.Recorder
	Clock   clock.Clock

	baoGrace    time.Duration // a successful OpenBao call this recent counts as reachable (default 30 s)
	schemaEvery time.Duration // how often the schema window is re-checked (default 30 s)
	schemaOK    atomic.Bool
	lastBaoOK   atomic.Int64 // unix nanos of the last successful OpenBao call
	mu          sync.Mutex
	addrs       map[string]string
	bound       chan struct{}
	boundOnce   sync.Once
	listenAddr  map[string]string // overrides for tests (use ":0")
}

// baoObserver feeds metrics and remembers the last successful call.
type baoObserver struct {
	m *obs.Metrics
	a *App
}

func (o baoObserver) Request(op string, code int, d time.Duration) {
	o.m.Request(op, code, d)
	if code >= 200 && code < 300 {
		o.a.lastBaoOK.Store(time.Now().UnixNano())
	}
}
func (o baoObserver) Up(up bool) { o.m.Up(up) }

// New builds the dependencies. It opens no listener and does not contact OpenBao or PostgreSQL
// (the pool connects lazily), so a missing dependency cannot prevent the process from reporting not-ready.
func New(ctx context.Context, cfg *config.Config, log *slog.Logger) (*App, error) {
	a := &App{Cfg: cfg, Log: log, Clock: clock.Real{}, addrs: map[string]string{}, bound: make(chan struct{}),
		baoGrace: 30 * time.Second, schemaEvery: 30 * time.Second}
	a.Metrics = obs.NewMetrics(version.Version)

	db, err := store.Open(ctx, cfg.DatabaseURL, cfg.DatabasePasswordFile)
	if err != nil {
		return nil, err
	}
	a.DB = db
	a.Metrics.RegisterPool(db.PoolStat)

	var tok, rot openbao.TokenSource
	switch cfg.OpenBaoAuth {
	case "kubernetes":
		k := &openbao.K8sLogin{Addr: cfg.OpenBaoAddr, Role: cfg.OpenBaoK8sRole, JWTFile: cfg.OpenBaoK8sJWTFile}
		tok = k
	default:
		tok = &openbao.FileToken{Path: cfg.OpenBaoTokenFile}
	}
	if cfg.OpenBaoRotateTokenFile != "" {
		rot = &openbao.FileToken{Path: cfg.OpenBaoRotateTokenFile}
	}
	bao, err := openbao.New(openbao.Options{
		Addr: cfg.OpenBaoAddr, CACertFile: cfg.OpenBaoCACertFile, Mount: cfg.TransitMount, Key: cfg.TransitKey,
		Token: tok, RotateToken: rot, Observer: baoObserver{m: a.Metrics, a: a},
	})
	if err != nil {
		db.Close()
		return nil, err
	}
	a.Bao = bao

	a.Ring = keyring.New(keyring.Options{Transit: bao, Store: db, Clock: a.Clock, AutoCreateKey: cfg.AutoCreateKey,
		RetireKeep: cfg.RetireKeep(), PublishDelay: cfg.PublishDelay(), RotationPeriod: cfg.RotationPeriod,
		RotateNext: cfg.OpenBaoRotateTokenFile != "", Observer: a.Metrics})
	a.Metrics.RegisterActiveKeyAge(func() float64 { return a.Ring.ActiveAge().Seconds() })

	auds := map[string]string{}
	for _, c := range cfg.Clusters {
		auds[c.Name] = c.Audience
	}
	a.Tokens, err = token.New(token.Config{IssuerURL: cfg.IssuerURL, Audiences: auds, TTL: cfg.TokenTTL,
		Signer: bao, Keys: a.Ring, Clock: a.Clock, Observer: a.Metrics})
	if err != nil {
		db.Close()
		return nil, err
	}

	a.Events = events.New(1024, func(ctx context.Context, typ string, payload map[string]any, at time.Time) error {
		return store.InsertEvent(ctx, db.Pool, typ, payload, at)
	}, a.Metrics.EventDrops.Inc, a.Clock.Now)
	a.Service, err = service.New(service.Server{DB: db, Cfg: cfg, Clock: a.Clock, Events: a.Events, Log: log, Keys: a.Ring, KeyOps: a.Ring})
	if err != nil {
		a.Events.Close()
		db.Close()
		return nil, fmt.Errorf("service listener: %w", err)
	}

	a.Metrics.RegisterRegistryReads(store.RegistryReads.Load)
	a.Edge = edge.New(edge.Server{DB: db, Cfg: cfg, Clock: a.Clock, Tokens: a.Tokens, Metrics: a.Metrics, Events: a.Events, Log: log})

	a.Ops = ops.New(a.readinessChecks(), a.Metrics.Handler(), a.Metrics.SetReady)
	return a, nil
}

// SetTimings shortens the OpenBao grace and the schema re-check interval (tests).
func (a *App) SetTimings(baoGrace, schemaEvery time.Duration) {
	a.baoGrace, a.schemaEvery = baoGrace, schemaEvery
}

// SetListenOverride makes a listener bind to addr instead of its configured address (tests use "127.0.0.1:0").
func (a *App) SetListenOverride(name, addr string) {
	a.mu.Lock()
	defer a.mu.Unlock()
	if a.listenAddr == nil {
		a.listenAddr = map[string]string{}
	}
	a.listenAddr[name] = addr
}

func (a *App) readinessChecks() []ops.Check {
	return []ops.Check{
		{Name: "schema", Fn: func(context.Context) error {
			if !a.schemaOK.Load() {
				return errors.New("schema version not confirmed")
			}
			return nil
		}},
		{Name: "database", Fn: func(ctx context.Context) error { return a.DB.Ping(ctx) }},
		{Name: "openbao", Fn: func(ctx context.Context) error {
			if time.Since(time.Unix(0, a.lastBaoOK.Load())) < a.baoGrace {
				return nil
			}
			return a.Bao.Health(ctx)
		}},
		{Name: "jwks", Fn: func(context.Context) error {
			if _, err := a.Ring.JWKS(); err != nil {
				return err
			}
			return nil
		}},
		{Name: "active_key", Fn: func(context.Context) error { _, err := a.Ring.Active(); return err }},
	}
}

// Addr returns the bound address of a listener (after Bound is closed).
func (a *App) Addr(name string) string {
	a.mu.Lock()
	defer a.mu.Unlock()
	return a.addrs[name]
}

// Bound is closed once all listeners are bound.
func (a *App) Bound() <-chan struct{} { return a.bound }

// Run serves until ctx is cancelled, then shuts down gracefully. It returns a non-nil error if startup
// cannot complete (schema outside the window after SCHEMA_WAIT) or a listener fails.
func (a *App) Run(ctx context.Context) error {
	cfg := a.Cfg
	a.warnings()

	type listener struct {
		name string
		addr string
		h    http.Handler
		tls  *tls.Config
	}
	ls := []listener{
		{ListenerOps, cfg.OpsAddr, a.Ops, nil},
		{ListenerJWKS, cfg.JWKSAddr, jwks.Handler(a.Ring), nil},
		{ListenerService, cfg.ServiceAddr, a.Service.Handler(), a.Service.TLSConfig()},
		{ListenerEdge, cfg.EdgeAddr, a.Edge.Handler(), nil},
	}
	if cfg.BreakGlass != "" {
		a.Log.Warn("the break-glass listener is enabled: it serves the admin routes without authentication on a loopback address", obs.FieldComponent, "config", "addr", cfg.BreakGlass)
		ls = append(ls, listener{ListenerBreakGlass, cfg.BreakGlass, a.Service.BreakGlass().Handler(), nil})
	}
	var servers []*http.Server
	errc := make(chan error, len(ls)+1)
	for _, l := range ls {
		addr := l.addr
		a.mu.Lock()
		if o, ok := a.listenAddr[l.name]; ok {
			addr = o
		}
		a.mu.Unlock()
		ln, err := net.Listen("tcp", addr)
		if err != nil {
			return fmt.Errorf("listen %s on %s: %w", l.name, addr, err)
		}
		a.mu.Lock()
		a.addrs[l.name] = ln.Addr().String()
		a.mu.Unlock()
		if l.tls != nil {
			ln = tls.NewListener(ln, l.tls)
		}
		srv := &http.Server{Handler: l.h, ReadHeaderTimeout: 5 * time.Second, ReadTimeout: 10 * time.Second,
			WriteTimeout: 15 * time.Second, IdleTimeout: 60 * time.Second, MaxHeaderBytes: 64 << 10}
		servers = append(servers, srv)
		name := l.name
		go func() {
			if err := srv.Serve(ln); err != nil && !errors.Is(err, http.ErrServerClosed) {
				errc <- fmt.Errorf("%s listener: %w", name, err)
			}
		}()
		a.Log.Info("listening", obs.FieldComponent, name, "addr", ln.Addr().String())
	}
	a.boundOnce.Do(func() { close(a.bound) })

	bg, cancelBG := context.WithCancel(ctx)
	defer cancelBG()
	go func() {
		if err := a.startup(bg); err != nil && bg.Err() == nil {
			errc <- err
		}
	}()

	var runErr error
	select {
	case <-ctx.Done():
	case runErr = <-errc:
	}

	// Graceful shutdown: fail readiness first, let the load balancers notice, drain, close.
	a.Log.Info("shutting down", obs.FieldComponent, "app")
	a.Ops.SetDraining()
	if runErr == nil {
		select {
		case <-time.After(cfg.PreStopDelay):
		case err := <-errc:
			runErr = err
		}
	}
	cancelBG()
	sctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
	defer cancel()
	var wg sync.WaitGroup
	for _, s := range servers {
		wg.Add(1)
		go func(s *http.Server) { defer wg.Done(); _ = s.Shutdown(sctx) }(s)
	}
	wg.Wait()
	a.Events.Close()
	a.DB.Close()
	return runErr
}

func (a *App) warnings() {
	c := a.Cfg
	if c.DevMode {
		a.Log.Warn("DEV_MODE is on: development-only settings are allowed", obs.FieldComponent, "config")
	}
	if c.ServiceAuth == "mesh" && !c.MeshTrustAck {
		a.Log.Warn("SERVICE_AUTH=mesh without MESH_TRUST_ACK=true: the service and edge listeners trust whatever reaches them; "+
			"this is safe only behind the Istio sidecar with the AuthorizationPolicy objects and the NetworkPolicy in place", obs.FieldComponent, "config")
	}
	if c.AuditFailMode == "open" {
		a.Log.Warn("AUDIT_FAIL_MODE=open: tokens are issued even when the audit row cannot be written", obs.FieldComponent, "config")
	}
	if c.CertBinding != "require" {
		a.Log.Warn("CERT_BINDING is not require", obs.FieldComponent, "config", "mode", c.CertBinding)
	}
}

// startup waits for the schema, loads the key ring (retrying), then runs the background loops.
func (a *App) startup(ctx context.Context) error {
	cfg := a.Cfg
	v, err := a.DB.WaitSchema(ctx, store.MinSchema, store.MaxSchema, cfg.SchemaWait, func(err error) {
		a.Log.Warn("waiting for schema", obs.FieldComponent, "schema", "error", err.Error())
	})
	if err != nil {
		return fmt.Errorf("startup: %w", err)
	}
	a.schemaOK.Store(true)
	a.Metrics.SetSchemaVersion(v)
	a.Log.Info("schema ok", obs.FieldComponent, "schema", "version", v)

	// First key load: retry until it works; readiness stays false meanwhile.
	delay := time.Second
	for {
		err := a.Ring.Maintain(ctx)
		if err == nil {
			break
		}
		a.Log.Warn("loading signing keys failed; retrying", obs.FieldComponent, "keyring", "error", err.Error())
		select {
		case <-ctx.Done():
			return nil
		case <-time.After(delay):
		}
		if delay < 15*time.Second {
			delay *= 2
		}
	}
	a.Log.Info("signing keys loaded", obs.FieldComponent, "keyring", "published", len(a.Ring.Keys()))

	go a.Ring.Run(ctx, 60*time.Second, func(err error) {
		a.Log.Warn("key reconcile failed; serving the last good JWKS", obs.FieldComponent, "keyring", "error", err.Error())
	})
	go a.Bao.RunRenewer(ctx, func(err error) {
		a.Log.Warn("openbao token renewal failed", obs.FieldComponent, "openbao", "error", err.Error())
	})
	go a.schemaWatch(ctx)
	<-ctx.Done()
	return nil
}

// schemaWatch re-checks the schema window every 30 s so readiness reflects a schema that moves under us.
func (a *App) schemaWatch(ctx context.Context) {
	t := time.NewTicker(a.schemaEvery)
	defer t.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-t.C:
			v, err := a.DB.SchemaVersion(ctx)
			if err == nil {
				err = store.CheckSchema(v, store.MinSchema, store.MaxSchema)
			}
			if err != nil {
				if a.schemaOK.Swap(false) {
					a.Log.Error("schema outside the supported window", obs.FieldComponent, "schema", "error", err.Error())
				}
				continue
			}
			a.schemaOK.Store(true)
			a.Metrics.SetSchemaVersion(v)
		}
	}
}
