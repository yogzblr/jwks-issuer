package app

import (
	"context"
	"log/slog"
	"net/url"
	"os"
	"strings"
	"time"

	"github.com/andydunstall/piko/client"

	"github.com/yogzblr/jwks-issuer/agent/internal/exit"
	"github.com/yogzblr/jwks-issuer/agent/internal/forward"
	"github.com/yogzblr/jwks-issuer/agent/internal/redact"
	"github.com/yogzblr/jwks-issuer/agent/internal/status"
	"github.com/yogzblr/jwks-issuer/agent/internal/tokenclient"
	"github.com/yogzblr/jwks-issuer/agent/internal/tunnel"
	"github.com/yogzblr/jwks-issuer/agent/internal/version"
)

// staticMinter reads a static token file each time (migration mode, no renewal).
type staticMinter struct{ path string }

func (s staticMinter) Mint(context.Context) (tokenclient.Token, error) {
	b, err := os.ReadFile(s.path)
	if err != nil || strings.TrimSpace(string(b)) == "" {
		return tokenclient.Token{}, &tokenclient.Error{Kind: tokenclient.KindOther}
	}
	return tokenclient.Token{Access: redact.Secret(strings.TrimSpace(string(b))), ReceivedAt: time.Now()}, nil
}

// RunTunnel is the default tunnel phase: status server, forwarder, tunnel manager.
func RunTunnel(ctx context.Context, d *Deps) error {
	cfg, log := d.Cfg, d.Log
	metrics := status.New(version.Version)
	for _, r := range d.EnrollResults {
		metrics.Enrollment(r)
	}
	var certValid func() bool
	var certSeconds func() float64
	if d.Cert != nil {
		certValid = func() bool { return d.Cert.SecondsToExpiry() > 0 }
		certSeconds = d.Cert.SecondsToExpiry
		go watchCertExpiry(ctx, d, log)
	}

	target, err := url.Parse(cfg.EndpointURL)
	if err != nil {
		return exit.Configf("--endpoint-url: not a valid URL")
	}
	h, err := forward.NewHandler(forward.Config{Target: target, PreserveHost: cfg.PreserveHost,
		BackendCAFile: cfg.BackendCAFile, RequestTimeout: cfg.RequestTimeout, Log: log, Obs: metrics})
	if err != nil {
		return exit.Configf("%v", err)
	}
	pikoURL, err := url.Parse(cfg.PikoURL)
	if err != nil {
		return exit.Configf("--piko-url: not a valid URL")
	}
	proxyURL, err := cfg.ProxyFor(pikoURL)
	if err != nil {
		return exit.Configf("proxy: %v", err)
	}
	var minter tunnel.Minter = d.Client
	if cfg.AuthMode == "static" {
		minter = staticMinter{cfg.TokenFile}
	}
	mgr := tunnel.New(tunnel.Config{
		EndpointID: cfg.EndpointID, TenantID: cfg.TenantID, PikoURL: pikoURL,
		Upstream: client.Upstream{TLSConfig: d.TLS, ProxyURL: proxyURL},
		Minter:   firstTokenMinter{first: d.FirstTok, next: minter},
		Static:   cfg.AuthMode == "static", Log: log, Obs: metrics,
		RefreshFraction: cfg.RefreshFrac, DrainTimeout: cfg.DrainTimeout, MaxConnections: cfg.MaxConnections,
		BootWindow: cfg.EnrollTimeout, ReloadCerts: reloadFunc(d),
	}, forward.NewServer(h))
	metrics.Bind(mgr.Snapshot, certSeconds)

	srv, err := status.Start(cfg.MetricsAddr, metrics.Handler(certValid))
	if err != nil {
		return exit.Configf("--metrics-addr: %v", err)
	}
	defer srv.Close()
	log.Info("status server listening", "addr", srv.Addr())
	return mgr.Run(ctx)
}

func reloadFunc(d *Deps) func() {
	if d.Cert == nil {
		return nil
	}
	return d.Cert.Reload
}

// firstTokenMinter hands out the token that enrollment just returned once, then mints.
type firstTokenMinter struct {
	first *tokenclient.Token
	next  tunnel.Minter
}

func (f firstTokenMinter) Mint(ctx context.Context) (tokenclient.Token, error) {
	if f.first != nil && f.first.Access != "" {
		t := *f.first
		f.first.Access = "" // used once
		return t, nil
	}
	return f.next.Mint(ctx)
}

func watchCertExpiry(ctx context.Context, d *Deps, log *slog.Logger) {
	check := func() {
		switch d.Cert.ExpiryLevel() {
		case "error":
			log.Error("the client certificate expires in under 3 days", "seconds_left", int(d.Cert.SecondsToExpiry()))
		case "warn":
			log.Warn("the client certificate expires in under 14 days", "seconds_left", int(d.Cert.SecondsToExpiry()))
		}
	}
	check()
	t := time.NewTicker(time.Hour)
	defer t.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-t.C:
			check()
		}
	}
}
