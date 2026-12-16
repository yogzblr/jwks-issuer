// Package app wires the agent together: configuration, logging, TLS, the credential store, the
// token client and enrollment. Run returns the process exit code, so tests can call it.
package app

import (
	"context"
	"crypto/tls"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net/url"
	"os"
	"strings"

	"github.com/yogzblr/jwks-issuer/agent/internal/config"
	"github.com/yogzblr/jwks-issuer/agent/internal/credstore"
	"github.com/yogzblr/jwks-issuer/agent/internal/enroll"
	"github.com/yogzblr/jwks-issuer/agent/internal/exit"
	"github.com/yogzblr/jwks-issuer/agent/internal/logging"
	"github.com/yogzblr/jwks-issuer/agent/internal/tlsreload"
	"github.com/yogzblr/jwks-issuer/agent/internal/tokenclient"
	"github.com/yogzblr/jwks-issuer/agent/internal/version"
)

// Env is the process environment, injectable for tests.
type Env struct {
	Get func(string) string
	All func() []string
	// Unset removes a variable (os.Unsetenv in production).
	Unset func(string)
}

// OSEnv is the real environment.
func OSEnv() Env {
	return Env{Get: os.Getenv, All: os.Environ, Unset: func(k string) { _ = os.Unsetenv(k) }}
}

// Deps is what the tunnel run (session 6) needs once start-up succeeded.
type Deps struct {
	Cfg      *config.Config
	Log      *slog.Logger
	Client   *tokenclient.Client
	Store    credstore.Store
	Cert     *tlsreload.CertSource // nil when mTLS is off
	TLS      *tls.Config           // shared by the token calls and Piko
	FirstTok *tokenclient.Token    // set when enrollment just returned a usable token
	// EnrollResults are the outcomes of this start's enrollment, counted once the metrics exist.
	EnrollResults []string
}

// RunFunc is the tunnel phase. A nil RunFunc means RunTunnel; tests pass their own.
type RunFunc func(ctx context.Context, d *Deps) error

// Run executes the agent and returns the exit code.
func Run(ctx context.Context, args []string, env Env, stdout, stderr io.Writer, run RunFunc) int {
	cfg, wantVersion, err := config.Parse(args, env.Get, env.All, stdout)
	if errors.Is(err, config.ErrHelp) {
		return exit.OK
	}
	if err != nil {
		fmt.Fprintln(stderr, "piko-tunnel:", err.Error())
		return exit.CodeOf(err)
	}
	if wantVersion {
		fmt.Fprintln(stdout, "piko-tunnel", version.Version)
		return exit.OK
	}
	// The one-time token was read once into cfg; remove it from the environment so nothing the
	// process starts inherits it. /proc/<pid>/environ and `docker inspect` still show it.
	if !cfg.EnrollmentTokenEnv.Empty() {
		env.Unset("PIKO_ENROLLMENT_TOKEN")
	}
	level, _ := logging.ParseLevel(cfg.LogLevel)
	log := logging.New(stdout, level).With("component", "agent", "endpoint_id", cfg.EndpointID)
	for _, w := range cfg.Warnings {
		log.Warn(w)
	}
	log.Info("starting", append([]any{"version", version.Version}, cfg.LogAttrs()...)...)

	if err := start(ctx, cfg, env, log, run); err != nil {
		code := exit.CodeOf(err)
		log.Error("exiting", "exit_code", code, "reason", err.Error())
		return code
	}
	return exit.OK
}

func start(ctx context.Context, cfg *config.Config, env Env, log *slog.Logger, run RunFunc) error {
	d := &Deps{Cfg: cfg, Log: log}
	var err error
	if cfg.MTLS {
		d.Cert, err = tlsreload.New(cfg.MTLSDir, log)
		if err != nil {
			return exit.Configf("--mtls-dir: %v", err)
		}
	}
	tlsCfg, err := tlsreload.TLSConfig(d.Cert, cfg.MTLSDir, cfg.CAFile, cfg.TLSName)
	if err != nil {
		return exit.Configf("%v", err)
	}
	d.TLS = tlsCfg
	tokenURL, err := url.Parse(cfg.TokenURL)
	if err != nil {
		return exit.Configf("--token-url: not a valid URL")
	}
	cfg.NoteEnvProxy(tokenURL)
	d.Client = &tokenclient.Client{
		BaseURL: cfg.TokenURL, EndpointID: cfg.EndpointID,
		HTTP: tokenclient.NewHTTPClient(tlsCfg, cfg.ProxyFor), Log: log,
	}

	if cfg.AuthMode == "static" {
		log.Warn("static auth mode is for migration only: the token file is re-read on each connection and never renewed")
	} else {
		d.Store, err = openStore(cfg, env, log)
		if err != nil {
			return err
		}
		d.Client.Creds = &tokenclient.StoreCredentials{Store: d.Store}
		res, err := enroll.Bootstrap(ctx, enroll.Params{
			Store: d.Store, Client: d.Client, Log: log, Timeout: cfg.EnrollTimeout,
			TokenFile: cfg.EnrollmentTokenFile, TokenEnv: cfg.EnrollmentTokenEnv, UUID: cfg.AgentUUID,
			OnResult: func(r string) { d.EnrollResults = append(d.EnrollResults, r) },
		})
		if err != nil {
			return err
		}
		if res.Enrolled && res.FirstToken.Access != "" {
			t := res.FirstToken
			d.FirstTok = &t
		}
		log.Info("identity ready", "enrolled_now", res.Enrolled, "adopted_from_sibling", res.Adopted, "agent_uuid", res.Record.AgentUUID)
	}
	if cfg.EnrollOnly {
		log.Info("--enroll-only: done, exiting without opening a tunnel")
		return nil
	}
	if run == nil {
		run = RunTunnel
	}
	return run(ctx, d)
}

func openStore(cfg *config.Config, env Env, log *slog.Logger) (credstore.Store, error) {
	switch cfg.CredentialStore {
	case "file":
		return credstore.NewFile(cfg.CredentialFile), nil
	case "k8s-secret":
		s, err := credstore.NewK8s(credstore.K8sConfig{
			Host: env.Get("KUBERNETES_SERVICE_HOST"), Port: env.Get("KUBERNETES_SERVICE_PORT"),
			Namespace: cfg.CredentialSecretNamespace, Name: cfg.CredentialSecretName,
			Key: cfg.CredentialSecretKey, Logger: log,
		})
		if err != nil {
			return nil, exit.Configf("--credential-store=k8s-secret: %s", strings.TrimSpace(err.Error()))
		}
		return s, nil
	}
	return nil, exit.Configf("unknown credential store")
}
