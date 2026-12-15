// Command piko-issuer is the Piko JWT issuer: per-agent ES256 tokens signed through OpenBao Transit.
package main

import (
	"context"
	"fmt"
	"net/http"
	"os"
	"os/signal"
	"strings"
	"syscall"
	"time"

	"github.com/yogzblr/jwks-issuer/issuer/internal/app"
	"github.com/yogzblr/jwks-issuer/issuer/internal/config"
	"github.com/yogzblr/jwks-issuer/issuer/internal/obs"
)

func main() { os.Exit(run()) }

func run() int {
	if len(os.Args) > 1 && os.Args[1] == "healthcheck" {
		return healthcheck()
	}
	cfg, err := config.Load(config.OSEnv)
	if err != nil {
		fmt.Fprintf(os.Stderr, "piko-issuer: configuration error: %v\n", err)
		return config.ExitCode
	}
	log := obs.NewLogger(os.Stdout, cfg.LogLevel)
	ctx, stop := signal.NotifyContext(context.Background(), syscall.SIGTERM, syscall.SIGINT)
	defer stop()

	a, err := app.New(ctx, cfg, log)
	if err != nil {
		log.Error("startup failed", "component", "app", "error", err.Error())
		return 1
	}
	if err := a.Run(ctx); err != nil {
		log.Error("stopped with error", "component", "app", "error", err.Error())
		return 1
	}
	return 0
}

// healthcheck asks the local ops listener whether the issuer is ready. The image has no shell or curl, so the
// container health check runs this subcommand: `piko-issuer healthcheck`.
func healthcheck() int {
	addr := os.Getenv("OPS_ADDR")
	if addr == "" {
		addr = ":9090"
	}
	if strings.HasPrefix(addr, ":") {
		addr = "127.0.0.1" + addr
	}
	c := &http.Client{Timeout: 3 * time.Second}
	r, err := c.Get("http://" + addr + "/readyz")
	if err != nil {
		fmt.Fprintln(os.Stderr, "healthcheck:", err)
		return 1
	}
	defer r.Body.Close()
	if r.StatusCode != http.StatusOK {
		fmt.Fprintln(os.Stderr, "healthcheck: not ready:", r.Status)
		return 1
	}
	return 0
}
