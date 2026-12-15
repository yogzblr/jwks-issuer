// Command piko-issuer is the Piko JWT issuer: per-agent ES256 tokens signed through OpenBao Transit.
package main

import (
	"context"
	"fmt"
	"os"
	"os/signal"
	"syscall"

	"github.com/yogzblr/jwks-issuer/issuer/internal/app"
	"github.com/yogzblr/jwks-issuer/issuer/internal/config"
	"github.com/yogzblr/jwks-issuer/issuer/internal/obs"
)

func main() { os.Exit(run()) }

func run() int {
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
