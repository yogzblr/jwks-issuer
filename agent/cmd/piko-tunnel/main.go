// Command piko-tunnel connects one local HTTP service to a Piko server through a reverse tunnel,
// authenticating with a short-lived JWT that it renews by itself.
package main

import (
	"context"
	"os"
	"os/signal"
	"syscall"

	"github.com/yogzblr/jwks-issuer/agent/internal/app"
)

func main() {
	ctx, stop := signal.NotifyContext(context.Background(), syscall.SIGINT, syscall.SIGTERM)
	defer stop()
	os.Exit(app.Run(ctx, os.Args[1:], app.OSEnv(), os.Stdout, os.Stderr, nil))
}
