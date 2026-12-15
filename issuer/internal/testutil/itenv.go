package testutil

import (
	"context"
	"os"
	"testing"
	"time"

	"github.com/jackc/pgx/v5"
)

// IntEnv holds the settings of the integration environment (compose postgres and openbao).
// `make test-integration` starts the services and exports the variables; without them the tests skip.
type IntEnv struct {
	RuntimeURL    string // role piko_issuer (no DDL)
	MigrateURL    string // role piko_migrate (DDL, used for test setup and cleanup only)
	BaoAddr       string
	TokenFile     string // issuer signing token (policy piko-issuer)
	RotateFile    string // rotation token (policy piko-issuer-rotate)
	RootTokenFile string // test stack only
}

// IntegrationEnv returns the environment or skips the test with a one-line reason.
func IntegrationEnv(t testing.TB) IntEnv {
	t.Helper()
	e := IntEnv{
		RuntimeURL:    os.Getenv("TEST_DB_RUNTIME_URL"),
		MigrateURL:    os.Getenv("TEST_DB_MIGRATE_URL"),
		BaoAddr:       os.Getenv("TEST_OPENBAO_ADDR"),
		TokenFile:     os.Getenv("TEST_OPENBAO_TOKEN_FILE"),
		RotateFile:    os.Getenv("TEST_OPENBAO_ROTATE_TOKEN_FILE"),
		RootTokenFile: os.Getenv("TEST_OPENBAO_ROOT_TOKEN_FILE"),
	}
	if e.RuntimeURL == "" || e.MigrateURL == "" || e.BaoAddr == "" || e.TokenFile == "" {
		t.Skip("SKIPPED: integration environment not set (run `make test-integration`; needs Docker for compose postgres and openbao)")
	}
	return e
}

// Migrate opens a connection with the migration role (test setup only).
func (e IntEnv) Migrate(t testing.TB) *pgx.Conn {
	t.Helper()
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	c, err := pgx.Connect(ctx, e.MigrateURL)
	if err != nil {
		t.Fatalf("migration role connect: %v", err)
	}
	t.Cleanup(func() { _ = c.Close(context.Background()) })
	return c
}

// Clean deletes all rows of the given tables with the migration role (children first: pass them in order).
func (e IntEnv) Clean(t testing.TB, tables ...string) {
	t.Helper()
	c := e.Migrate(t)
	for _, tb := range tables {
		if _, err := c.Exec(context.Background(), "DELETE FROM "+tb); err != nil {
			t.Fatalf("clean %s: %v", tb, err)
		}
	}
}
