package testutil

import (
	"context"
	"fmt"
	"os"
	"path/filepath"
	"runtime"
	"sort"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgconn"

	"github.com/yogzblr/jwks-issuer/issuer/internal/store"
	"github.com/yogzblr/jwks-issuer/issuer/internal/uuidx"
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

// SchemaDB creates an isolated PostgreSQL schema in the integration database, applies the shipped migrations to it
// with the migration role (the same SQL files Flyway applies to the compose database), and returns a store that
// connects with the runtime role (no DDL) and the schema on its search_path. The schema is dropped at cleanup, so
// packages can run in parallel without touching each other's rows.
func (e IntEnv) SchemaDB(t testing.TB) *store.DB {
	t.Helper()
	db, _ := e.SchemaDBURL(t)
	return db
}

// SchemaDBURL is SchemaDB that also returns the runtime connection URL (with the search_path), for tests that start the
// whole application. The schema also gets a flyway_schema_history table with one row per applied file, as Flyway leaves it.
func (e IntEnv) SchemaDBURL(t testing.TB) (*store.DB, string) {
	t.Helper()
	ctx := context.Background()
	name := "t_" + strings.ReplaceAll(uuidx.New4(), "-", "")[:20]
	m := e.Migrate(t)
	exec := func(sql string) {
		t.Helper()
		if _, err := m.Exec(ctx, sql); err != nil {
			t.Fatalf("schema setup: %v\nSQL: %.200s", err, sql)
		}
	}
	rcfg, err := pgconn.ParseConfig(e.RuntimeURL)
	if err != nil {
		t.Fatal(err)
	}
	exec(`CREATE SCHEMA ` + name)
	files, _ := filepath.Glob(filepath.Join(migrationsDir(t), "V*.sql"))
	sort.Slice(files, func(i, j int) bool { return versionOf(files[i]) < versionOf(files[j]) })
	for _, f := range files {
		b, err := os.ReadFile(f)
		if err != nil {
			t.Fatal(err)
		}
		exec(`SET search_path TO ` + name + `; ` + string(b))
	}
	exec(`SET search_path TO ` + name + `; CREATE TABLE flyway_schema_history (installed_rank int PRIMARY KEY, version text, description text, success boolean NOT NULL DEFAULT true)`)
	for i, f := range files {
		exec(fmt.Sprintf(`SET search_path TO %s; INSERT INTO flyway_schema_history VALUES (%d, '%d', '%s', true)`, name, i+1, versionOf(f), filepath.Base(f)))
	}
	exec(`SET search_path TO public`)
	exec(`GRANT USAGE ON SCHEMA ` + name + ` TO ` + rcfg.User)
	exec(`GRANT SELECT, INSERT, UPDATE, DELETE ON ALL TABLES IN SCHEMA ` + name + ` TO ` + rcfg.User)
	exec(`GRANT USAGE, SELECT ON ALL SEQUENCES IN SCHEMA ` + name + ` TO ` + rcfg.User)
	sep := "?"
	if strings.Contains(e.RuntimeURL, "?") {
		sep = "&"
	}
	url := e.RuntimeURL + sep + "search_path=" + name
	db, err := store.Open(ctx, url, "")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		db.Close()
		c, err := pgx.Connect(context.Background(), e.MigrateURL)
		if err == nil {
			_, _ = c.Exec(context.Background(), `DROP SCHEMA `+name+` CASCADE`)
			_ = c.Close(context.Background())
		}
	})
	return db, url
}

func migrationsDir(t testing.TB) string {
	t.Helper()
	_, file, _, _ := runtime.Caller(0)
	return filepath.Join(filepath.Dir(file), "..", "..", "migrations")
}

func versionOf(p string) int {
	var v int
	_, _ = fmt.Sscanf(filepath.Base(p), "V%d__", &v)
	return v
}

// SyncBuffer is a concurrency-safe log sink for tests.
type SyncBuffer struct {
	mu sync.Mutex
	b  strings.Builder
}

// Write implements io.Writer.
func (s *SyncBuffer) Write(p []byte) (int, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.b.Write(p)
}

// String returns what was written so far.
func (s *SyncBuffer) String() string { s.mu.Lock(); defer s.mu.Unlock(); return s.b.String() }
