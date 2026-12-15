// Package store holds PostgreSQL access. The service connects with the runtime role (no DDL) and never migrates;
// Flyway runs as a separate step with the migration role.
package store

import (
	"context"
	"errors"
	"fmt"
	"os"
	"strconv"
	"strings"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"

	"github.com/yogzblr/jwks-issuer/issuer/internal/obs"
)

// Schema window compiled into the binary: the service requires the latest applied Flyway version
// to be within [MinSchema, MaxSchema]. Raise MaxSchema when a release needs a newer migration.
const (
	MinSchema = 2
	MaxSchema = 2
)

// DB wraps the connection pool.
type DB struct {
	Pool *pgxpool.Pool
}

// Open creates the pool. When passwordFile is set the password is re-read from it for every new
// connection (BeforeConnect), so a rotated password applies without a restart.
func Open(ctx context.Context, url, passwordFile string) (*DB, error) {
	cfg, err := pgxpool.ParseConfig(url)
	if err != nil {
		return nil, fmt.Errorf("database url: %w", redactURLError(err))
	}
	if passwordFile != "" {
		cfg.BeforeConnect = func(_ context.Context, cc *pgx.ConnConfig) error {
			b, err := os.ReadFile(passwordFile)
			if err != nil {
				return fmt.Errorf("database password file: %w", errors.Unwrap(err))
			}
			cc.Password = strings.TrimSpace(string(b))
			return nil
		}
	}
	cfg.MaxConns = 20
	cfg.MinConns = 0
	cfg.MaxConnLifetime = 30 * time.Minute
	cfg.MaxConnIdleTime = 5 * time.Minute
	cfg.HealthCheckPeriod = 30 * time.Second
	cfg.ConnConfig.ConnectTimeout = 5 * time.Second
	p, err := pgxpool.NewWithConfig(ctx, cfg)
	if err != nil {
		return nil, fmt.Errorf("database pool: %w", redactURLError(err))
	}
	return &DB{Pool: p}, nil
}

// redactURLError keeps parse errors from echoing a URL that may carry a password.
func redactURLError(err error) error {
	if err == nil {
		return nil
	}
	return errors.New("invalid or unusable connection settings")
}

// Close closes the pool.
func (d *DB) Close() { d.Pool.Close() }

// Ping checks that the database answers.
func (d *DB) Ping(ctx context.Context) error {
	ctx, cancel := context.WithTimeout(ctx, 2*time.Second)
	defer cancel()
	return d.Pool.Ping(ctx)
}

// PoolStat returns pool statistics for metrics.
func (d *DB) PoolStat() obs.PoolStat {
	s := d.Pool.Stat()
	return obs.PoolStat{Acquired: s.AcquiredConns(), Idle: s.IdleConns(), Total: s.TotalConns(), Max: s.MaxConns()}
}

// SchemaVersion returns the latest successfully applied Flyway version (0 if none).
func (d *DB) SchemaVersion(ctx context.Context) (int, error) {
	ctx, cancel := context.WithTimeout(ctx, 3*time.Second)
	defer cancel()
	rows, err := d.Pool.Query(ctx, `SELECT version FROM flyway_schema_history WHERE success AND version IS NOT NULL`)
	if err != nil {
		return 0, fmt.Errorf("read flyway_schema_history: %w", err)
	}
	defer rows.Close()
	latest := 0
	for rows.Next() {
		var v string
		if err := rows.Scan(&v); err != nil {
			return 0, err
		}
		major, _, _ := strings.Cut(v, ".")
		n, err := strconv.Atoi(major)
		if err != nil {
			return 0, fmt.Errorf("flyway version %q is not numeric", v)
		}
		if n > latest {
			latest = n
		}
	}
	return latest, rows.Err()
}

// CheckSchema returns nil if the applied version is inside [min, max].
func CheckSchema(version, min, max int) error {
	if version < min {
		return fmt.Errorf("schema version %d is older than the minimum %d (run Flyway)", version, min)
	}
	if version > max {
		return fmt.Errorf("schema version %d is newer than this release supports (%d)", version, max)
	}
	return nil
}

// WaitSchema polls until the schema is inside the window or wait elapses. It never migrates.
// onProgress (may be nil) is called with the last problem on each failed poll.
func (d *DB) WaitSchema(ctx context.Context, min, max int, wait time.Duration, onProgress func(error)) (int, error) {
	deadline := time.Now().Add(wait)
	for {
		v, err := d.SchemaVersion(ctx)
		if err == nil {
			err = CheckSchema(v, min, max)
		}
		if err == nil {
			return v, nil
		}
		if onProgress != nil {
			onProgress(err)
		}
		if time.Now().After(deadline) {
			return v, fmt.Errorf("schema not ready after %s: %w", wait, err)
		}
		select {
		case <-ctx.Done():
			return v, ctx.Err()
		case <-time.After(2 * time.Second):
		}
	}
}
