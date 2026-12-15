package store

import (
	"context"
	"errors"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgconn"
)

// Querier is satisfied by the pool and by a transaction.
type Querier interface {
	Exec(ctx context.Context, sql string, args ...any) (pgconn.CommandTag, error)
	Query(ctx context.Context, sql string, args ...any) (pgx.Rows, error)
	QueryRow(ctx context.Context, sql string, args ...any) pgx.Row
}

// Errors returned by the store functions.
var (
	ErrNotFound     = errors.New("store: not found")
	ErrConflict     = errors.New("store: already exists or conflicts")
	ErrInvalid      = errors.New("store: invalid reference or value")
	ErrKeyUnusable  = errors.New("store: enrollment key is not usable")
	ErrNoCredential = errors.New("store: agent has no credential")
	ErrUnavailable  = errors.New("store: database unavailable")
)

// InTx runs fn in one transaction (read committed). A returned error rolls back; the same error is returned.
func (d *DB) InTx(ctx context.Context, fn func(tx pgx.Tx) error) error {
	tx, err := d.Pool.BeginTx(ctx, pgx.TxOptions{})
	if err != nil {
		return classify(err)
	}
	if err := fn(tx); err != nil {
		_ = tx.Rollback(context.WithoutCancel(ctx))
		return err
	}
	if err := tx.Commit(ctx); err != nil {
		return classify(err)
	}
	return nil
}

// classify maps database errors to the package errors; anything else passes through unchanged
// (connection problems are wrapped as ErrUnavailable).
func classify(err error) error {
	if err == nil {
		return nil
	}
	if errors.Is(err, pgx.ErrNoRows) {
		return ErrNotFound
	}
	var pe *pgconn.PgError
	if errors.As(err, &pe) {
		switch pe.Code {
		case "23505":
			return ErrConflict
		case "23503", "23514", "22P02", "22001", "22007", "22008", "22021":
			return ErrInvalid
		}
		if len(pe.Code) >= 2 && (pe.Code[:2] == "08" || pe.Code[:2] == "53" || pe.Code[:2] == "57") {
			return errors.Join(ErrUnavailable, err)
		}
		return err
	}
	var ce *pgconn.ConnectError
	if errors.As(err, &ce) {
		return errors.Join(ErrUnavailable, err)
	}
	if errors.Is(err, context.DeadlineExceeded) || errors.Is(err, context.Canceled) {
		return errors.Join(ErrUnavailable, err)
	}
	return err
}

// Unavailable reports whether err means the database could not be reached or answered in time.
func Unavailable(err error) bool { return errors.Is(err, ErrUnavailable) }

func nz(s []string) []string {
	if s == nil {
		return []string{}
	}
	return s
}
