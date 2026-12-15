package store

import (
	"context"
	"fmt"
	"time"

	"github.com/jackc/pgx/v5"

	"github.com/yogzblr/jwks-issuer/issuer/internal/keyring"
)

// keyLockID is the advisory lock that serialises key-state changes across replicas.
const keyLockID int64 = 7364920017

// ListKeys implements keyring.Store.
func (d *DB) ListKeys(ctx context.Context) ([]keyring.Row, error) { return listKeys(ctx, d.Pool) }

func listKeys(ctx context.Context, q Querier) ([]keyring.Row, error) {
	rows, err := q.Query(ctx, `SELECT kid, version, state, public_key_pem, created_at, published_at, activated_at, retired_at
		FROM key_state ORDER BY version`)
	if err != nil {
		return nil, classify(err)
	}
	defer rows.Close()
	var out []keyring.Row
	for rows.Next() {
		var r keyring.Row
		var st string
		if err := rows.Scan(&r.Kid, &r.Version, &st, &r.PublicPEM, &r.CreatedAt, &r.PublishedAt, &r.ActivatedAt, &r.RetiredAt); err != nil {
			return nil, classify(err)
		}
		r.State = keyring.State(st)
		out = append(out, r)
	}
	return out, classify(rows.Err())
}

// Transact implements keyring.Store: one transaction holding the key advisory lock, so all replicas take
// turns reading the rows, creating Transit versions and writing the state.
func (d *DB) Transact(ctx context.Context, fn func(keyring.Tx) error) error {
	return d.InTx(ctx, func(tx pgx.Tx) error {
		if _, err := tx.Exec(ctx, `SELECT pg_advisory_xact_lock($1)`, keyLockID); err != nil {
			return classify(err)
		}
		return fn(pgKeyTx{tx})
	})
}

type pgKeyTx struct{ tx pgx.Tx }

func (t pgKeyTx) ListKeys(ctx context.Context) ([]keyring.Row, error) { return listKeys(ctx, t.tx) }

func (t pgKeyTx) InsertKey(ctx context.Context, r keyring.Row) error {
	_, err := t.tx.Exec(ctx, `INSERT INTO key_state (kid, version, state, public_key_pem, created_at, published_at, activated_at, retired_at)
		VALUES ($1,$2,$3,$4,$5,$6,$7,$8) ON CONFLICT (kid) DO NOTHING`,
		r.Kid, r.Version, string(r.State), r.PublicPEM, r.CreatedAt, r.PublishedAt, r.ActivatedAt, r.RetiredAt)
	if err != nil {
		return fmt.Errorf("insert key_state %s: %w", r.Kid, classify(err))
	}
	return nil
}

func (t pgKeyTx) SetState(ctx context.Context, kid string, from, to keyring.State, now time.Time) error {
	tag, err := t.tx.Exec(ctx, `UPDATE key_state SET state=$3,
		activated_at = CASE WHEN $3='active' THEN $4 ELSE activated_at END,
		retired_at = CASE WHEN $3='retired' THEN $4 ELSE retired_at END
		WHERE kid=$1 AND state=$2`, kid, string(from), string(to), now)
	if err != nil {
		return classify(err)
	}
	if tag.RowsAffected() == 0 {
		return fmt.Errorf("key %s is not in state %s", kid, from)
	}
	return nil
}

func (t pgKeyTx) Audit(ctx context.Context, action, actor string, details map[string]any, now time.Time) error {
	return InsertAudit(ctx, t.tx, AuditRow{At: now, Actor: actor, Action: action, Result: "ok", Details: details})
}

var _ keyring.Store = (*DB)(nil)
