package store

import (
	"context"
	"fmt"

	"github.com/yogzblr/jwks-issuer/issuer/internal/keyring"
)

// ListKeys implements keyring.Store.
func (d *DB) ListKeys(ctx context.Context) ([]keyring.Row, error) {
	rows, err := d.Pool.Query(ctx, `SELECT kid, version, state, public_key_pem, created_at, published_at, activated_at, retired_at
		FROM key_state ORDER BY version`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []keyring.Row
	for rows.Next() {
		var r keyring.Row
		var st string
		if err := rows.Scan(&r.Kid, &r.Version, &st, &r.PublicPEM, &r.CreatedAt, &r.PublishedAt, &r.ActivatedAt, &r.RetiredAt); err != nil {
			return nil, err
		}
		r.State = keyring.State(st)
		out = append(out, r)
	}
	return out, rows.Err()
}

// InsertKey implements keyring.Store: an existing kid is left untouched.
func (d *DB) InsertKey(ctx context.Context, r keyring.Row) error {
	_, err := d.Pool.Exec(ctx, `INSERT INTO key_state (kid, version, state, public_key_pem, created_at, published_at, activated_at, retired_at)
		VALUES ($1,$2,$3,$4,$5,$6,$7,$8) ON CONFLICT (kid) DO NOTHING`,
		r.Kid, r.Version, string(r.State), r.PublicPEM, r.CreatedAt, r.PublishedAt, r.ActivatedAt, r.RetiredAt)
	if err != nil {
		return fmt.Errorf("insert key_state %s: %w", r.Kid, err)
	}
	return nil
}

var _ keyring.Store = (*DB)(nil)
