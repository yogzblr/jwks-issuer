package store

import (
	"context"
	"time"
)

const keyCols = `id, kind, COALESCE(tenant_id,''), COALESCE(agent_id,''), cluster, endpoints, max_uses, used_count, source_cidrs, status,
	expires_at, used_at, created_by, created_at, token_hash`

func scanKey(row interface{ Scan(...any) error }) (EnrollKey, error) {
	var k EnrollKey
	err := row.Scan(&k.ID, &k.Kind, &k.TenantID, &k.AgentID, &k.Cluster, &k.Endpoints, &k.MaxUses, &k.UsedCount, &k.SourceCIDRs, &k.Status,
		&k.ExpiresAt, &k.UsedAt, &k.CreatedBy, &k.CreatedAt, &k.Hash)
	return k, classify(err)
}

// InsertEnrollKey stores a new key (only the hash). A single key has max_uses = 1.
func InsertEnrollKey(ctx context.Context, q Querier, k EnrollKey, now time.Time) (EnrollKey, error) {
	var agent *string
	if k.AgentID != "" {
		agent = &k.AgentID
	}
	return scanKey(q.QueryRow(ctx, `INSERT INTO enrollment_tokens (id, token_hash, kind, tenant_id, agent_id, cluster, endpoints, max_uses, used_count,
		source_cidrs, status, expires_at, created_by, created_at) VALUES ($1,$2,$3,$4,$5,$6,$7,$8,0,$9,'active',$10,$11,$12) RETURNING `+keyCols,
		k.ID, k.Hash, k.Kind, k.TenantID, agent, k.Cluster, nz(k.Endpoints), k.MaxUses, nz(k.SourceCIDRs), k.ExpiresAt, k.CreatedBy, now))
}

// GetEnrollKey reads key metadata.
func GetEnrollKey(ctx context.Context, q Querier, id string) (EnrollKey, error) {
	return scanKey(q.QueryRow(ctx, `SELECT `+keyCols+` FROM enrollment_tokens WHERE id=$1`, id))
}

// FindEnrollKeyByHash finds a key by the hash of the presented secret. lock takes a row lock (FOR UPDATE),
// which serialises concurrent redemptions of the same key.
func FindEnrollKeyByHash(ctx context.Context, q Querier, hash []byte, lock bool) (EnrollKey, error) {
	sql := `SELECT ` + keyCols + ` FROM enrollment_tokens WHERE token_hash=$1`
	if lock {
		sql += ` FOR UPDATE`
	}
	return scanKey(q.QueryRow(ctx, sql, hash))
}

// ListEnrollKeys lists key metadata, optionally filtered by tenant and status.
func ListEnrollKeys(ctx context.Context, q Querier, tenantID, status string) ([]EnrollKey, error) {
	rows, err := q.Query(ctx, `SELECT `+keyCols+` FROM enrollment_tokens WHERE ($1='' OR tenant_id=$1) AND ($2='' OR status=$2) ORDER BY created_at, id`, tenantID, status)
	if err != nil {
		return nil, classify(err)
	}
	defer rows.Close()
	out := []EnrollKey{}
	for rows.Next() {
		k, err := scanKey(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, k)
	}
	return out, classify(rows.Err())
}

// RevokeEnrollKey revokes a key that is still active. It returns the key; revoking a used or already revoked key
// is a no-op that returns the stored state.
func RevokeEnrollKey(ctx context.Context, q Querier, id string) (EnrollKey, error) {
	k, err := scanKey(q.QueryRow(ctx, `UPDATE enrollment_tokens SET status='revoked' WHERE id=$1 AND status='active' RETURNING `+keyCols, id))
	if err == ErrNotFound {
		return GetEnrollKey(ctx, q, id)
	}
	return k, err
}

// UseKey counts one use of a key in a single atomic UPDATE. It succeeds only for an active, unexpired key with
// used_count < max_uses, so with any number of concurrent callers exactly max_uses succeed (a single key: one).
// A key that reaches max_uses becomes status 'used'. now is the issuer clock, so expiry is exact.
func UseKey(ctx context.Context, q Querier, id string, now time.Time) (used, max int, err error) {
	err = q.QueryRow(ctx, `UPDATE enrollment_tokens SET used_count=used_count+1, used_at=COALESCE(used_at,$2),
		status=CASE WHEN used_count+1 >= max_uses THEN 'used' ELSE status END
		WHERE id=$1 AND status='active' AND expires_at > $2 AND used_count < max_uses RETURNING used_count, max_uses`, id, now).Scan(&used, &max)
	if err != nil {
		if e := classify(err); e == ErrNotFound {
			return 0, 0, ErrKeyUnusable
		} else {
			return 0, 0, e
		}
	}
	return used, max, nil
}
