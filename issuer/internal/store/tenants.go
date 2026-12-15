package store

import (
	"context"
	"time"
)

const tenantCols = `id, name, status, default_endpoints, created_at, updated_at`

func scanTenant(row interface{ Scan(...any) error }) (Tenant, error) {
	var t Tenant
	err := row.Scan(&t.ID, &t.Name, &t.Status, &t.DefaultEndpoints, &t.CreatedAt, &t.UpdatedAt)
	return t, classify(err)
}

// InsertTenant creates a tenant.
func InsertTenant(ctx context.Context, q Querier, t Tenant, now time.Time) (Tenant, error) {
	return scanTenant(q.QueryRow(ctx, `INSERT INTO tenants (id, name, status, default_endpoints, created_at, updated_at)
		VALUES ($1,$2,'active',$3,$4,$4) RETURNING `+tenantCols, t.ID, t.Name, nz(t.DefaultEndpoints), now))
}

// GetTenant reads a tenant; lock takes a row lock (inside a transaction).
func GetTenant(ctx context.Context, q Querier, id string, lock bool) (Tenant, error) {
	sql := `SELECT ` + tenantCols + ` FROM tenants WHERE id=$1`
	if lock {
		sql += ` FOR UPDATE`
	}
	return scanTenant(q.QueryRow(ctx, sql, id))
}

// ListTenants lists all tenants ordered by id.
func ListTenants(ctx context.Context, q Querier) ([]Tenant, error) {
	rows, err := q.Query(ctx, `SELECT `+tenantCols+` FROM tenants ORDER BY id`)
	if err != nil {
		return nil, classify(err)
	}
	defer rows.Close()
	out := []Tenant{}
	for rows.Next() {
		t, err := scanTenant(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, t)
	}
	return out, classify(rows.Err())
}

// TenantPatch holds the optional changes of a tenant.
type TenantPatch struct {
	Status           *string
	Name             *string
	DefaultEndpoints *[]string
}

// UpdateTenant applies a patch.
func UpdateTenant(ctx context.Context, q Querier, id string, p TenantPatch, now time.Time) (Tenant, error) {
	var def []string
	setDef := p.DefaultEndpoints != nil
	if setDef {
		def = nz(*p.DefaultEndpoints)
	}
	return scanTenant(q.QueryRow(ctx, `UPDATE tenants SET status=COALESCE($2,status), name=COALESCE($3,name),
		default_endpoints=CASE WHEN $4 THEN $5::text[] ELSE default_endpoints END, updated_at=$6 WHERE id=$1 RETURNING `+tenantCols,
		id, p.Status, p.Name, setDef, def, now))
}

// RevokeAllCounts says what revoke-all changed.
type RevokeAllCounts struct{ Endpoints, Agents, Keys int64 }

// RevokeAllForTenant revokes the tenant, all its endpoints and enrollment keys, and disables all its agents.
// Registry rows are the certificate pipeline's and are left alone; enrollment of the tenant is blocked by its status.
func RevokeAllForTenant(ctx context.Context, q Querier, id string, now time.Time) (RevokeAllCounts, error) {
	var c RevokeAllCounts
	tag, err := q.Exec(ctx, `UPDATE tenants SET status='revoked', updated_at=$2 WHERE id=$1`, id, now)
	if err != nil {
		return c, classify(err)
	}
	if tag.RowsAffected() == 0 {
		return c, ErrNotFound
	}
	if tag, err = q.Exec(ctx, `UPDATE endpoints SET status='revoked', updated_at=$2 WHERE tenant_id=$1 AND status<>'revoked'`, id, now); err != nil {
		return c, classify(err)
	}
	c.Endpoints = tag.RowsAffected()
	if tag, err = q.Exec(ctx, `UPDATE agents SET status='disabled', updated_at=$2 WHERE tenant_id=$1 AND status<>'disabled'`, id, now); err != nil {
		return c, classify(err)
	}
	c.Agents = tag.RowsAffected()
	if tag, err = q.Exec(ctx, `UPDATE enrollment_tokens SET status='revoked' WHERE tenant_id=$1 AND status='active'`, id); err != nil {
		return c, classify(err)
	}
	c.Keys = tag.RowsAffected()
	return c, nil
}
