package store

import (
	"context"
	"time"
)

const endpointCols = `id, tenant_id, cluster, status, shared, created_at, updated_at`

func scanEndpoint(row interface{ Scan(...any) error }) (Endpoint, error) {
	var e Endpoint
	err := row.Scan(&e.ID, &e.TenantID, &e.Cluster, &e.Status, &e.Shared, &e.CreatedAt, &e.UpdatedAt)
	return e, classify(err)
}

// InsertEndpoint creates an endpoint.
func InsertEndpoint(ctx context.Context, q Querier, e Endpoint, now time.Time) (Endpoint, error) {
	return scanEndpoint(q.QueryRow(ctx, `INSERT INTO endpoints (id, tenant_id, cluster, status, shared, created_at, updated_at)
		VALUES ($1,$2,$3,'active',$4,$5,$5) RETURNING `+endpointCols, e.ID, e.TenantID, e.Cluster, e.Shared, now))
}

// GetEndpoint reads one endpoint.
func GetEndpoint(ctx context.Context, q Querier, id string) (Endpoint, error) {
	return scanEndpoint(q.QueryRow(ctx, `SELECT `+endpointCols+` FROM endpoints WHERE id=$1`, id))
}

// ListEndpoints lists endpoints, optionally of one tenant.
func ListEndpoints(ctx context.Context, q Querier, tenantID string) ([]Endpoint, error) {
	rows, err := q.Query(ctx, `SELECT `+endpointCols+` FROM endpoints WHERE ($1='' OR tenant_id=$1) ORDER BY id`, tenantID)
	if err != nil {
		return nil, classify(err)
	}
	defer rows.Close()
	out := []Endpoint{}
	for rows.Next() {
		e, err := scanEndpoint(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, e)
	}
	return out, classify(rows.Err())
}

// EndpointPatch holds optional changes.
type EndpointPatch struct {
	Status *string
	Shared *bool
}

// UpdateEndpoint applies a patch.
func UpdateEndpoint(ctx context.Context, q Querier, id string, p EndpointPatch, now time.Time) (Endpoint, error) {
	return scanEndpoint(q.QueryRow(ctx, `UPDATE endpoints SET status=COALESCE($2,status), shared=COALESCE($3,shared), updated_at=$4
		WHERE id=$1 RETURNING `+endpointCols, id, p.Status, p.Shared, now))
}
