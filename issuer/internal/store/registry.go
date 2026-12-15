package store

import (
	"context"
	"time"
)

const certCols = `issuer_id, serial, tenant_id, agent_kind, endpoints, status, not_after, created_by, created_at, updated_at`

func scanCert(row interface{ Scan(...any) error }) (ClientCert, error) {
	var c ClientCert
	err := row.Scan(&c.IssuerID, &c.Serial, &c.TenantID, &c.AgentKind, &c.Endpoints, &c.Status, &c.NotAfter, &c.CreatedBy, &c.CreatedAt, &c.UpdatedAt)
	return c, classify(err)
}

// InsertClientCert adds a registry row.
func InsertClientCert(ctx context.Context, q Querier, c ClientCert, now time.Time) (ClientCert, error) {
	return scanCert(q.QueryRow(ctx, `INSERT INTO client_certs (issuer_id, serial, tenant_id, agent_kind, endpoints, status, not_after, created_by, created_at, updated_at)
		VALUES ($1,$2,$3,$4,$5,'active',$6,$7,$8,$8) RETURNING `+certCols, c.IssuerID, c.Serial, c.TenantID, c.AgentKind, c.Endpoints, c.NotAfter, c.CreatedBy, now))
}

// GetClientCert reads a registry row. It is called at enrollment and by the registry routes, never at token refresh.
func GetClientCert(ctx context.Context, q Querier, issuerID, serial string, lock bool) (ClientCert, error) {
	RegistryReads.Add(1)
	sql := `SELECT ` + certCols + ` FROM client_certs WHERE issuer_id=$1 AND serial=$2`
	if lock {
		sql += ` FOR UPDATE`
	}
	return scanCert(q.QueryRow(ctx, sql, issuerID, serial))
}

// ClientCertPatch holds optional changes. EndpointsSet distinguishes "not given" from "set to null".
type ClientCertPatch struct {
	Status       *string
	TenantID     *string
	AgentKind    *string
	NotAfter     *time.Time
	EndpointsSet bool
	Endpoints    []string // nil with EndpointsSet: the tenant default policy
}

// UpdateClientCert applies a patch to a row.
func UpdateClientCert(ctx context.Context, q Querier, issuerID, serial string, p ClientCertPatch, now time.Time) (ClientCert, error) {
	return scanCert(q.QueryRow(ctx, `UPDATE client_certs SET status=COALESCE($3,status), tenant_id=COALESCE($4,tenant_id),
		agent_kind=COALESCE($5,agent_kind), not_after=COALESCE($6,not_after), endpoints=CASE WHEN $7 THEN $8::text[] ELSE endpoints END, updated_at=$9
		WHERE issuer_id=$1 AND serial=$2 RETURNING `+certCols, issuerID, serial, p.Status, p.TenantID, p.AgentKind, p.NotAfter, p.EndpointsSet, p.Endpoints, now))
}

// DisableAgentBoundToCert disables the agent bound to a certificate (the cascade of a registry change).
// It returns the agent id and whether an agent existed; the agent's credential stays, so the next token call
// is answered 403 (disabled) rather than 401.
func DisableAgentBoundToCert(ctx context.Context, q Querier, issuerID, serial string, now time.Time) (agentID string, found bool, err error) {
	err = q.QueryRow(ctx, `UPDATE agents SET status='disabled', updated_at=$3 WHERE id=(SELECT agent_id FROM agent_certs WHERE issuer_id=$1 AND serial=$2) RETURNING id`,
		issuerID, serial, now).Scan(&agentID)
	if err != nil {
		if e := classify(err); e == ErrNotFound {
			return "", false, nil
		} else {
			return "", false, e
		}
	}
	return agentID, true, nil
}
