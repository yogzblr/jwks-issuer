package store

import (
	"context"
	"sync/atomic"
	"time"
)

// RegistryReads counts reads of the certificate registry (exported as issuer_registry_reads_total). The registry
// is read at enrollment only; a test and scenario E-23 assert the count does not move on /v1/token.
var RegistryReads atomic.Int64

// EndpointRef is an endpoint as the token path needs it.
type EndpointRef struct {
	ID, TenantID, Cluster, Status string
	Shared                        bool
}

// TokenView is everything /v1/token decides on, read without touching the registry.
type TokenView struct {
	AgentID, TenantID, AgentStatus, AgentKind, TenantStatus string
	Assigned                                                []EndpointRef
	Fingerprints                                            [][]byte
}

// LoadTokenView reads an agent with its tenant status, assigned endpoints and bound certificate fingerprints.
func LoadTokenView(ctx context.Context, q Querier, agentID string) (TokenView, error) {
	var v TokenView
	err := q.QueryRow(ctx, `SELECT a.id, a.tenant_id, a.status, a.agent_kind, t.status FROM agents a JOIN tenants t ON t.id = a.tenant_id WHERE a.id=$1`, agentID).
		Scan(&v.AgentID, &v.TenantID, &v.AgentStatus, &v.AgentKind, &v.TenantStatus)
	if err != nil {
		return v, classify(err)
	}
	rows, err := q.Query(ctx, `SELECT e.id, e.tenant_id, e.cluster, e.status, e.shared FROM agent_endpoints ae JOIN endpoints e ON e.id = ae.endpoint_id
		WHERE ae.agent_id=$1 ORDER BY e.id`, agentID)
	if err != nil {
		return v, classify(err)
	}
	for rows.Next() {
		var e EndpointRef
		if err := rows.Scan(&e.ID, &e.TenantID, &e.Cluster, &e.Status, &e.Shared); err != nil {
			rows.Close()
			return v, classify(err)
		}
		v.Assigned = append(v.Assigned, e)
	}
	rows.Close()
	if err := rows.Err(); err != nil {
		return v, classify(err)
	}
	v.Fingerprints, err = AgentCertFingerprints(ctx, q, agentID)
	return v, err
}

// GetEndpointRefs reads endpoints by id (missing ids are absent from the result).
func GetEndpointRefs(ctx context.Context, q Querier, ids []string) (map[string]EndpointRef, error) {
	out := map[string]EndpointRef{}
	if len(ids) == 0 {
		return out, nil
	}
	rows, err := q.Query(ctx, `SELECT id, tenant_id, cluster, status, shared FROM endpoints WHERE id = ANY($1)`, ids)
	if err != nil {
		return nil, classify(err)
	}
	defer rows.Close()
	for rows.Next() {
		var e EndpointRef
		if err := rows.Scan(&e.ID, &e.TenantID, &e.Cluster, &e.Status, &e.Shared); err != nil {
			return nil, classify(err)
		}
		out[e.ID] = e
	}
	return out, classify(rows.Err())
}

// AgentByCert finds the agent bound to a certificate (registry key or fingerprint).
func AgentByCert(ctx context.Context, q Querier, issuerID, serial string, fingerprint []byte) (id, kind string, found bool, err error) {
	err = q.QueryRow(ctx, `SELECT a.id, a.agent_kind FROM agent_certs c JOIN agents a ON a.id = c.agent_id
		WHERE (c.issuer_id=$1 AND c.serial=$2) OR c.fingerprint=$3 LIMIT 1`, issuerID, serial, fingerprint).Scan(&id, &kind)
	if err != nil {
		if e := classify(err); e == ErrNotFound {
			return "", "", false, nil
		} else {
			return "", "", false, e
		}
	}
	return id, kind, true, nil
}

// AgentIDExists reports whether an agent with this id exists (any tenant).
func AgentIDExists(ctx context.Context, q Querier, id string) (bool, error) {
	var one int
	err := q.QueryRow(ctx, `SELECT 1 FROM agents WHERE id=$1`, id).Scan(&one)
	if err != nil {
		if e := classify(err); e == ErrNotFound {
			return false, nil
		} else {
			return false, e
		}
	}
	return true, nil
}

// AuditAt is a convenience for the edge: it writes a denial or event row outside any transaction.
func AuditAt(ctx context.Context, q Querier, a AuditRow, now time.Time) error {
	a.At = now
	return InsertAudit(ctx, q, a)
}
