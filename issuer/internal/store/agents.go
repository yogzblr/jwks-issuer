package store

import (
	"context"
	"fmt"
	"time"
)

const agentSelect = `SELECT a.id, a.tenant_id, a.status, a.agent_kind, a.credential_hash IS NOT NULL, a.prev_valid_until, a.created_at, a.updated_at,
	COALESCE(c.issuer_id,''), COALESCE(c.serial,'') FROM agents a LEFT JOIN agent_certs c ON c.agent_id = a.id`

func scanAgent(row interface{ Scan(...any) error }) (Agent, error) {
	var a Agent
	err := row.Scan(&a.ID, &a.TenantID, &a.Status, &a.AgentKind, &a.HasCredential, &a.PrevValidUntil, &a.CreatedAt, &a.UpdatedAt, &a.CertIssuerID, &a.CertSerial)
	a.Endpoints = []string{}
	return a, classify(err)
}

func loadEndpoints(ctx context.Context, q Querier, a *Agent) error {
	rows, err := q.Query(ctx, `SELECT endpoint_id FROM agent_endpoints WHERE agent_id=$1 ORDER BY endpoint_id`, a.ID)
	if err != nil {
		return classify(err)
	}
	defer rows.Close()
	for rows.Next() {
		var e string
		if err := rows.Scan(&e); err != nil {
			return classify(err)
		}
		a.Endpoints = append(a.Endpoints, e)
	}
	return classify(rows.Err())
}

// GetAgent reads an agent with its endpoints and certificate binding. lock takes a row lock on the agent.
func GetAgent(ctx context.Context, q Querier, id string, lock bool) (Agent, error) {
	sql := agentSelect + ` WHERE a.id=$1`
	if lock {
		sql += ` FOR UPDATE OF a`
	}
	a, err := scanAgent(q.QueryRow(ctx, sql, id))
	if err != nil {
		return a, err
	}
	return a, loadEndpoints(ctx, q, &a)
}

// ListAgents lists agents, optionally of one tenant.
func ListAgents(ctx context.Context, q Querier, tenantID string) ([]Agent, error) {
	rows, err := q.Query(ctx, agentSelect+` WHERE ($1='' OR a.tenant_id=$1) ORDER BY a.id`, tenantID)
	if err != nil {
		return nil, classify(err)
	}
	var out []Agent
	for rows.Next() {
		a, err := scanAgent(rows)
		if err != nil {
			rows.Close()
			return nil, err
		}
		out = append(out, a)
	}
	rows.Close()
	if err := rows.Err(); err != nil {
		return nil, classify(err)
	}
	for i := range out {
		if err := loadEndpoints(ctx, q, &out[i]); err != nil {
			return nil, err
		}
	}
	if out == nil {
		out = []Agent{}
	}
	return out, nil
}

// InsertAgent creates an agent with its credential hash (enrollment, session 3).
func InsertAgent(ctx context.Context, q Querier, a Agent, credHash []byte, now time.Time) error {
	_, err := q.Exec(ctx, `INSERT INTO agents (id, tenant_id, status, agent_kind, credential_hash, created_at, updated_at)
		VALUES ($1,$2,'active',$3,$4,$5,$5)`, a.ID, a.TenantID, a.AgentKind, credHash, now)
	return classify(err)
}

// BindCert records the certificate an agent enrolled with. A second agent for the same certificate or
// fingerprint is a conflict.
func BindCert(ctx context.Context, q Querier, agentID, issuerID, serial string, fingerprint []byte, now time.Time) error {
	_, err := q.Exec(ctx, `INSERT INTO agent_certs (agent_id, fingerprint, issuer_id, serial, created_at) VALUES ($1,$2,$3,$4,$5)`,
		agentID, fingerprint, issuerID, serial, now)
	return classify(err)
}

// SetAgentStatus changes active or disabled.
func SetAgentStatus(ctx context.Context, q Querier, id, status string, now time.Time) error {
	tag, err := q.Exec(ctx, `UPDATE agents SET status=$2, updated_at=$3 WHERE id=$1`, id, status, now)
	if err != nil {
		return classify(err)
	}
	if tag.RowsAffected() == 0 {
		return ErrNotFound
	}
	return nil
}

// EndpointProblem says why an endpoint cannot be assigned.
type EndpointProblem struct{ Endpoint, Reason string } // Reason: unknown | tenant_mismatch | revoked | conflict

func (e *EndpointProblem) Error() string {
	return fmt.Sprintf("endpoint %q cannot be assigned: %s", e.Endpoint, e.Reason)
}

// SetAgentEndpoints replaces the agent's assigned endpoints. Every endpoint must exist, belong to the agent's
// tenant and be active, and must not be assigned to another agent unless it is shared. The endpoint rows are
// locked first so two concurrent assignments of one endpoint cannot both succeed.
func SetAgentEndpoints(ctx context.Context, q Querier, agentID, tenantID string, endpoints []string, now time.Time) error {
	if len(endpoints) > 0 {
		rows, err := q.Query(ctx, `SELECT id, tenant_id, status, shared FROM endpoints WHERE id = ANY($1) ORDER BY id FOR UPDATE`, endpoints)
		if err != nil {
			return classify(err)
		}
		info := map[string]struct {
			tenant, status string
			shared         bool
		}{}
		for rows.Next() {
			var id string
			var v struct {
				tenant, status string
				shared         bool
			}
			if err := rows.Scan(&id, &v.tenant, &v.status, &v.shared); err != nil {
				rows.Close()
				return classify(err)
			}
			info[id] = v
		}
		rows.Close()
		if err := rows.Err(); err != nil {
			return classify(err)
		}
		for _, e := range endpoints {
			v, ok := info[e]
			switch {
			case !ok:
				return &EndpointProblem{e, "unknown"}
			case v.tenant != tenantID:
				return &EndpointProblem{e, "tenant_mismatch"}
			case v.status != "active":
				return &EndpointProblem{e, "revoked"}
			case !v.shared:
				var other string
				err := q.QueryRow(ctx, `SELECT agent_id FROM agent_endpoints WHERE endpoint_id=$1 AND agent_id<>$2 LIMIT 1`, e, agentID).Scan(&other)
				if err == nil {
					return &EndpointProblem{e, "conflict"}
				}
				if c := classify(err); c != ErrNotFound {
					return c
				}
			}
		}
	}
	if _, err := q.Exec(ctx, `DELETE FROM agent_endpoints WHERE agent_id=$1`, agentID); err != nil {
		return classify(err)
	}
	for _, e := range endpoints {
		if _, err := q.Exec(ctx, `INSERT INTO agent_endpoints (agent_id, endpoint_id, created_at) VALUES ($1,$2,$3) ON CONFLICT DO NOTHING`, agentID, e, now); err != nil {
			return classify(err)
		}
	}
	_, err := q.Exec(ctx, `UPDATE agents SET updated_at=$2 WHERE id=$1`, agentID, now)
	return classify(err)
}

// RotateCredential installs a new credential hash; the previous one stays valid until graceUntil.
func RotateCredential(ctx context.Context, q Querier, id string, newHash []byte, graceUntil, now time.Time) error {
	tag, err := q.Exec(ctx, `UPDATE agents SET prev_credential_hash=credential_hash, prev_valid_until=$3, credential_hash=$2, updated_at=$4
		WHERE id=$1 AND credential_hash IS NOT NULL`, id, newHash, graceUntil, now)
	if err != nil {
		return classify(err)
	}
	if tag.RowsAffected() == 0 {
		var one int
		if err := q.QueryRow(ctx, `SELECT 1 FROM agents WHERE id=$1`, id).Scan(&one); err != nil {
			return classify(err)
		}
		return ErrNoCredential
	}
	return nil
}

// ResetAgent removes the agent, its credential, its certificate binding and its endpoint assignments, so the same
// certificate and UUID can enroll again. Audit rows stay. It returns the removed agent for the audit record.
func ResetAgent(ctx context.Context, q Querier, id string) (Agent, error) {
	a, err := GetAgent(ctx, q, id, true)
	if err != nil {
		return a, err
	}
	for _, sql := range []string{`DELETE FROM agent_endpoints WHERE agent_id=$1`, `DELETE FROM agent_certs WHERE agent_id=$1`, `DELETE FROM agents WHERE id=$1`} {
		if _, err := q.Exec(ctx, sql, id); err != nil {
			return a, classify(err)
		}
	}
	return a, nil
}

// AgentCredential is what the edge needs to verify a credential.
type AgentCredential struct {
	ID, TenantID, Status string
	Hash, PrevHash       []byte
	PrevValidUntil       *time.Time
}

// AgentCredentialByHash finds the agent whose current credential hash, or unexpired previous hash, equals h.
func AgentCredentialByHash(ctx context.Context, q Querier, h []byte, now time.Time) (AgentCredential, bool, error) {
	var c AgentCredential
	err := q.QueryRow(ctx, `SELECT id, tenant_id, status, credential_hash, prev_credential_hash, prev_valid_until FROM agents
		WHERE credential_hash=$1 OR (prev_credential_hash=$1 AND prev_valid_until > $2) LIMIT 1`, h, now).
		Scan(&c.ID, &c.TenantID, &c.Status, &c.Hash, &c.PrevHash, &c.PrevValidUntil)
	if err != nil {
		if e := classify(err); e == ErrNotFound {
			return c, false, nil
		} else {
			return c, false, e
		}
	}
	return c, true, nil
}

// AgentCertFingerprints returns the fingerprints bound to an agent.
func AgentCertFingerprints(ctx context.Context, q Querier, agentID string) ([][]byte, error) {
	rows, err := q.Query(ctx, `SELECT fingerprint FROM agent_certs WHERE agent_id=$1`, agentID)
	if err != nil {
		return nil, classify(err)
	}
	defer rows.Close()
	var out [][]byte
	for rows.Next() {
		var f []byte
		if err := rows.Scan(&f); err != nil {
			return nil, classify(err)
		}
		out = append(out, f)
	}
	return out, classify(rows.Err())
}
