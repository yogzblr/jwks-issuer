package store

import (
	"context"
	"encoding/json"
	"time"
)

// InsertAudit writes an audit row. Callers inside a change run it in the same transaction, so a failed audit
// write rolls the change back (fail closed). Details must not hold secrets.
func InsertAudit(ctx context.Context, q Querier, a AuditRow) error {
	d := a.Details
	if d == nil {
		d = map[string]any{}
	}
	b, err := json.Marshal(d)
	if err != nil {
		return err
	}
	if a.At.IsZero() {
		a.At = time.Now().UTC()
	}
	_, err = q.Exec(ctx, `INSERT INTO audit (at, request_id, actor, action, result, reason_code, tenant_id, agent_id, source_ip, details)
		VALUES ($1,$2,$3,$4,$5,$6,$7,$8,$9,$10)`, a.At, a.RequestID, a.Actor, a.Action, a.Result, a.ReasonCode, a.TenantID, a.AgentID, a.SourceIP, b)
	return classify(err)
}

// ListAudit returns rows at or after since, oldest first.
func ListAudit(ctx context.Context, q Querier, since time.Time, limit int) ([]AuditRow, error) {
	rows, err := q.Query(ctx, `SELECT id, at, request_id, actor, action, result, reason_code, tenant_id, agent_id, source_ip, details
		FROM audit WHERE at >= $1 ORDER BY id LIMIT $2`, since, limit)
	if err != nil {
		return nil, classify(err)
	}
	defer rows.Close()
	out := []AuditRow{}
	for rows.Next() {
		var a AuditRow
		var d []byte
		if err := rows.Scan(&a.ID, &a.At, &a.RequestID, &a.Actor, &a.Action, &a.Result, &a.ReasonCode, &a.TenantID, &a.AgentID, &a.SourceIP, &d); err != nil {
			return nil, classify(err)
		}
		_ = json.Unmarshal(d, &a.Details)
		out = append(out, a)
	}
	return out, classify(rows.Err())
}

// InsertEvent writes an event (asynchronous, at-most-once; callers must never wait for it).
func InsertEvent(ctx context.Context, q Querier, typ string, payload map[string]any, at time.Time) error {
	b, err := json.Marshal(payload)
	if err != nil {
		return err
	}
	_, err = q.Exec(ctx, `INSERT INTO events (at, type, payload) VALUES ($1,$2,$3)`, at, typ, b)
	return classify(err)
}
