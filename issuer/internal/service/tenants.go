package service

import (
	"context"
	"net/http"

	"github.com/jackc/pgx/v5"

	"github.com/yogzblr/jwks-issuer/issuer/internal/store"
)

type createTenantReq struct {
	ID               string   `json:"id"`
	Name             string   `json:"name"`
	DefaultEndpoints []string `json:"default_endpoints"`
}

func (s *Server) createTenant(c *call) error {
	var in createTenantReq
	if err := c.decode(&in); err != nil {
		return err
	}
	if e := validTenantID(in.ID); e != nil {
		return e
	}
	if len(in.Name) > 200 {
		return bad("invalid_name", "name too long")
	}
	if e := validEndpointList(in.DefaultEndpoints); e != nil {
		return e
	}
	var out store.Tenant
	_, err := c.change(func(tx pgx.Tx, a *store.AuditRow) error {
		t, err := store.InsertTenant(c.ctx(), tx, store.Tenant{ID: in.ID, Name: in.Name, DefaultEndpoints: in.DefaultEndpoints}, c.now)
		if err != nil {
			return err
		}
		out = t
		a.Action, a.TenantID = "tenant.create", t.ID
		return nil
	})
	if err != nil {
		return err
	}
	c.json(http.StatusCreated, out)
	return nil
}

func (s *Server) listTenants(c *call) error {
	var out []store.Tenant
	if err := c.read(func(ctx context.Context, q store.Querier) (err error) { out, err = store.ListTenants(ctx, q); return }); err != nil {
		return err
	}
	c.json(http.StatusOK, map[string]any{"tenants": out})
	return nil
}

func (s *Server) getTenant(c *call) error {
	var out store.Tenant
	if err := c.read(func(ctx context.Context, q store.Querier) (err error) {
		out, err = store.GetTenant(ctx, q, c.r.PathValue("id"), false)
		return
	}); err != nil {
		return err
	}
	c.json(http.StatusOK, out)
	return nil
}

type patchTenantReq struct {
	Status           *string   `json:"status"`
	Name             *string   `json:"name"`
	DefaultEndpoints *[]string `json:"default_endpoints"`
}

func (s *Server) patchTenant(c *call) error {
	var in patchTenantReq
	if err := c.decode(&in); err != nil {
		return err
	}
	if in.Status == nil && in.Name == nil && in.DefaultEndpoints == nil {
		return bad("empty_patch", "nothing to change")
	}
	if in.Status != nil && !oneOf(*in.Status, "active", "disabled", "revoked") {
		return bad("invalid_status", "status is active, disabled or revoked")
	}
	if in.Name != nil && len(*in.Name) > 200 {
		return bad("invalid_name", "name too long")
	}
	if in.DefaultEndpoints != nil {
		if e := validEndpointList(*in.DefaultEndpoints); e != nil {
			return e
		}
	}
	var out store.Tenant
	id := c.r.PathValue("id")
	_, err := c.change(func(tx pgx.Tx, a *store.AuditRow) error {
		before, err := store.GetTenant(c.ctx(), tx, id, true)
		if err != nil {
			return err
		}
		t, err := store.UpdateTenant(c.ctx(), tx, id, store.TenantPatch{Status: in.Status, Name: in.Name, DefaultEndpoints: in.DefaultEndpoints}, c.now)
		if err != nil {
			return err
		}
		out = t
		a.Action, a.TenantID = "tenant.update", id
		if in.Status != nil {
			a.Details["status_from"], a.Details["status_to"] = before.Status, t.Status
		}
		a.Details["fields"] = changedFields(in.Status != nil, in.Name != nil, in.DefaultEndpoints != nil, "status", "name", "default_endpoints")
		return nil
	})
	if err != nil {
		return err
	}
	c.json(http.StatusOK, out)
	return nil
}

func changedFields(flags ...any) []string {
	n := len(flags) / 2
	var out []string
	for i := 0; i < n; i++ {
		if flags[i].(bool) {
			out = append(out, flags[n+i].(string))
		}
	}
	return out
}

func (s *Server) revokeAllTenant(c *call) error {
	id := c.r.PathValue("id")
	var out map[string]any
	_, err := c.change(func(tx pgx.Tx, a *store.AuditRow) error {
		counts, err := store.RevokeAllForTenant(c.ctx(), tx, id, c.now)
		if err != nil {
			return err
		}
		a.Action, a.TenantID = "tenant.revoke_all", id
		a.Details["endpoints_revoked"], a.Details["agents_disabled"], a.Details["keys_revoked"] = counts.Endpoints, counts.Agents, counts.Keys
		out = map[string]any{"tenant_id": id, "status": "revoked", "endpoints_revoked": counts.Endpoints, "agents_disabled": counts.Agents, "keys_revoked": counts.Keys}
		return nil
	})
	if err != nil {
		return err
	}
	c.json(http.StatusOK, out)
	return nil
}
