package service

import (
	"context"
	"net/http"

	"github.com/jackc/pgx/v5"

	"github.com/yogzblr/jwks-issuer/issuer/internal/store"
)

type createEndpointReq struct {
	ID       string `json:"id"`
	TenantID string `json:"tenant_id"`
	Cluster  string `json:"cluster"`
	Shared   bool   `json:"shared"`
}

func (s *Server) createEndpoint(c *call) error {
	var in createEndpointReq
	if err := c.decode(&in); err != nil {
		return err
	}
	if !endpointIDRe.MatchString(in.ID) {
		return bad("invalid_endpoint_id", "endpoint id must match "+endpointIDRe.String())
	}
	if e := validTenantID(in.TenantID); e != nil {
		return e
	}
	if _, ok := s.Cfg.ClusterAudience(in.Cluster); !ok {
		return bad("unknown_cluster", "cluster is not configured")
	}
	var out store.Endpoint
	_, err := c.change(func(tx pgx.Tx, a *store.AuditRow) error {
		if _, err := store.GetTenant(c.ctx(), tx, in.TenantID, false); err != nil {
			if err == store.ErrNotFound {
				return notFound("tenant")
			}
			return err
		}
		e, err := store.InsertEndpoint(c.ctx(), tx, store.Endpoint{ID: in.ID, TenantID: in.TenantID, Cluster: in.Cluster, Shared: in.Shared}, c.now)
		if err != nil {
			return err
		}
		out = e
		a.Action, a.TenantID = "endpoint.create", e.TenantID
		a.Details["endpoint_id"], a.Details["cluster"], a.Details["shared"] = e.ID, e.Cluster, e.Shared
		return nil
	})
	if err != nil {
		return err
	}
	c.json(http.StatusCreated, out)
	return nil
}

func (s *Server) listEndpoints(c *call) error {
	var out []store.Endpoint
	if err := c.read(func(ctx context.Context, q store.Querier) (err error) {
		out, err = store.ListEndpoints(ctx, q, c.r.URL.Query().Get("tenant_id"))
		return
	}); err != nil {
		return err
	}
	c.json(http.StatusOK, map[string]any{"endpoints": out})
	return nil
}

func (s *Server) getEndpoint(c *call) error {
	var out store.Endpoint
	if err := c.read(func(ctx context.Context, q store.Querier) (err error) {
		out, err = store.GetEndpoint(ctx, q, c.r.PathValue("id"))
		return
	}); err != nil {
		return err
	}
	c.json(http.StatusOK, out)
	return nil
}

type patchEndpointReq struct {
	Status *string `json:"status"`
	Shared *bool   `json:"shared"`
}

func (s *Server) patchEndpoint(c *call) error {
	var in patchEndpointReq
	if err := c.decode(&in); err != nil {
		return err
	}
	if in.Status == nil && in.Shared == nil {
		return bad("empty_patch", "nothing to change")
	}
	if in.Status != nil && !oneOf(*in.Status, "active", "revoked") {
		return bad("invalid_status", "status is active or revoked")
	}
	id := c.r.PathValue("id")
	var out store.Endpoint
	_, err := c.change(func(tx pgx.Tx, a *store.AuditRow) error {
		before, err := store.GetEndpoint(c.ctx(), tx, id)
		if err != nil {
			return err
		}
		e, err := store.UpdateEndpoint(c.ctx(), tx, id, store.EndpointPatch{Status: in.Status, Shared: in.Shared}, c.now)
		if err != nil {
			return err
		}
		out = e
		a.Action, a.TenantID = "endpoint.update", e.TenantID
		a.Details["endpoint_id"] = e.ID
		if in.Status != nil {
			a.Details["status_from"], a.Details["status_to"] = before.Status, e.Status
		}
		if in.Shared != nil {
			a.Details["shared_from"], a.Details["shared_to"] = before.Shared, e.Shared
		}
		return nil
	})
	if err != nil {
		return err
	}
	c.json(http.StatusOK, out)
	return nil
}
