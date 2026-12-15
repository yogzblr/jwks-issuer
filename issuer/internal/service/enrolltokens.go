package service

import (
	"context"
	"net/http"
	"time"

	"github.com/jackc/pgx/v5"

	"github.com/yogzblr/jwks-issuer/issuer/internal/secrets"
	"github.com/yogzblr/jwks-issuer/issuer/internal/store"
	"github.com/yogzblr/jwks-issuer/issuer/internal/uuidx"
)

type createTokenReq struct {
	Kind        string   `json:"kind"`
	TenantID    string   `json:"tenant_id"`
	AgentID     string   `json:"agent_id"`
	Cluster     string   `json:"cluster"`
	Endpoints   []string `json:"endpoints"`
	TTL         string   `json:"ttl"`
	MaxUses     *int     `json:"max_uses"`
	SourceCIDRs []string `json:"source_cidrs"`
}

// createEnrollmentToken creates a single (one-time) or tenant (reusable) key. The key is returned once.
// The lifetime is ENROLLMENT_TOKEN_TTL when ttl is omitted; a ttl above ENROLLMENT_TOKEN_MAX_TTL is refused with 400
// and never capped.
func (s *Server) createEnrollmentToken(c *call) error {
	var in createTokenReq
	if err := c.decode(&in); err != nil {
		return err
	}
	kind := in.Kind
	if kind == "" {
		kind = "single"
	}
	if !oneOf(kind, "single", "tenant") {
		return bad("invalid_kind", "kind is single or tenant")
	}
	if !s.Cfg.ModeEnabled(kind) {
		return bad("mode_disabled", "enrollment mode "+kind+" is not enabled (ENROLLMENT_MODES)")
	}
	if e := validTenantID(in.TenantID); e != nil {
		return e
	}
	if _, ok := s.Cfg.ClusterAudience(in.Cluster); !ok {
		return bad("unknown_cluster", "cluster is not configured")
	}
	ttl := s.Cfg.EnrollmentTokenTTL
	if in.TTL != "" {
		d, err := time.ParseDuration(in.TTL)
		if err != nil {
			return bad("invalid_ttl", "ttl is a duration such as 15m or 48h")
		}
		ttl = d
	}
	if ttl < time.Minute {
		return bad("invalid_ttl", "ttl must be at least 1m")
	}
	if ttl > s.Cfg.EnrollmentTokenMax {
		return bad("ttl_too_long", "ttl exceeds ENROLLMENT_TOKEN_MAX_TTL")
	}
	if e := validEndpointList(in.Endpoints); e != nil {
		return e
	}
	cidrs, e := parseCIDRs(in.SourceCIDRs)
	if e != nil {
		return e
	}
	maxUses := 1
	switch kind {
	case "single":
		if in.MaxUses != nil && *in.MaxUses != 1 {
			return bad("invalid_max_uses", "a single key is used once; use kind tenant for a reusable key")
		}
		if in.AgentID != "" && uuidx.Validate(in.AgentID) != nil {
			return bad("invalid_agent_id", "a pre-assigned agent id must be a canonical lowercase UUID (version 4 or 7)")
		}
	case "tenant":
		if in.MaxUses == nil {
			return bad("invalid_max_uses", "max_uses is required for a tenant key")
		}
		if *in.MaxUses < 1 || *in.MaxUses > s.Cfg.EnrollmentKeyMax {
			return bad("invalid_max_uses", "max_uses must be between 1 and ENROLLMENT_KEY_MAX_USES")
		}
		if in.AgentID != "" || len(in.Endpoints) > 0 {
			return bad("invalid_body", "a tenant key carries no agent id or endpoints; both come from the registry")
		}
		maxUses = *in.MaxUses
	}
	secret := secrets.NewEnrollmentKey()
	var out store.EnrollKey
	_, err := c.change(func(tx pgx.Tx, a *store.AuditRow) error {
		tn, err := store.GetTenant(c.ctx(), tx, in.TenantID, false)
		if err != nil {
			if err == store.ErrNotFound {
				return notFound("tenant")
			}
			return err
		}
		if tn.Status != "active" {
			return conflict("tenant_not_active", "the tenant is "+tn.Status)
		}
		for _, ep := range in.Endpoints {
			e, err := store.GetEndpoint(c.ctx(), tx, ep)
			if err != nil {
				if err == store.ErrNotFound {
					return bad("invalid_endpoints", "unknown endpoint "+ep)
				}
				return err
			}
			if e.TenantID != in.TenantID || e.Cluster != in.Cluster {
				return bad("invalid_endpoints", "endpoint "+ep+" is not in this tenant and cluster")
			}
		}
		if in.AgentID != "" {
			if _, err := store.GetAgent(c.ctx(), tx, in.AgentID, false); err == nil {
				return conflict("agent_exists", "an agent with this id already exists")
			} else if err != store.ErrNotFound {
				return err
			}
		}
		k, err := store.InsertEnrollKey(c.ctx(), tx, store.EnrollKey{ID: uuidx.New4(), Kind: kind, TenantID: in.TenantID, AgentID: in.AgentID,
			Cluster: in.Cluster, Endpoints: in.Endpoints, MaxUses: maxUses, SourceCIDRs: cidrs, ExpiresAt: c.now.Add(ttl),
			CreatedBy: c.p.Name, Hash: secrets.Hash(secret)}, c.now)
		if err != nil {
			return err
		}
		out = k
		a.Action, a.TenantID, a.AgentID = "enrollment_key.create", in.TenantID, in.AgentID
		a.Details["key_id"], a.Details["kind"], a.Details["cluster"], a.Details["max_uses"] = k.ID, kind, k.Cluster, k.MaxUses
		a.Details["expires_at"] = k.ExpiresAt.Format(time.RFC3339)
		return nil
	})
	if err != nil {
		return err
	}
	c.json(http.StatusCreated, struct {
		store.EnrollKey
		Token string `json:"token"`
	}{out, secret}) // the key is shown once; only its hash is stored
	return nil
}

func (s *Server) listEnrollmentTokens(c *call) error {
	q := c.r.URL.Query()
	status := q.Get("status")
	if status != "" && !oneOf(status, "active", "used", "revoked") {
		return bad("invalid_status", "status is active, used or revoked")
	}
	var out []store.EnrollKey
	if err := c.read(func(ctx context.Context, qr store.Querier) (err error) {
		out, err = store.ListEnrollKeys(ctx, qr, q.Get("tenant_id"), status)
		return
	}); err != nil {
		return err
	}
	c.json(http.StatusOK, map[string]any{"enrollment_tokens": out}) // metadata only
	return nil
}

func (s *Server) getEnrollmentToken(c *call) error {
	id := c.r.PathValue("id")
	if uuidx.Validate(id) != nil {
		return notFound("enrollment token")
	}
	var out store.EnrollKey
	if err := c.read(func(ctx context.Context, q store.Querier) (err error) {
		out, err = store.GetEnrollKey(ctx, q, id)
		return
	}); err != nil {
		return err
	}
	c.json(http.StatusOK, out)
	return nil
}

func (s *Server) revokeEnrollmentToken(c *call) error {
	id := c.r.PathValue("id")
	if uuidx.Validate(id) != nil {
		return notFound("enrollment token")
	}
	var out store.EnrollKey
	_, err := c.change(func(tx pgx.Tx, a *store.AuditRow) error {
		k, err := store.RevokeEnrollKey(c.ctx(), tx, id)
		if err != nil {
			return err
		}
		out = k
		a.Action, a.TenantID, a.AgentID = "enrollment_key.revoke", k.TenantID, k.AgentID
		a.Details["key_id"], a.Details["status"], a.Details["used_count"] = k.ID, k.Status, k.UsedCount
		return nil
	})
	if err != nil {
		return err
	}
	c.json(http.StatusOK, out)
	return nil
}
