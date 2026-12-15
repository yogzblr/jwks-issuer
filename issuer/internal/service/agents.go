package service

import (
	"context"
	"net/http"
	"time"

	"github.com/jackc/pgx/v5"

	"github.com/yogzblr/jwks-issuer/issuer/internal/secrets"
	"github.com/yogzblr/jwks-issuer/issuer/internal/store"
)

func (s *Server) listAgents(c *call) error {
	var out []store.Agent
	if err := c.read(func(ctx context.Context, q store.Querier) (err error) {
		out, err = store.ListAgents(ctx, q, c.r.URL.Query().Get("tenant_id"))
		return
	}); err != nil {
		return err
	}
	c.json(http.StatusOK, map[string]any{"agents": out})
	return nil
}

func (s *Server) getAgent(c *call) error {
	var out store.Agent
	if err := c.read(func(ctx context.Context, q store.Querier) (err error) {
		out, err = store.GetAgent(ctx, q, c.r.PathValue("id"), false)
		return
	}); err != nil {
		return err
	}
	c.json(http.StatusOK, out)
	return nil
}

type patchAgentReq struct {
	Status *string `json:"status"`
}

func (s *Server) patchAgent(c *call) error {
	var in patchAgentReq
	if err := c.decode(&in); err != nil {
		return err
	}
	if in.Status == nil || !oneOf(*in.Status, "active", "disabled") {
		return bad("invalid_status", "status is active or disabled")
	}
	id := c.r.PathValue("id")
	var out store.Agent
	_, err := c.change(func(tx pgx.Tx, a *store.AuditRow) error {
		before, err := store.GetAgent(c.ctx(), tx, id, true)
		if err != nil {
			return err
		}
		if err := store.SetAgentStatus(c.ctx(), tx, id, *in.Status, c.now); err != nil {
			return err
		}
		if out, err = store.GetAgent(c.ctx(), tx, id, false); err != nil {
			return err
		}
		a.Action, a.TenantID, a.AgentID = "agent.update", out.TenantID, id
		a.Details["status_from"], a.Details["status_to"] = before.Status, out.Status
		return nil
	})
	if err != nil {
		return err
	}
	c.json(http.StatusOK, out)
	return nil
}

type putEndpointsReq struct {
	Endpoints []string `json:"endpoints"`
}

func (s *Server) putAgentEndpoints(c *call) error {
	var in putEndpointsReq
	if err := c.decode(&in); err != nil {
		return err
	}
	if e := validEndpointList(in.Endpoints); e != nil {
		return e
	}
	id := c.r.PathValue("id")
	var out store.Agent
	_, err := c.change(func(tx pgx.Tx, a *store.AuditRow) error {
		ag, err := store.GetAgent(c.ctx(), tx, id, true)
		if err != nil {
			return err
		}
		if err := store.SetAgentEndpoints(c.ctx(), tx, id, ag.TenantID, in.Endpoints, c.now); err != nil {
			return err
		}
		if out, err = store.GetAgent(c.ctx(), tx, id, false); err != nil {
			return err
		}
		a.Action, a.TenantID, a.AgentID = "agent.assign_endpoints", ag.TenantID, id
		a.Details["endpoints_from"], a.Details["endpoints_to"] = ag.Endpoints, out.Endpoints
		return nil
	})
	if err != nil {
		return err
	}
	c.json(http.StatusOK, out)
	return nil
}

func (s *Server) rotateCredential(c *call) error {
	id := c.r.PathValue("id")
	var resp map[string]any
	_, err := c.change(func(tx pgx.Tx, a *store.AuditRow) error {
		ag, err := store.GetAgent(c.ctx(), tx, id, true)
		if err != nil {
			return err
		}
		cred := secrets.NewCredential()
		grace := c.now.Add(s.Cfg.CredentialGrace)
		if err := store.RotateCredential(c.ctx(), tx, id, secrets.Hash(cred), grace, c.now); err != nil {
			if err == store.ErrNoCredential {
				return conflict("no_credential", "the agent has no credential; it must enroll first")
			}
			return err
		}
		a.Action, a.TenantID, a.AgentID = "agent.rotate_credential", ag.TenantID, id
		a.Details["previous_valid_until"] = grace.Format(time.RFC3339)
		resp = map[string]any{"agent_id": id, "credential": cred, "previous_valid_until": grace}
		return nil
	})
	if err != nil {
		return err
	}
	c.json(http.StatusOK, resp) // the credential is returned once
	return nil
}

func (s *Server) resetEnrollment(c *call) error {
	id := c.r.PathValue("id")
	var resp map[string]any
	_, err := c.change(func(tx pgx.Tx, a *store.AuditRow) error {
		gone, err := store.ResetAgent(c.ctx(), tx, id)
		if err != nil {
			return err
		}
		a.Action, a.TenantID, a.AgentID = "agent.reset_enrollment", gone.TenantID, id
		a.Details["agent_kind"], a.Details["had_certificate"] = gone.AgentKind, gone.CertSerial != ""
		a.Details["cert_issuer_id"], a.Details["cert_serial"] = gone.CertIssuerID, gone.CertSerial
		resp = map[string]any{"agent_id": id, "reset": true}
		return nil
	})
	if err != nil {
		return err
	}
	c.json(http.StatusOK, resp)
	return nil
}
