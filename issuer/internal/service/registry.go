package service

import (
	"encoding/json"
	"net/http"
	"time"

	"github.com/jackc/pgx/v5"

	"github.com/yogzblr/jwks-issuer/issuer/internal/certid"
	"github.com/yogzblr/jwks-issuer/issuer/internal/store"
)

type createCertReq struct {
	IssuerID  string   `json:"issuer_id"`
	Serial    string   `json:"serial"`
	TenantID  string   `json:"tenant_id"`
	AgentKind string   `json:"agent_kind"`
	Endpoints []string `json:"endpoints"`
	NotAfter  string   `json:"not_after"`
}

func (s *Server) createClientCert(c *call) error {
	var in createCertReq
	if err := c.decode(&in); err != nil {
		return err
	}
	issuer, err := certid.NormalizeIssuerID(in.IssuerID)
	if err != nil {
		return bad("invalid_issuer_id", err.Error())
	}
	serial, err := certid.NormalizeSerial(in.Serial)
	if err != nil {
		return bad("invalid_serial", err.Error())
	}
	if e := validTenantID(in.TenantID); e != nil {
		return e
	}
	if in.AgentKind == "" {
		in.AgentKind = "single"
	}
	if !oneOf(in.AgentKind, "single", "replicated") {
		return bad("invalid_agent_kind", "agent_kind is single or replicated")
	}
	if e := validEndpointList(in.Endpoints); e != nil {
		return e
	}
	notAfter, e := parseRFC3339(in.NotAfter)
	if e != nil {
		return e
	}
	var out store.ClientCert
	_, cerr := c.change(func(tx pgx.Tx, a *store.AuditRow) error {
		if _, err := store.GetTenant(c.ctx(), tx, in.TenantID, false); err != nil {
			if err == store.ErrNotFound {
				return notFound("tenant")
			}
			return err
		}
		row, err := store.InsertClientCert(c.ctx(), tx, store.ClientCert{IssuerID: issuer, Serial: serial, TenantID: in.TenantID,
			AgentKind: in.AgentKind, Endpoints: in.Endpoints, NotAfter: notAfter, CreatedBy: c.p.Name}, c.now)
		if err != nil {
			return err
		}
		out = row
		a.Action, a.TenantID = "client_cert.create", row.TenantID
		a.Details["issuer_id"], a.Details["serial"], a.Details["agent_kind"] = row.IssuerID, row.Serial, row.AgentKind
		return nil
	})
	if cerr != nil {
		return cerr
	}
	c.json(http.StatusCreated, out)
	return nil
}

func certKey(c *call) (string, string, error) {
	issuer, err := certid.NormalizeIssuerID(c.r.PathValue("issuer_id"))
	if err != nil {
		return "", "", notFound("certificate")
	}
	serial, err := certid.NormalizeSerial(c.r.PathValue("serial"))
	if err != nil {
		return "", "", notFound("certificate")
	}
	return issuer, serial, nil
}

func (s *Server) getClientCert(c *call) error {
	issuer, serial, err := certKey(c)
	if err != nil {
		return err
	}
	row, err := store.GetClientCert(c.ctx(), s.DB.Pool, issuer, serial, false)
	if err != nil {
		return err
	}
	c.json(http.StatusOK, row)
	return nil
}

// optionalList distinguishes an absent field from an explicit null (null means the tenant default policy).
type optionalList struct {
	Set   bool
	Value []string
}

func (o *optionalList) UnmarshalJSON(b []byte) error {
	o.Set = true
	if string(b) == "null" {
		o.Value = nil
		return nil
	}
	return json.Unmarshal(b, &o.Value)
}

type patchCertReq struct {
	Status    *string      `json:"status"`
	TenantID  *string      `json:"tenant_id"`
	AgentKind *string      `json:"agent_kind"`
	Endpoints optionalList `json:"endpoints"`
	NotAfter  *string      `json:"not_after"`
}

// patchClientCert changes a registry row. Disabling or revoking it, or moving it to another tenant, disables the
// agent bound to the certificate in the same transaction; tokens already issued live at most one token lifetime.
func (s *Server) patchClientCert(c *call) error {
	issuer, serial, err := certKey(c)
	if err != nil {
		return err
	}
	var in patchCertReq
	if err := c.decode(&in); err != nil {
		return err
	}
	if in.Status == nil && in.TenantID == nil && in.AgentKind == nil && !in.Endpoints.Set && in.NotAfter == nil {
		return bad("empty_patch", "nothing to change")
	}
	if in.Status != nil && !oneOf(*in.Status, "active", "disabled", "revoked") {
		return bad("invalid_status", "status is active, disabled or revoked")
	}
	if in.AgentKind != nil && !oneOf(*in.AgentKind, "single", "replicated") {
		return bad("invalid_agent_kind", "agent_kind is single or replicated")
	}
	if in.TenantID != nil {
		if e := validTenantID(*in.TenantID); e != nil {
			return e
		}
	}
	if in.Endpoints.Set {
		if e := validEndpointList(in.Endpoints.Value); e != nil {
			return e
		}
	}
	var na *time.Time
	if in.NotAfter != nil {
		t, e := parseRFC3339(*in.NotAfter)
		if e != nil {
			return e
		}
		na = &t
	}
	var out store.ClientCert
	_, cerr := c.change(func(tx pgx.Tx, a *store.AuditRow) error {
		before, err := store.GetClientCert(c.ctx(), tx, issuer, serial, true)
		if err != nil {
			return err
		}
		if in.TenantID != nil {
			if _, err := store.GetTenant(c.ctx(), tx, *in.TenantID, false); err != nil {
				if err == store.ErrNotFound {
					return notFound("tenant")
				}
				return err
			}
		}
		row, err := store.UpdateClientCert(c.ctx(), tx, issuer, serial, store.ClientCertPatch{Status: in.Status, TenantID: in.TenantID,
			AgentKind: in.AgentKind, NotAfter: na, EndpointsSet: in.Endpoints.Set, Endpoints: in.Endpoints.Value}, c.now)
		if err != nil {
			return err
		}
		out = row
		a.Action, a.TenantID = "client_cert.update", before.TenantID
		a.Details["issuer_id"], a.Details["serial"] = issuer, serial
		if in.Status != nil {
			a.Details["status_from"], a.Details["status_to"] = before.Status, row.Status
		}
		if in.TenantID != nil {
			a.Details["tenant_from"], a.Details["tenant_to"] = before.TenantID, row.TenantID
		}
		cascade := (in.Status != nil && row.Status != "active") || (in.TenantID != nil && row.TenantID != before.TenantID)
		if cascade {
			agentID, found, err := store.DisableAgentBoundToCert(c.ctx(), tx, issuer, serial, c.now)
			if err != nil {
				return err
			}
			if found {
				a.AgentID = agentID
				a.Details["agent_disabled"] = agentID
				// A second row so the agent's own audit trail shows why it was disabled.
				if err := store.InsertAudit(c.ctx(), tx, store.AuditRow{At: c.now, RequestID: c.reqID, Actor: c.p.Name, Action: "agent.disable_cascade",
					Result: "ok", ReasonCode: "registry_change", TenantID: before.TenantID, AgentID: agentID, SourceIP: c.sourceIP(),
					Details: map[string]any{"issuer_id": issuer, "serial": serial}}); err != nil {
					return err
				}
			}
		}
		return nil
	})
	if cerr != nil {
		return cerr
	}
	c.json(http.StatusOK, out)
	return nil
}
