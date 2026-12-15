package edge

import (
	"bytes"
	"context"
	"errors"
	"net/http"
	"sort"
	"time"

	"github.com/yogzblr/jwks-issuer/issuer/internal/obs"
	"github.com/yogzblr/jwks-issuer/issuer/internal/openbao"
	"github.com/yogzblr/jwks-issuer/issuer/internal/secrets"
	"github.com/yogzblr/jwks-issuer/issuer/internal/store"
	"github.com/yogzblr/jwks-issuer/issuer/internal/token"
)

type tokenBody struct {
	Endpoints *[]string `json:"endpoints"`
}

// Reasons for audit rows of /v1/token (never sent to the client).
const (
	rCredential      = "credential_invalid"
	rAgentDisabled   = "agent_disabled"
	rTenantInactive  = "tenant_not_active"
	rBindingMismatch = "binding_mismatch"
	rTenantHeader    = "tenant_header_mismatch"
	rEndpointHeader  = "endpoint_header_mismatch"
	rEndpointRefused = "endpoint_not_allowed"
	rNoEndpoints     = "no_endpoints"
	rBadBody         = "bad_body"
)

func (s *Server) token(w http.ResponseWriter, r *http.Request) {
	const action = "token.issue"
	ctx := r.Context()
	c, reason := s.parseContract(r)
	if reason != "" {
		s.refuse(w, r, c, outcome{action: action, status: http.StatusForbidden, reason: reason}, s.limitKeys(c, "", "")...)
		return
	}

	// The credential is hashed and looked up whatever its shape, so a malformed header, an unknown agent and a wrong
	// credential cost the same and answer the same.
	presented := bearer(r)
	h := secrets.Hash(presented)
	cred, found, err := store.AgentCredentialByHash(ctx, s.DB.Pool, h, s.Clock.Now())
	if err != nil {
		s.unavailable(w, c, action, "database", err)
		return
	}
	valid := found && secrets.WellFormed(presented, secrets.CredentialPrefix) && (secrets.Equal(cred.Hash, h) || secrets.Equal(cred.PrevHash, h))
	if !valid {
		s.refuse(w, r, c, outcome{action: action, status: http.StatusUnauthorized, reason: rCredential}, s.limitKeys(c, presented, "")...)
		return
	}
	keys := s.limitKeys(c, presented, cred.ID)
	deny := func(reason string, extra map[string]any) {
		s.refuse(w, r, c, outcome{action: action, status: http.StatusForbidden, reason: reason, agentID: cred.ID, tenantID: cred.TenantID, details: extra}, keys...)
	}

	var body tokenBody
	if ok, tooLarge := readBody(w, r, &body); !ok {
		st := http.StatusBadRequest
		if tooLarge {
			st = http.StatusRequestEntityTooLarge
		}
		s.refuse(w, r, c, outcome{action: action, status: st, reason: rBadBody, agentID: cred.ID, tenantID: cred.TenantID}, keys...)
		return
	}

	view, err := store.LoadTokenView(ctx, s.DB.Pool, cred.ID)
	if err != nil {
		if errors.Is(err, store.ErrNotFound) { // the agent vanished between the two reads (reset): same as unknown
			s.refuse(w, r, c, outcome{action: action, status: http.StatusUnauthorized, reason: rCredential}, keys...)
			return
		}
		s.unavailable(w, c, action, "database", err)
		return
	}
	if view.AgentStatus != "active" {
		deny(rAgentDisabled, nil)
		return
	}
	if view.TenantStatus != "active" {
		deny(rTenantInactive, nil)
		return
	}

	// Certificate binding. The tenant is the agent's own, fixed at enrollment; the registry is not read here.
	bound := false
	for _, fp := range view.Fingerprints {
		if bytes.Equal(fp, c.id.Fingerprint) {
			bound = true
		}
	}
	switch s.Cfg.CertBinding {
	case "require":
		if !bound {
			deny(rBindingMismatch, nil)
			return
		}
	case "audit":
		if !bound {
			s.Log.Warn("certificate does not match the agent's binding (CERT_BINDING=audit)", obs.FieldComponent, "edge",
				obs.FieldRequestID, c.reqID, obs.FieldAgentID, cred.ID)
			_ = s.audit(ctx, c, outcome{action: action, reason: rBindingMismatch, agentID: cred.ID, tenantID: cred.TenantID}, "audit_only", s.Clock.Now().UTC())
		}
	}

	// Optional claims from the agent: cross-checks only, never authority.
	if c.tenantHdr != nil && *c.tenantHdr != view.TenantID {
		deny(rTenantHeader, nil)
		return
	}
	if c.endpointHdr != nil {
		ok := false
		for _, e := range view.Assigned {
			if e.ID == *c.endpointHdr {
				ok = true
			}
		}
		if !ok {
			deny(rEndpointHeader, nil)
			return
		}
	}

	// Endpoints: the active, assigned endpoints in the requested cluster. A request may only narrow that set.
	allowed := map[string]bool{}
	revoked := map[string]bool{}
	assigned := map[string]store.EndpointRef{}
	for _, e := range view.Assigned {
		assigned[e.ID] = e
		if e.Cluster != c.cluster || e.TenantID != view.TenantID {
			continue
		}
		if e.Status == "active" {
			allowed[e.ID] = true
		} else {
			revoked[e.ID] = true
		}
	}
	var eps []string
	if body.Endpoints != nil && len(*body.Endpoints) > 0 {
		for _, e := range *body.Endpoints {
			if !allowed[e] { // unassigned, other cluster, or revoked: refuse the whole request
				deny(rEndpointRefused, map[string]any{"endpoint_count": len(*body.Endpoints)})
				return
			}
			eps = append(eps, e)
		}
	} else {
		for e := range allowed { // revoked endpoints are dropped from the list
			eps = append(eps, e)
		}
		sort.Strings(eps)
	}
	if len(eps) == 0 {
		deny(rNoEndpoints, map[string]any{"revoked_dropped": len(revoked)})
		return
	}

	tok, err := s.Tokens.Issue(ctx, token.Request{Cluster: c.cluster, AgentID: view.AgentID, TenantID: view.TenantID, Endpoints: eps})
	if err != nil {
		s.issueFailed(w, r, c, action, cred.ID, view.TenantID, err)
		return
	}

	// Audit before the token leaves: with AUDIT_FAIL_MODE=closed a failed audit write means no token.
	if aerr := s.audit(ctx, c, outcome{action: action, reason: "issued", agentID: view.AgentID, tenantID: view.TenantID,
		details: map[string]any{"jti": tok.JTI, "kid": tok.Kid, "audience": tok.Audience, "endpoint_count": len(eps),
			"expires_at": tok.ExpiresAt.Format(time.RFC3339)}}, "ok", s.Clock.Now().UTC()); aerr != nil && s.Cfg.AuditFailMode == "closed" {
		s.count(action, obs.DenyUnavail)
		writeFixed(w, http.StatusServiceUnavailable, "")
		return
	}
	if s.Metrics != nil {
		s.Metrics.TokensIssued.Inc()
	}
	s.Events.Emit("token.issued", map[string]any{"agent_id": view.AgentID, "tenant_id": view.TenantID, "cluster": c.cluster})
	s.Log.Info("token issued", obs.FieldComponent, "edge", obs.FieldRequestID, c.reqID, obs.FieldResult, "ok",
		obs.FieldAgentID, view.AgentID, obs.FieldTenant, view.TenantID, "cluster", c.cluster, "kid", tok.Kid)
	writeJSON(w, http.StatusOK, map[string]any{"access_token": tok.Raw, "token_type": "Bearer",
		"expires_at": tok.ExpiresAt.Format(time.RFC3339), "expires_in": tok.ExpiresIn})
}

// unavailable answers 503 when a dependency (database or OpenBao) cannot serve the request. Nothing is issued.
func (s *Server) unavailable(w http.ResponseWriter, c *contract, action, dep string, err error) {
	s.count(action, obs.DenyUnavail)
	s.Log.Error("dependency unavailable", obs.FieldComponent, "edge", obs.FieldRequestID, c.reqID, "dependency", dep, obs.FieldReasonCode, "unavailable")
	_ = err // the error text may carry connection details; it is not logged here
	w.Header().Set("Retry-After", "5")
	writeFixed(w, http.StatusServiceUnavailable, "")
}

func (s *Server) issueFailed(w http.ResponseWriter, r *http.Request, c *contract, action, agentID, tenantID string, err error) {
	switch {
	case errors.Is(err, token.ErrSign), errors.Is(err, token.ErrNoKey), errors.Is(err, openbao.ErrUnavailable), errors.Is(err, context.DeadlineExceeded):
		s.unavailable(w, c, action, "signing", err)
	default:
		// ErrNoEndpoints, ErrBadRequest, ErrUnknownCluster cannot happen after the checks above; if one does, refuse.
		s.refuse(w, r, c, outcome{action: action, status: http.StatusForbidden, reason: "issue_refused", agentID: agentID, tenantID: tenantID})
	}
}
