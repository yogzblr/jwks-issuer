package edge

import (
	"context"
	"errors"
	"net/http"
	"net/netip"
	"strings"
	"time"

	"github.com/jackc/pgx/v5"

	"github.com/yogzblr/jwks-issuer/issuer/internal/obs"
	"github.com/yogzblr/jwks-issuer/issuer/internal/secrets"
	"github.com/yogzblr/jwks-issuer/issuer/internal/store"
	"github.com/yogzblr/jwks-issuer/issuer/internal/token"
	"github.com/yogzblr/jwks-issuer/issuer/internal/uuidx"
)

type enrollBody struct {
	AgentUUID string `json:"agent_uuid"`
}

// denial is a refusal decided inside the enrollment transaction. The transaction is rolled back, so nothing is
// created and no key use is counted; the denial audit row is written afterwards, outside the transaction.
type denial struct {
	status   int
	reason   string
	agentID  string
	tenantID string
	body     string
	details  map[string]any
}

func (d *denial) Error() string { return d.reason }

func deny(status int, reason string) *denial { return &denial{status: status, reason: reason} }

// Enrollment refusal reasons (audit only).
const (
	rRegistryUnknown = "registry_unknown"
	rRegistryState   = "registry_not_active"
	rRegistryExpired = "registry_expired"
	rKeyUnknown      = "key_unknown"
	rKeyMode         = "key_mode_disabled"
	rKeyState        = "key_not_active"
	rKeyExpired      = "key_expired"
	rKeyExhausted    = "key_exhausted"
	rKeyCIDR         = "key_source_cidr"
	rKeyCluster      = "key_cluster_mismatch"
	rKeyTenant       = "key_tenant_mismatch"
	rTenantUnknown   = "tenant_unknown"
	rUUIDMissing     = "uuid_missing"
	rUUIDInvalid     = "uuid_invalid"
	rUUIDMismatch    = "uuid_mismatch"
	rUUIDConflict    = "uuid_conflict"
	rAlreadyEnrolled = "already_enrolled"
	rEndpointInvalid = "endpoint_invalid"
	rEndpointConf    = "endpoint_conflict"
	rNoEndpointsEnr  = "no_endpoints"
)

type enrolled struct {
	agentID, tenantID, kind, credential string
	tok                                 *token.Issued
	keyID                               string
	used, max                           int
}

func (s *Server) enroll(w http.ResponseWriter, r *http.Request) {
	const action = "enroll"
	ctx := r.Context()
	c, reason := s.parseContract(r)
	if reason != "" {
		s.refuse(w, r, c, outcome{action: action, status: http.StatusForbidden, reason: reason}, s.limitKeys(c, "", "")...)
		return
	}
	presented := bearer(r)
	keys := s.limitKeys(c, presented, "")
	var body enrollBody
	if ok, tooLarge := readBody(w, r, &body); !ok {
		st := http.StatusBadRequest
		if tooLarge {
			st = http.StatusRequestEntityTooLarge
		}
		s.refuse(w, r, c, outcome{action: action, status: st, reason: rBadBody}, keys...)
		return
	}
	h := secrets.Hash(presented)
	now := s.Clock.Now().UTC()

	var res enrolled
	err := s.DB.InTx(ctx, func(tx pgx.Tx) error {
		var err error
		res, err = s.enrollTx(ctx, tx, c, presented, h, body, now)
		return err
	})
	var d *denial
	switch {
	case err == nil:
	case errors.As(err, &d):
		s.refuse(w, r, c, outcome{action: action, status: d.status, reason: d.reason, agentID: d.agentID, tenantID: d.tenantID, body: d.body, details: d.details}, keys...)
		return
	case store.Unavailable(err):
		s.unavailable(w, c, action, "database", err)
		return
	case errors.Is(err, token.ErrSign), errors.Is(err, token.ErrNoKey):
		s.unavailable(w, c, action, "signing", err)
		return
	case errors.Is(err, errAuditClosed):
		s.count(action, obs.DenyUnavail)
		writeFixed(w, http.StatusServiceUnavailable, "")
		return
	default:
		s.Log.Error("enrollment failed", obs.FieldComponent, "edge", obs.FieldRequestID, c.reqID)
		s.count(action, obs.DenyUnavail)
		writeFixed(w, http.StatusInternalServerError, "")
		return
	}

	if s.Metrics != nil {
		s.Metrics.Enrollments.WithLabelValues("success").Inc()
		s.Metrics.TokensIssued.Inc()
	}
	s.Events.Emit("enroll.success", map[string]any{"agent_id": res.agentID, "tenant_id": res.tenantID, "agent_kind": res.kind})
	s.Log.Info("agent enrolled", obs.FieldComponent, "edge", obs.FieldRequestID, c.reqID, obs.FieldResult, "ok",
		obs.FieldAgentID, res.agentID, obs.FieldTenant, res.tenantID, "agent_kind", res.kind)
	writeJSON(w, http.StatusOK, map[string]any{
		"agent_id": res.agentID, "tenant_id": res.tenantID, "agent_kind": res.kind, "credential": res.credential, // returned once
		"access_token": res.tok.Raw, "token_type": "Bearer",
		"expires_at": res.tok.ExpiresAt.Format(time.RFC3339), "expires_in": res.tok.ExpiresIn,
	})
}

var errAuditClosed = errors.New("audit write failed (closed mode)")

// enrollTx is the D-15 enrollment algorithm. Every check that can fail runs before the key use is counted, and
// everything runs in one transaction: a refusal or a failure leaves no agent, no binding and no counted use.
func (s *Server) enrollTx(ctx context.Context, tx pgx.Tx, c *contract, presented string, h []byte, body enrollBody, now time.Time) (enrolled, error) {
	var res enrolled

	// 2. Registry lookup, before the key is touched. The row is locked, which also serialises concurrent
	// enrollments of one certificate.
	row, err := s.registryRow(ctx, tx, c, now)
	if err != nil {
		return res, err
	}

	// 3. The key (row lock): hash, status, expiry, mode, cluster, source CIDR, uses left.
	k, err := store.FindEnrollKeyByHash(ctx, tx, h, true)
	if err != nil && !errors.Is(err, store.ErrNotFound) {
		return res, err
	}
	switch {
	case err != nil || !secrets.WellFormed(presented, secrets.EnrollKeyPrefix):
		return res, deny(http.StatusUnauthorized, rKeyUnknown)
	case !s.Cfg.ModeEnabled(k.Kind):
		return res, deny(http.StatusUnauthorized, rKeyMode)
	case k.Status != "active":
		return res, deny(http.StatusUnauthorized, rKeyState)
	case !now.Before(k.ExpiresAt):
		return res, deny(http.StatusUnauthorized, rKeyExpired)
	case k.UsedCount >= k.MaxUses:
		return res, deny(http.StatusUnauthorized, rKeyExhausted)
	}
	if len(k.SourceCIDRs) > 0 && !ipInCIDRs(c.ip, k.SourceCIDRs) {
		return res, deny(http.StatusUnauthorized, rKeyCIDR)
	}
	if k.Cluster != c.cluster {
		return res, deny(http.StatusForbidden, rKeyCluster)
	}
	if k.TenantID != row.TenantID {
		dd := deny(http.StatusForbidden, rKeyTenant)
		dd.details = map[string]any{"key_id": k.ID}
		return res, dd
	}
	tenant, err := store.GetTenant(ctx, tx, row.TenantID, false)
	if err != nil {
		if errors.Is(err, store.ErrNotFound) {
			return res, deny(http.StatusForbidden, rTenantUnknown)
		}
		return res, err
	}
	if tenant.Status != "active" {
		dd := deny(http.StatusForbidden, rTenantInactive)
		dd.tenantID = tenant.ID
		return res, dd
	}

	// 4. The UUID: a label, never authority.
	agentID := body.AgentUUID
	switch {
	case agentID == "" && k.AgentID != "":
		agentID = k.AgentID
	case agentID == "":
		return res, deny(http.StatusBadRequest, rUUIDMissing)
	case uuidx.Validate(agentID) != nil:
		return res, deny(http.StatusBadRequest, rUUIDInvalid)
	}
	if k.AgentID != "" && agentID != k.AgentID {
		return res, deny(http.StatusForbidden, rUUIDMismatch)
	}

	// 5. Uniqueness: one certificate is one agent (409 for any UUID, the key is not counted); a UUID bound to a
	// different certificate is refused.
	if existing, kind, found, err := store.AgentByCert(ctx, tx, c.id.IssuerID, c.id.Serial, c.id.Fingerprint); err != nil {
		return res, err
	} else if found {
		dd := deny(http.StatusConflict, rAlreadyEnrolled)
		dd.agentID, dd.tenantID = existing, row.TenantID
		dd.body = `{"error":"already_enrolled","agent_kind":"` + kind + `"}`
		return res, dd
	}
	if exists, err := store.AgentIDExists(ctx, tx, agentID); err != nil {
		return res, err
	} else if exists {
		return res, deny(http.StatusForbidden, rUUIDConflict)
	}

	// 6. The agent and its endpoints, from the registry row or the tenant default, never from the request.
	want := row.Endpoints
	if want == nil {
		want = tenant.DefaultEndpoints
	}
	refs, err := store.GetEndpointRefs(ctx, tx, want)
	if err != nil {
		return res, err
	}
	var assign []string
	var inCluster []string
	for _, e := range want {
		ref, ok := refs[e]
		if !ok || ref.TenantID != tenant.ID {
			return res, deny(http.StatusForbidden, rEndpointInvalid)
		}
		if ref.Status != "active" {
			continue // a revoked endpoint is dropped
		}
		assign = append(assign, e)
		if ref.Cluster == c.cluster {
			inCluster = append(inCluster, e)
		}
	}
	if len(inCluster) == 0 {
		return res, deny(http.StatusForbidden, rNoEndpointsEnr)
	}

	// 7. Create everything, count the use last, audit (fail closed), sign the first token, commit.
	cred := secrets.NewCredential()
	if err := store.InsertAgent(ctx, tx, store.Agent{ID: agentID, TenantID: tenant.ID, AgentKind: row.AgentKind}, secrets.Hash(cred), now); err != nil {
		if errors.Is(err, store.ErrConflict) {
			return res, deny(http.StatusForbidden, rUUIDConflict)
		}
		return res, err
	}
	if err := store.BindCert(ctx, tx, agentID, c.id.IssuerID, c.id.Serial, c.id.Fingerprint, now); err != nil {
		if errors.Is(err, store.ErrConflict) {
			dd := deny(http.StatusConflict, rAlreadyEnrolled)
			dd.body = `{"error":"already_enrolled","agent_kind":"` + row.AgentKind + `"}`
			return res, dd
		}
		return res, err
	}
	if err := store.SetAgentEndpoints(ctx, tx, agentID, tenant.ID, assign, now); err != nil {
		var ep *store.EndpointProblem
		if errors.As(err, &ep) {
			if ep.Reason == "conflict" {
				return res, deny(http.StatusForbidden, rEndpointConf)
			}
			return res, deny(http.StatusForbidden, rEndpointInvalid)
		}
		return res, err
	}
	used, max, err := store.UseKey(ctx, tx, k.ID, now)
	if err != nil {
		if errors.Is(err, store.ErrKeyUnusable) {
			return res, deny(http.StatusUnauthorized, rKeyExhausted)
		}
		return res, err
	}
	tok, err := s.Tokens.Issue(ctx, token.Request{Cluster: c.cluster, AgentID: agentID, TenantID: tenant.ID, Endpoints: inCluster})
	if err != nil {
		return res, err
	}
	if err := s.auditInTx(ctx, tx, store.AuditRow{At: now, RequestID: c.reqID, Actor: "agent", Action: "enroll", Result: "ok", ReasonCode: "enrolled",
		TenantID: tenant.ID, AgentID: agentID, SourceIP: c.ip, Details: c.auditDetails(map[string]any{"key_id": k.ID, "key_kind": k.Kind,
			"used_count": used, "max_uses": max, "agent_kind": row.AgentKind, "jti": tok.JTI, "kid": tok.Kid, "endpoint_count": len(assign)})}); err != nil {
		return res, err
	}
	return enrolled{agentID: agentID, tenantID: tenant.ID, kind: row.AgentKind, credential: cred, tok: tok, keyID: k.ID, used: used, max: max}, nil
}

// registryRow returns the certificate's registry row (locked), or the development stand-in for
// CERT_TENANT_SOURCE=subject_ou / san_uri_prefix (DEV_MODE only, enforced by config).
func (s *Server) registryRow(ctx context.Context, tx pgx.Tx, c *contract, now time.Time) (store.ClientCert, error) {
	if s.Cfg.CertTenantSource != "registry" {
		if row, ok := s.devRow(c); ok {
			return row, nil
		}
		return store.ClientCert{}, deny(http.StatusForbidden, rRegistryUnknown)
	}
	row, err := store.GetClientCert(ctx, tx, c.id.IssuerID, c.id.Serial, true)
	if err != nil {
		if errors.Is(err, store.ErrNotFound) {
			return row, deny(http.StatusForbidden, rRegistryUnknown)
		}
		return row, err
	}
	if row.Status != "active" {
		dd := deny(http.StatusForbidden, rRegistryState)
		dd.tenantID = row.TenantID
		return row, dd
	}
	if !now.Before(row.NotAfter) {
		dd := deny(http.StatusForbidden, rRegistryExpired)
		dd.tenantID = row.TenantID
		return row, dd
	}
	return row, nil
}

func (s *Server) devRow(c *contract) (store.ClientCert, bool) {
	var tenant string
	switch src := s.Cfg.CertTenantSource; {
	case src == "subject_ou":
		if ou := c.cert.Subject.OrganizationalUnit; len(ou) > 0 {
			tenant = ou[0]
		}
	case strings.HasPrefix(src, "san_uri_prefix:"):
		prefix := strings.TrimPrefix(src, "san_uri_prefix:")
		for _, u := range c.cert.URIs {
			if strings.HasPrefix(u.String(), prefix) {
				tenant = strings.TrimPrefix(u.String(), prefix)
				break
			}
		}
	}
	if tenant == "" {
		return store.ClientCert{}, false
	}
	return store.ClientCert{IssuerID: c.id.IssuerID, Serial: c.id.Serial, TenantID: tenant, AgentKind: "single", Status: "active", NotAfter: c.cert.NotAfter}, true
}

func ipInCIDRs(ip string, cidrs []string) bool {
	a, err := netip.ParseAddr(ip)
	if err != nil {
		return false
	}
	for _, c := range cidrs {
		if p, err := netip.ParsePrefix(c); err == nil && p.Contains(a.Unmap()) {
			return true
		}
	}
	return false
}

// auditInTx writes the audit row of a successful enrollment inside the transaction. Closed mode: a failed
// write fails the enrollment (nothing is created). Open mode: the failure is counted and the enrollment proceeds;
// a savepoint keeps the failed statement from aborting the transaction.
func (s *Server) auditInTx(ctx context.Context, tx pgx.Tx, row store.AuditRow) error {
	sp, err := tx.Begin(ctx)
	if err == nil {
		if err = store.InsertAudit(ctx, sp, row); err == nil {
			if err = sp.Commit(ctx); err == nil {
				return nil
			}
		} else {
			_ = sp.Rollback(ctx)
		}
	}
	s.auditFailed()
	s.Log.Error("audit write failed", obs.FieldComponent, "edge", obs.FieldRequestID, row.RequestID)
	if s.Cfg.AuditFailMode == "closed" {
		return errAuditClosed
	}
	return nil
}
