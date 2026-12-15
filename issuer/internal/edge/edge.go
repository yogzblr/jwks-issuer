// Package edge implements the agent-facing listener: POST /v1/token and POST /v1/enroll behind the Istio gateway.
//
// The load balancer terminates mTLS; NGINX checks revocation and sets the X-Client-* headers; the gateway is a
// pass-through. Everything is decided here: the certificate identity comes from the parsed PEM only, the tenant
// comes from the certificate registry at enrollment and from the agent record at refresh, and every error
// is application/json with a fixed body per status so an agent can tell an issuer 403 from an NGINX 403.
package edge

import (
	"context"
	"crypto/x509"
	"encoding/json"
	"log/slog"
	"net"
	"net/http"
	"strconv"
	"strings"
	"time"

	"github.com/yogzblr/jwks-issuer/issuer/internal/certid"
	"github.com/yogzblr/jwks-issuer/issuer/internal/clock"
	"github.com/yogzblr/jwks-issuer/issuer/internal/config"
	"github.com/yogzblr/jwks-issuer/issuer/internal/events"
	"github.com/yogzblr/jwks-issuer/issuer/internal/obs"
	"github.com/yogzblr/jwks-issuer/issuer/internal/store"
	"github.com/yogzblr/jwks-issuer/issuer/internal/token"
	"github.com/yogzblr/jwks-issuer/issuer/internal/uuidx"
)

// Tokens signs access tokens.
type Tokens interface {
	Issue(ctx context.Context, r token.Request) (*token.Issued, error)
}

// Server is the edge listener.
type Server struct {
	DB      *store.DB
	Cfg     *config.Config
	Clock   clock.Clock
	Tokens  Tokens
	Metrics *obs.Metrics
	Events  *events.Recorder
	Log     *slog.Logger

	lim *limiter
}

// New prepares the server.
func New(s Server) *Server {
	if s.Clock == nil {
		s.Clock = clock.Real{}
	}
	if s.Log == nil {
		s.Log = slog.Default()
	}
	s.lim = newLimiter(s.Cfg.RateLimitMaxFailures, s.Cfg.RateLimitWindow, s.Clock.Now)
	return &s
}

// Handler serves exactly POST /v1/token and POST /v1/enroll. Anything else (including /internal/v1/..., a
// /proxy/<cluster> prefix the gateway should have removed, and other methods) is a JSON 404 or 405.
func (s *Server) Handler() http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/v1/token":
			if r.Method != http.MethodPost {
				methodNotAllowed(w)
				return
			}
			s.token(w, r)
		case "/v1/enroll":
			if r.Method != http.MethodPost {
				methodNotAllowed(w)
				return
			}
			s.enroll(w, r)
		default:
			writeFixed(w, http.StatusNotFound, "")
		}
	})
}

func methodNotAllowed(w http.ResponseWriter) {
	w.Header().Set("Allow", "POST")
	writeFixed(w, http.StatusMethodNotAllowed, "")
}

// The fixed bodies. Reasons are never put in a response; they go to the audit row.
var fixedBodies = map[int]string{
	http.StatusBadRequest:            `{"error":"bad_request"}`,
	http.StatusUnauthorized:          `{"error":"unauthorized"}`,
	http.StatusForbidden:             `{"error":"forbidden"}`,
	http.StatusNotFound:              `{"error":"not_found"}`,
	http.StatusMethodNotAllowed:      `{"error":"method_not_allowed"}`,
	http.StatusConflict:              `{"error":"conflict"}`,
	http.StatusRequestEntityTooLarge: `{"error":"too_large"}`,
	http.StatusTooManyRequests:       `{"error":"rate_limited"}`,
	http.StatusInternalServerError:   `{"error":"internal"}`,
	http.StatusServiceUnavailable:    `{"error":"unavailable"}`,
}

func writeFixed(w http.ResponseWriter, status int, body string) {
	h := w.Header()
	h.Set("Content-Type", "application/json")
	h.Set("Cache-Control", "no-store")
	h.Set("X-Content-Type-Options", "nosniff")
	if body == "" {
		body = fixedBodies[status]
	}
	w.WriteHeader(status)
	_, _ = w.Write([]byte(body + "\n"))
}

func writeJSON(w http.ResponseWriter, status int, v any) {
	h := w.Header()
	h.Set("Content-Type", "application/json")
	h.Set("Cache-Control", "no-store")
	h.Set("X-Content-Type-Options", "nosniff")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(v)
}

// contract is what the header contract yields.
type contract struct {
	reqID   string
	ip      string // validated X-Real-IP, or ""
	cert    *x509.Certificate
	id      certid.ID
	cluster string
	aud     string
	// Values the headers claim, for audit only; never used for a decision.
	claimed map[string]string
	// Optional cross-check headers; present flags matter (an empty value is a mismatch).
	tenantHdr, endpointHdr *string
}

// Refusal reasons of the header contract (audit only).
const (
	rVerify         = "header_verify"
	rCertMissing    = "header_cert_missing"
	rCertMalformed  = "header_cert_malformed"
	rClusterMissing = "header_cluster_missing"
	rClusterUnknown = "header_cluster_unknown"
)

// one returns the single value of a header; repeated headers are ambiguous and count as absent.
func one(r *http.Request, name string) (string, bool) {
	v := r.Header.Values(name)
	if len(v) != 1 {
		return "", false
	}
	return v[0], true
}

// clean makes a client-supplied string safe for logs and audit rows (control characters removed, length capped).
func clean(s string, max int) string {
	if len(s) > max {
		s = s[:max]
	}
	return strings.Map(func(r rune) rune {
		if r < 0x20 || r == 0x7f {
			return -1
		}
		return r
	}, s)
}

var requestIDChars = func(r rune) bool {
	return r >= 'a' && r <= 'z' || r >= 'A' && r <= 'Z' || r >= '0' && r <= '9' || r == '-' || r == '_' || r == '.'
}

func requestID(r *http.Request) string {
	id, ok := one(r, "X-Request-Id")
	if ok && id != "" && len(id) <= 64 && strings.IndexFunc(id, func(c rune) bool { return !requestIDChars(c) }) < 0 {
		return id
	}
	return uuidx.New4()
}

// parseContract applies the header contract. It returns a reason (never sent to the client) when the request
// must be refused with 403; c is filled as far as it got so the audit row can record what arrived.
func (s *Server) parseContract(r *http.Request) (c *contract, reason string) {
	c = &contract{reqID: requestID(r), claimed: map[string]string{}}
	if v, ok := one(r, "X-Real-IP"); ok {
		if ip := net.ParseIP(strings.TrimSpace(v)); ip != nil {
			c.ip = ip.String()
		}
	}
	for _, h := range []string{"X-Client-Serial", "X-Client-Subject", "X-Client-Issuer", "X-Forwarded-For", "X-Client-Fingerprint"} {
		if v := r.Header.Get(h); v != "" {
			c.claimed[h] = clean(v, 256)
		}
	}
	if v, ok := r.Header["X-Piko-Tenant-Id"]; ok {
		t := ""
		if len(v) == 1 {
			t = v[0]
		} else {
			t = "\x00ambiguous"
		}
		c.tenantHdr = &t
	}
	if v, ok := r.Header["X-Piko-Endpoint-Id"]; ok {
		t := ""
		if len(v) == 1 {
			t = v[0]
		} else {
			t = "\x00ambiguous"
		}
		c.endpointHdr = &t
	}
	if v, ok := one(r, "X-Client-Verify"); !ok || v != "SUCCESS" {
		return c, rVerify
	}
	raw, ok := one(r, "X-Client-Cert")
	if !ok || raw == "" {
		return c, rCertMissing
	}
	cert, err := certid.ParseCertificateHeader(raw)
	if err != nil {
		return c, rCertMalformed
	}
	id, err := certid.FromCertificate(cert)
	if err != nil {
		return c, rCertMalformed
	}
	c.cert, c.id = cert, id
	cl, ok := one(r, "X-Piko-Cluster")
	if !ok || cl == "" {
		return c, rClusterMissing
	}
	aud, ok := s.Cfg.ClusterAudience(cl)
	if !ok {
		return c, rClusterUnknown
	}
	c.cluster, c.aud = cl, aud
	return c, ""
}

// auditDetails builds the common details: the certificate identity computed from the PEM, and what the headers
// claimed (T-02: both are recorded; only the PEM decides).
func (c *contract) auditDetails(extra map[string]any) map[string]any {
	d := map[string]any{}
	if c.cert != nil {
		d["cert_issuer_id"], d["cert_serial"] = c.id.IssuerID, c.id.Serial
		d["cert_fingerprint_prefix"] = hexPrefix(c.id.Fingerprint, 8)
	}
	if c.cluster != "" {
		d["cluster"] = c.cluster
	}
	if len(c.claimed) > 0 {
		d["claimed_headers"] = c.claimed
	}
	for k, v := range extra {
		d[k] = v
	}
	return d
}

func hexPrefix(b []byte, n int) string {
	const hexd = "0123456789abcdef"
	if len(b) > n {
		b = b[:n]
	}
	out := make([]byte, 0, 2*len(b))
	for _, x := range b {
		out = append(out, hexd[x>>4], hexd[x&0x0f])
	}
	return string(out)
}

// outcome is how a request ended, for audit, logs and metrics.
type outcome struct {
	action   string // token.issue | enroll
	status   int
	reason   string // reason code for audit (not sent to the client)
	agentID  string
	tenantID string
	details  map[string]any
	body     string // overrides the fixed body (the enroll 409 carries agent_kind)
}

// refuse answers a failing request: it counts the failure against the limiter keys, writes the denial audit row
// (best effort: a refusal is a refusal even if its audit row fails) and sends the fixed body, or 429.
func (s *Server) refuse(w http.ResponseWriter, r *http.Request, c *contract, o outcome, keys ...string) {
	now := s.Clock.Now().UTC()
	status := o.status
	limited := false
	var retry time.Duration
	if status == http.StatusBadRequest || status == http.StatusUnauthorized || status == http.StatusForbidden {
		limited, retry = s.lim.failure(keys...)
	}
	if limited {
		status = http.StatusTooManyRequests
		secs := int(retry.Seconds() + 0.999)
		if secs < 1 {
			secs = 1
		}
		w.Header().Set("Retry-After", strconv.Itoa(secs))
		s.count(o.action, "rate_limited")
	} else {
		s.audit(r.Context(), c, o, "denied", now)
		s.count(o.action, denyMetric(status))
	}
	s.Log.Info("edge request refused", obs.FieldComponent, "edge", obs.FieldRequestID, c.reqID, obs.FieldResult, "denied",
		obs.FieldReasonCode, o.reason, obs.FieldAgentID, o.agentID, obs.FieldTenant, o.tenantID, "status", status)
	body := ""
	if status == o.status {
		body = o.body
	}
	writeFixed(w, status, body)
}

func denyMetric(status int) string {
	switch status {
	case http.StatusUnauthorized:
		return obs.DenyCredential
	case http.StatusForbidden:
		return obs.DenyForbidden
	case http.StatusBadRequest:
		return obs.DenyBadRequest
	case http.StatusConflict:
		return "conflict"
	default:
		return obs.DenyUnavail
	}
}

func (s *Server) count(action, result string) {
	if s.Metrics == nil {
		return
	}
	if action == "enroll" {
		switch result {
		case obs.DenyCredential:
			result = "invalid_key"
		case obs.DenyForbidden:
			result = "forbidden"
		case obs.DenyBadRequest:
			result = "bad_request"
		case obs.DenyUnavail:
			result = "unavailable"
		}
		s.Metrics.Enrollments.WithLabelValues(result).Inc()
		return
	}
	switch result {
	case "conflict":
		result = obs.DenyForbidden
	}
	s.Metrics.TokensDenied.WithLabelValues(result).Inc()
}

// audit writes an audit row outside any transaction (denials). A failure is counted and logged.
func (s *Server) audit(ctx context.Context, c *contract, o outcome, result string, now time.Time) error {
	row := store.AuditRow{At: now, RequestID: c.reqID, Actor: "agent", Action: o.action, Result: result, ReasonCode: o.reason,
		TenantID: o.tenantID, AgentID: o.agentID, SourceIP: c.ip, Details: c.auditDetails(o.details)}
	actx, cancel := context.WithTimeout(context.WithoutCancel(ctx), 3*time.Second)
	defer cancel()
	err := store.InsertAudit(actx, s.DB.Pool, row)
	if err != nil {
		s.auditFailed()
		s.Log.Error("audit write failed", obs.FieldComponent, "edge", obs.FieldRequestID, c.reqID)
	}
	return err
}

func (s *Server) auditFailed() {
	if s.Metrics != nil {
		s.Metrics.AuditFailures.Inc()
	}
}

func (s *Server) limitKeys(c *contract, presented string, agentID string) []string {
	src := c.ip
	if src == "" {
		src = "unknown"
	}
	keys := []string{"src|" + src + "|" + credentialPrefix(presented)}
	if agentID != "" {
		keys = append(keys, "agent|"+agentID)
	}
	return keys
}

// credentialPrefix is the part of a presented secret used as a limiter key (never logged).
func credentialPrefix(s string) string {
	if len(s) > 12 {
		return s[:12]
	}
	return s
}

func bearer(r *http.Request) string {
	v, ok := one(r, "Authorization")
	if !ok {
		return ""
	}
	const p = "Bearer "
	if len(v) < len(p) || !strings.EqualFold(v[:len(p)], p) {
		return ""
	}
	return strings.TrimSpace(v[len(p):])
}

// readBody reads a small optional JSON body into v (unknown fields ignored). It returns false on a malformed body.
func readBody(w http.ResponseWriter, r *http.Request, v any) (ok bool, tooLarge bool) {
	body := http.MaxBytesReader(w, r.Body, 4<<10)
	dec := json.NewDecoder(body)
	err := dec.Decode(v)
	if err == nil {
		if _, err2 := dec.Token(); err2 == nil {
			return false, false // trailing data
		}
		return true, false
	}
	if err.Error() == "EOF" {
		return true, false // no body
	}
	var mbe *http.MaxBytesError
	if asMaxBytes(err, &mbe) {
		return false, true
	}
	return false, false
}

func asMaxBytes(err error, target **http.MaxBytesError) bool {
	for err != nil {
		if e, ok := err.(*http.MaxBytesError); ok {
			*target = e
			return true
		}
		u, ok := err.(interface{ Unwrap() error })
		if !ok {
			return false
		}
		err = u.Unwrap()
	}
	return false
}
