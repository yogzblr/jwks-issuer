// Package service implements the /internal/v1 API on the service listener: tenants, endpoints, agents,
// enrollment keys, the certificate registry, keys and audit. Every change and its audit row are one transaction,
// so an audit failure rolls the change back (fail closed). Every response carries Cache-Control: no-store.
package service

import (
	"context"
	"crypto/tls"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net"
	"net/http"
	"regexp"
	"sort"
	"strings"
	"time"

	"github.com/jackc/pgx/v5"

	"github.com/yogzblr/jwks-issuer/issuer/internal/clock"
	"github.com/yogzblr/jwks-issuer/issuer/internal/config"
	"github.com/yogzblr/jwks-issuer/issuer/internal/events"
	"github.com/yogzblr/jwks-issuer/issuer/internal/keyring"
	"github.com/yogzblr/jwks-issuer/issuer/internal/store"
	"github.com/yogzblr/jwks-issuer/issuer/internal/uuidx"
)

// KeyLister exposes the published keys (read only in session 2).
type KeyLister interface{ Keys() []keyring.Key }

// Server is the service API.
type Server struct {
	DB     *store.DB
	Cfg    *config.Config
	Clock  clock.Clock
	Events *events.Recorder
	Log    *slog.Logger
	Keys   KeyLister
	// KeyOps carries the key rotation and removal operations (session 4); nil answers 501 until wired.
	KeyOps KeyOps

	mesh  *struct{}
	mtls  *mtlsAuth
	fixed *Principal // break-glass: every request is this principal
	mux   *http.ServeMux
}

// New builds the server and its routes. In mtls mode the certificate, CA and client mapping files must be readable.
func New(s Server) (*Server, error) {
	if s.Clock == nil {
		s.Clock = clock.Real{}
	}
	if s.Log == nil {
		s.Log = slog.Default()
	}
	switch s.Cfg.ServiceAuth {
	case "mtls":
		a, err := newMTLSAuth(s.Cfg.ServiceTLSCertFile, s.Cfg.ServiceTLSKeyFile, s.Cfg.ServiceClientCAFile, s.Cfg.ServiceClientsFile, s.Log)
		if err != nil {
			return nil, err
		}
		s.mtls = a
	default:
		s.mesh = &struct{}{}
	}
	s.routes()
	return &s, nil
}

// BreakGlass returns a server for the break-glass listener (loopback only, reached with kubectl port-forward):
// every request is the principal "breakglass" holding only the admin scope, so the admin routes work and the
// certificate registry writes (cert-registry) do not. It shares the database and writes audit rows as "breakglass".
func (s *Server) BreakGlass() *Server {
	c := *s
	c.fixed = &Principal{Name: "breakglass", Scopes: map[string]bool{ScopeAdmin: true}}
	c.mesh, c.mtls = nil, nil
	c.routes()
	return &c
}

// TLSConfig returns the listener TLS configuration in mtls mode and nil in mesh mode.
func (s *Server) TLSConfig() *tls.Config {
	if s.mtls == nil {
		return nil
	}
	return s.mtls.tlsConfig()
}

// Handler is the root handler of the service listener.
func (s *Server) Handler() http.Handler { return http.HandlerFunc(s.serve) }

// apiErr is an error with an HTTP status and a stable code.
type apiErr struct {
	status int
	code   string
	msg    string
}

func (e *apiErr) Error() string { return e.code + ": " + e.msg }

func bad(code, msg string) *apiErr { return &apiErr{http.StatusBadRequest, code, msg} }
func notFound(what string) *apiErr {
	return &apiErr{http.StatusNotFound, "not_found", what + " not found"}
}
func conflict(code, msg string) *apiErr { return &apiErr{http.StatusConflict, code, msg} }

// call is one request in flight.
type call struct {
	w     http.ResponseWriter
	r     *http.Request
	p     Principal
	reqID string
	now   time.Time
	s     *Server
}

type route struct {
	method  string
	pattern string
	scopes  []string // any of
	h       func(c *call) error
}

func (s *Server) routes() {
	s.mux = http.NewServeMux()
	var rs []route
	add := func(method, pattern string, scopes []string, h func(*call) error) {
		rs = append(rs, route{method, pattern, scopes, h})
	}
	admin := []string{ScopeAdmin}
	enroll := []string{ScopeEnrollAdmin, ScopeAdmin}
	reg := []string{ScopeCertRegistry}
	regRead := []string{ScopeCertRegistry, ScopeAdmin}
	const v = "/internal/v1"

	add("POST", v+"/tenants", admin, s.createTenant)
	add("GET", v+"/tenants", admin, s.listTenants)
	add("GET", v+"/tenants/{id}", admin, s.getTenant)
	add("PATCH", v+"/tenants/{id}", admin, s.patchTenant)
	add("POST", v+"/tenants/{id}/revoke-all", admin, s.revokeAllTenant)

	add("POST", v+"/endpoints", admin, s.createEndpoint)
	add("GET", v+"/endpoints", admin, s.listEndpoints)
	add("GET", v+"/endpoints/{id}", admin, s.getEndpoint)
	add("PATCH", v+"/endpoints/{id}", admin, s.patchEndpoint)

	add("GET", v+"/agents", admin, s.listAgents)
	add("GET", v+"/agents/{id}", admin, s.getAgent)
	add("PATCH", v+"/agents/{id}", admin, s.patchAgent)
	add("PUT", v+"/agents/{id}/endpoints", admin, s.putAgentEndpoints)
	add("POST", v+"/agents/{id}/rotate-credential", admin, s.rotateCredential)
	add("POST", v+"/agents/{id}/reset-enrollment", admin, s.resetEnrollment)

	add("POST", v+"/enrollment-tokens", enroll, s.createEnrollmentToken)
	add("GET", v+"/enrollment-tokens", enroll, s.listEnrollmentTokens)
	add("GET", v+"/enrollment-tokens/{id}", enroll, s.getEnrollmentToken)
	add("DELETE", v+"/enrollment-tokens/{id}", enroll, s.revokeEnrollmentToken)

	add("POST", v+"/client-certs", reg, s.createClientCert)
	add("GET", v+"/client-certs/{issuer_id}/{serial}", regRead, s.getClientCert)
	add("PATCH", v+"/client-certs/{issuer_id}/{serial}", reg, s.patchClientCert)

	add("GET", v+"/keys", admin, s.listKeys)
	add("POST", v+"/keys/rotate", admin, s.rotateKey)
	add("POST", v+"/keys/{kid}/remove", admin, s.removeKey)
	add("GET", v+"/audit", admin, s.listAudit)

	allowed := map[string][]string{}
	for _, r := range rs {
		r := r
		s.mux.HandleFunc(r.method+" "+r.pattern, func(w http.ResponseWriter, req *http.Request) { s.dispatch(w, req, r) })
		allowed[r.pattern] = append(allowed[r.pattern], r.method)
	}
	for pattern, methods := range allowed {
		sort.Strings(methods)
		allow := strings.Join(methods, ", ")
		s.mux.HandleFunc(pattern, func(w http.ResponseWriter, req *http.Request) {
			w.Header().Set("Allow", allow)
			writeJSON(w, http.StatusMethodNotAllowed, errBody("method_not_allowed", "method not allowed"))
		})
	}
	s.mux.HandleFunc("/", func(w http.ResponseWriter, req *http.Request) {
		writeJSON(w, http.StatusNotFound, errBody("not_found", "no such route"))
	})
}

var reqIDRe = regexp.MustCompile(`^[A-Za-z0-9._-]{1,64}$`)

// serve sets the headers every response carries, then routes.
func (s *Server) serve(w http.ResponseWriter, r *http.Request) {
	h := w.Header()
	h.Set("Cache-Control", "no-store")
	h.Set("Content-Type", "application/json")
	h.Set("X-Content-Type-Options", "nosniff")
	defer func() {
		if rec := recover(); rec != nil {
			s.Log.Error("panic in service handler", "component", "service", "panic", fmt.Sprint(rec))
			writeJSON(w, http.StatusInternalServerError, errBody("internal", "internal error"))
		}
	}()
	s.mux.ServeHTTP(w, r)
}

func (s *Server) dispatch(w http.ResponseWriter, r *http.Request, rt route) {
	reqID := r.Header.Get("X-Request-Id")
	if !reqIDRe.MatchString(reqID) {
		reqID = uuidx.New4()
	}
	w.Header().Set("X-Request-Id", reqID)
	p, ok := s.authenticate(r)
	if !ok {
		s.Log.Warn("service request refused: no principal", "component", "service", "request_id", reqID, "route", rt.method+" "+rt.pattern)
		writeJSON(w, http.StatusUnauthorized, errBody("unauthorized", "no valid client identity"))
		return
	}
	if !p.Has(rt.scopes...) {
		s.Log.Warn("service request refused: scope", "component", "service", "request_id", reqID, "principal", p.Name, "route", rt.method+" "+rt.pattern)
		writeJSON(w, http.StatusForbidden, errBody("forbidden", "the principal lacks the scope for this route"))
		return
	}
	c := &call{w: w, r: r, p: p, reqID: reqID, now: s.Clock.Now().UTC(), s: s}
	err := rt.h(c)
	status := 0
	if err != nil {
		status = s.fail(c, err)
	}
	s.Log.Info("service request", "component", "service", "request_id", reqID, "principal", p.Name, "route", rt.method+" "+rt.pattern, "status", status)
}

// authenticate returns the principal. In mesh mode the sidecar is trusted: every route is open to what reaches
// the listener, and the Istio AuthorizationPolicy decides who that is. The XFCC URI (if any) names the actor.
func (s *Server) authenticate(r *http.Request) (Principal, bool) {
	if s.fixed != nil {
		return *s.fixed, true
	}
	if s.mtls != nil {
		return s.mtls.principal(r.TLS)
	}
	name := "mesh"
	if x := r.Header.Get("X-Forwarded-Client-Cert"); x != "" {
		for _, part := range strings.FieldsFunc(x, func(r rune) bool { return r == ';' || r == ',' }) {
			if strings.HasPrefix(part, "URI=") && len(part) < 200 && reqIDRe.MatchString(strings.NewReplacer(":", "", "/", "").Replace(part[4:])) {
				name = part[4:]
				break
			}
		}
	}
	return Principal{Name: name, Scopes: map[string]bool{ScopeAdmin: true, ScopeEnrollAdmin: true, ScopeCertRegistry: true}}, true
}

// fail writes an error response for err and returns the status.
func (s *Server) fail(c *call, err error) int {
	var ae *apiErr
	var ep *store.EndpointProblem
	switch {
	case errors.As(err, &ae):
	case errors.As(err, &ep):
		status := http.StatusBadRequest
		if ep.Reason == "conflict" {
			status = http.StatusConflict
		}
		ae = &apiErr{status, "endpoint_" + ep.Reason, ep.Error()}
	case errors.Is(err, store.ErrNotFound):
		ae = &apiErr{http.StatusNotFound, "not_found", "not found"}
	case errors.Is(err, store.ErrConflict):
		ae = &apiErr{http.StatusConflict, "already_exists", "already exists or conflicts with existing data"}
	case errors.Is(err, store.ErrInvalid):
		ae = &apiErr{http.StatusBadRequest, "invalid", "invalid value or reference"}
	case store.Unavailable(err):
		s.Log.Error("database unavailable", "component", "service", "request_id", c.reqID)
		ae = &apiErr{http.StatusServiceUnavailable, "unavailable", "database unavailable; nothing was changed"}
	default:
		s.Log.Error("service error", "component", "service", "request_id", c.reqID, "error", err.Error())
		ae = &apiErr{http.StatusInternalServerError, "internal", "internal error"}
	}
	writeJSON(c.w, ae.status, errBody(ae.code, ae.msg))
	return ae.status
}

func errBody(code, msg string) map[string]string {
	return map[string]string{"error": code, "message": msg}
}

func writeJSON(w http.ResponseWriter, status int, v any) {
	w.Header().Set("Content-Type", "application/json")
	w.Header().Set("Cache-Control", "no-store")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(v)
}

func (c *call) json(status int, v any) { writeJSON(c.w, status, v) }

// decode reads a JSON body strictly (unknown fields and trailing data are errors).
func (c *call) decode(v any) error {
	ct := c.r.Header.Get("Content-Type")
	if ct != "" && !strings.HasPrefix(strings.ToLower(ct), "application/json") {
		return &apiErr{http.StatusUnsupportedMediaType, "unsupported_media_type", "send application/json"}
	}
	body := http.MaxBytesReader(c.w, c.r.Body, 64<<10)
	dec := json.NewDecoder(body)
	dec.DisallowUnknownFields()
	if err := dec.Decode(v); err != nil {
		if errors.Is(err, io.EOF) {
			return bad("invalid_body", "a JSON body is required")
		}
		var mbe *http.MaxBytesError
		if errors.As(err, &mbe) {
			return &apiErr{http.StatusRequestEntityTooLarge, "too_large", "body too large"}
		}
		return bad("invalid_body", "the body is not valid for this route")
	}
	if _, err := dec.Token(); !errors.Is(err, io.EOF) {
		return bad("invalid_body", "unexpected data after the JSON value")
	}
	return nil
}

func (c *call) sourceIP() string {
	h, _, err := net.SplitHostPort(c.r.RemoteAddr)
	if err != nil {
		return c.r.RemoteAddr
	}
	return h
}

// change runs fn and the audit insert in one transaction. fn fills the audit row (action, tenant, agent, details).
// If the audit insert fails the whole change is rolled back and the caller sees 503.
func (c *call) change(fn func(tx pgx.Tx, a *store.AuditRow) error) (store.AuditRow, error) {
	a := store.AuditRow{At: c.now, RequestID: c.reqID, Actor: c.p.Name, Result: "ok", SourceIP: c.sourceIP(), Details: map[string]any{}}
	ctx, cancel := context.WithTimeout(c.r.Context(), 10*time.Second)
	defer cancel()
	err := c.s.DB.InTx(ctx, func(tx pgx.Tx) error {
		if err := fn(tx, &a); err != nil {
			return err
		}
		if err := store.InsertAudit(ctx, tx, a); err != nil {
			c.s.Log.Error("audit write failed; change rolled back", "component", "service", "request_id", c.reqID, "error", err.Error())
			return &apiErr{http.StatusServiceUnavailable, "audit_unavailable", "the audit record could not be written; nothing was changed"}
		}
		return nil
	})
	if err == nil {
		c.s.Events.Emit(a.Action, map[string]any{"tenant_id": a.TenantID, "agent_id": a.AgentID, "actor": a.Actor})
	}
	return a, err
}

func (c *call) read(fn func(ctx context.Context, q store.Querier) error) error {
	ctx, cancel := context.WithTimeout(c.r.Context(), 10*time.Second)
	defer cancel()
	return fn(ctx, c.s.DB.Pool)
}

func (c *call) ctx() context.Context { return c.r.Context() }
