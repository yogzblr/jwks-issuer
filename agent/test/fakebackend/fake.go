// Package fakebackend is the configurable fake edge: it answers /v1/token and /v1/enroll under any
// path prefix, records every request (path, headers, body, client certificate), and can script 200,
// 401, JSON 403, non-JSON 403, 409, 429, 5xx and slow answers. It stands in for NGINX plus the
// issuer in the agent's tests.
package fakebackend

import (
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"encoding/hex"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"regexp"
	"strings"
	"sync"
	"testing"
	"time"
)

// Request is one recorded request.
type Request struct {
	Method, Path string
	Header       http.Header
	Body         []byte
	ClientSerial string // hex of the first client certificate offered, "" if none
	Time         time.Time
}

// Response scripts one answer. Zero ContentType means application/json.
type Response struct {
	Status      int
	ContentType string
	Body        string
	Delay       time.Duration
	RetryAfter  string
}

// Fake is the fake edge.
type Fake struct {
	Server *httptest.Server
	URL    string // base URL without a path

	// Lifetime of tokens minted by the default handler.
	Lifetime time.Duration
	// AgentKind returned with a 409 ("single" or "replicated").
	AgentKind string
	// Minter, when set, produces the access token and its expiry for the default handlers (for
	// example a real JWT that a real Piko server accepts). Default: an opaque fake token.
	Minter func() (token string, exp time.Time)
	// RealTenant, when set, makes /v1/token behave like the real issuer: a present X-Piko-Tenant-Id
	// that differs from it is answered 403 {"error":"tenant_header_mismatch"} (enroll never compares).
	RealTenant string
	// TokenHook, when set and returning non-nil, replaces the default token answer.
	TokenHook func(r *Request) *Response
	// EnrollHook, when set and returning non-nil, replaces the default enroll answer.
	EnrollHook func(r *Request) *Response

	mu         sync.Mutex
	reqs       []Request
	creds      map[string]bool // valid pkc_ credentials
	keys       map[string]bool // enrollment keys: value = already used
	enrolled   map[string]string
	revoked    bool
	tokenSeq   int
	enrollN    int
	TokenCalls int
}

var uuidRe = regexp.MustCompile(`^[0-9a-f]{8}-[0-9a-f]{4}-4[0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}$`)

// New starts a plain HTTP fake (the agent needs --allow-insecure-piko to use it).
func New(t testing.TB) *Fake { return start(t, nil) }

// NewTLS starts an HTTPS fake with the given server certificate. When clientCA is not nil, client
// certificates are requested and verified if offered (a missing one is allowed, so tests can
// observe "no certificate offered"); the serial of an offered certificate is recorded.
func NewTLS(t testing.TB, certPEM, keyPEM, clientCA []byte) *Fake {
	cert, err := tls.X509KeyPair(certPEM, keyPEM)
	if err != nil {
		t.Fatal(err)
	}
	cfg := &tls.Config{Certificates: []tls.Certificate{cert}, MinVersion: tls.VersionTLS12}
	if clientCA != nil {
		pool := x509.NewCertPool()
		pool.AppendCertsFromPEM(clientCA)
		cfg.ClientCAs = pool
		cfg.ClientAuth = tls.VerifyClientCertIfGiven
	}
	return start(t, cfg)
}

func start(t testing.TB, cfg *tls.Config) *Fake {
	f := &Fake{
		Lifetime: 30 * time.Second, AgentKind: "single",
		creds: map[string]bool{}, keys: map[string]bool{}, enrolled: map[string]string{},
	}
	srv := httptest.NewUnstartedServer(http.HandlerFunc(f.handle))
	if cfg != nil {
		srv.TLS = cfg
		srv.StartTLS()
	} else {
		srv.Start()
	}
	f.Server, f.URL = srv, srv.URL
	t.Cleanup(srv.Close)
	return f
}

// AddCredential registers a valid long-lived credential.
func (f *Fake) AddCredential(c string) { f.mu.Lock(); f.creds[c] = true; f.mu.Unlock() }

// AddEnrollKey registers a one-time enrollment key.
func (f *Fake) AddEnrollKey(k string) { f.mu.Lock(); f.keys[k] = false; f.mu.Unlock() }

// SetRevoked makes the default token handler answer a JSON 403.
func (f *Fake) SetRevoked(v bool) { f.mu.Lock(); f.revoked = v; f.mu.Unlock() }

// Requests returns a copy of all recorded requests.
func (f *Fake) Requests() []Request {
	f.mu.Lock()
	defer f.mu.Unlock()
	return append([]Request(nil), f.reqs...)
}

// Count returns how many recorded requests have a path ending in suffix.
func (f *Fake) Count(suffix string) int {
	n := 0
	for _, r := range f.Requests() {
		if strings.HasSuffix(r.Path, suffix) {
			n++
		}
	}
	return n
}

// Enrollments returns the number of successful (200) enrollments.
func (f *Fake) Enrollments() int { f.mu.Lock(); defer f.mu.Unlock(); return f.enrollN }

func write(w http.ResponseWriter, r *Response) {
	if r.Delay > 0 {
		time.Sleep(r.Delay)
	}
	ct := r.ContentType
	if ct == "" {
		ct = "application/json"
	}
	w.Header().Set("Content-Type", ct)
	w.Header().Set("Cache-Control", "no-store")
	if r.RetryAfter != "" {
		w.Header().Set("Retry-After", r.RetryAfter)
	}
	w.WriteHeader(r.Status)
	_, _ = io.WriteString(w, r.Body)
}

func jsonResp(status int, body string) *Response { return &Response{Status: status, Body: body} }

func (f *Fake) handle(w http.ResponseWriter, req *http.Request) {
	body, _ := io.ReadAll(io.LimitReader(req.Body, 1<<20))
	rec := Request{Method: req.Method, Path: req.URL.Path, Header: req.Header.Clone(), Body: body, Time: time.Now()}
	if req.TLS != nil && len(req.TLS.PeerCertificates) > 0 {
		rec.ClientSerial = req.TLS.PeerCertificates[0].SerialNumber.Text(16)
	}
	f.mu.Lock()
	f.reqs = append(f.reqs, rec)
	f.mu.Unlock()

	if req.Method != http.MethodPost {
		write(w, &Response{Status: 405, ContentType: "text/html", Body: "<html>405</html>"})
		return
	}
	var resp *Response
	switch {
	case strings.HasSuffix(req.URL.Path, "/v1/token"):
		if f.TokenHook != nil {
			resp = f.TokenHook(&rec)
		}
		if resp == nil {
			resp = f.defaultToken(&rec)
		}
	case strings.HasSuffix(req.URL.Path, "/v1/enroll"):
		if f.EnrollHook != nil {
			resp = f.EnrollHook(&rec)
		}
		if resp == nil {
			resp = f.defaultEnroll(&rec)
		}
	default:
		resp = &Response{Status: 404, ContentType: "text/html", Body: "<html>404</html>"}
	}
	write(w, resp)
}

func bearer(r *Request) string { return strings.TrimPrefix(r.Header.Get("Authorization"), "Bearer ") }

func (f *Fake) mintBody() string {
	f.tokenSeq++
	exp := time.Now().Add(f.Lifetime).UTC()
	tok := "fake." + hex.EncodeToString([]byte{byte(f.tokenSeq >> 8), byte(f.tokenSeq)}) + ".jwt"
	if f.Minter != nil {
		tok, exp = f.Minter()
		exp = exp.UTC()
	}
	b, _ := json.Marshal(map[string]any{
		"access_token": tok,
		"token_type":   "Bearer", "expires_at": exp.Format(time.RFC3339), "expires_in": int(time.Until(exp).Round(time.Second).Seconds()),
	})
	return string(b)
}

func (f *Fake) defaultToken(r *Request) *Response {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.TokenCalls++
	if !f.creds[bearer(r)] {
		return jsonResp(401, `{"error":"unauthorized"}`)
	}
	if f.revoked {
		return jsonResp(403, `{"error":"forbidden"}`)
	}
	if v, ok := r.Header["X-Piko-Tenant-Id"]; ok && f.RealTenant != "" && (len(v) != 1 || v[0] != f.RealTenant) {
		return jsonResp(403, `{"error":"tenant_header_mismatch"}`)
	}
	return jsonResp(200, f.mintBody())
}

func (f *Fake) defaultEnroll(r *Request) *Response {
	f.mu.Lock()
	defer f.mu.Unlock()
	used, ok := f.keys[bearer(r)]
	if !ok {
		return jsonResp(401, `{"error":"unauthorized"}`)
	}
	var b struct {
		UUID string `json:"agent_uuid"`
	}
	if json.Unmarshal(r.Body, &b) != nil || !uuidRe.MatchString(b.UUID) {
		return jsonResp(400, `{"error":"bad_request"}`)
	}
	// One certificate is one agent (D-15). Without TLS the "certificate" is the empty string.
	if _, done := f.enrolled[r.ClientSerial]; done {
		return jsonResp(409, `{"error":"already_enrolled","agent_kind":"`+f.AgentKind+`"}`)
	}
	if used {
		return jsonResp(401, `{"error":"unauthorized"}`)
	}
	f.keys[bearer(r)] = true
	f.enrolled[r.ClientSerial] = b.UUID
	f.enrollN++
	raw := make([]byte, 12)
	_, _ = rand.Read(raw)
	cred := "pkc_" + hex.EncodeToString(raw)
	f.creds[cred] = true
	var tb map[string]any
	_ = json.Unmarshal([]byte(f.mintBody()), &tb)
	tb["agent_id"], tb["tenant_id"], tb["agent_kind"], tb["credential"] = b.UUID, "payments", f.AgentKind, cred
	out, _ := json.Marshal(tb)
	return jsonResp(200, string(out))
}
