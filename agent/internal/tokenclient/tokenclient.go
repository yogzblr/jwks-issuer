// Package tokenclient calls the edge-facing token and enrollment endpoints. It never talks to
// the issuer directly: the base URL already carries the cluster path (/proxy/<cluster>).
package tokenclient

import (
	"bytes"
	"context"
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"mime"
	"net"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"time"

	"github.com/yogzblr/jwks-issuer/agent/internal/redact"
)

// Kind classifies a failed call.
type Kind int

const (
	KindTransient       Kind = iota // network error, 5xx: retry with backoff
	KindUnauthorized                // 401: bad credential or key
	KindRevoked                     // JSON 403: the issuer refused (revoked or not allowed)
	KindEdge                        // non-JSON 403/400/495/496 or a TLS rejection: certificate problem
	KindRateLimited                 // 429
	KindAlreadyEnrolled             // 409 on /v1/enroll
	KindBadRequest                  // JSON 400
	KindOther                       // anything else unexpected
)

func (k Kind) String() string {
	return [...]string{"transient", "unauthorized", "revoked", "edge", "rate_limited", "already_enrolled", "bad_request", "other"}[k]
}

// Error is a classified failure. Its text never contains a body, a credential or a token.
type Error struct {
	Kind       Kind
	Status     int           // HTTP status, 0 for a transport error
	RetryAfter time.Duration // 429 only
	AgentKind  string        // 409 only: "single" or "replicated"
	msg        string
}

func (e *Error) Error() string { return e.msg }

// Token is a minted access token. Deadline is on the monotonic clock from the moment of receipt.
type Token struct {
	Access     redact.Secret
	ReceivedAt time.Time
	Lifetime   time.Duration
	Deadline   time.Time
	Disagreed  bool // expires_in and expires_at disagreed by more than 60 s; expires_in was used
}

// Credentials supplies the long-lived credential. Get(refresh=false) may return a cached value;
// refresh=true must re-read the source (used after a 401).
type Credentials interface {
	Get(ctx context.Context, refresh bool) (redact.Secret, error)
}

// Client posts to /v1/token and /v1/enroll.
type Client struct {
	BaseURL string // no trailing slash, includes /proxy/<cluster>
	// EndpointID is the Piko endpoint the agent registers; sent as the informational X-Piko-Endpoint-Id
	// (the issuer cross-checks it against the agent's assigned endpoints; never authority).
	// The client never sends X-Piko-Tenant-Id: --tenant-id is the Piko selector, not the customer
	// tenant, and the issuer answers 403 tenant_header_mismatch when the header differs from the
	// agent's registry tenant (K-4). It never sends X-Client-* or X-Piko-Cluster either.
	EndpointID string
	HTTP       *http.Client
	Creds      Credentials
	Log        *slog.Logger
	Now        func() time.Time // wall clock for expires_at, tests

}

// skew guard subtracted from the lifetime.
const skew = time.Second

// NewHTTPClient builds the HTTP client: connect timeout 5 s, total 15 s, no redirects (the
// Authorization header must never follow one), shared TLS config, proxy per request.
func NewHTTPClient(tlsCfg *tls.Config, proxy func(*url.URL) (*url.URL, error)) *http.Client {
	tr := &http.Transport{
		TLSClientConfig:     tlsCfg,
		DialContext:         (&net.Dialer{Timeout: 5 * time.Second}).DialContext,
		TLSHandshakeTimeout: 5 * time.Second,
		// Token calls are minutes apart: a fresh connection each time means a renewed certificate is
		// offered at once and no idle connection lingers (or holds a proxy slot).
		DisableKeepAlives: true,
	}
	if proxy != nil {
		tr.Proxy = func(r *http.Request) (*url.URL, error) { return proxy(r.URL) }
	}
	return &http.Client{
		Transport:     tr,
		Timeout:       15 * time.Second,
		CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse },
	}
}

func (c *Client) now() time.Time {
	if c.Now != nil {
		return c.Now()
	}
	return time.Now()
}

func (c *Client) log() *slog.Logger {
	if c.Log != nil {
		return c.Log
	}
	return slog.New(slog.NewJSONHandler(io.Discard, nil))
}

// Mint posts to /v1/token with the stored credential. It reads the credential on every call; on
// a 401 it re-reads the source and retries once if the credential changed.
func (c *Client) Mint(ctx context.Context) (Token, error) {
	cred, err := c.Creds.Get(ctx, false)
	if err != nil {
		return Token{}, &Error{Kind: KindOther, msg: "cannot read the credential: " + err.Error()}
	}
	tok, err := c.mintOnce(ctx, cred)
	var e *Error
	if err != nil && errors.As(err, &e) && e.Kind == KindUnauthorized {
		fresh, rerr := c.Creds.Get(ctx, true)
		if rerr == nil && fresh != cred {
			c.log().Info("credential changed on disk after a 401; retrying once with the new one", "component", "tokenclient")
			return c.mintOnce(ctx, fresh)
		}
	}
	return tok, err
}

func (c *Client) mintOnce(ctx context.Context, cred redact.Secret) (Token, error) {
	resp, body, err := c.do(ctx, "/v1/token", cred, nil)
	if err != nil {
		return Token{}, err
	}
	if resp.StatusCode != http.StatusOK {
		return Token{}, classify(resp, body, "token")
	}
	var r tokenBody
	if err := json.Unmarshal(body, &r); err != nil || r.AccessToken.Empty() {
		return Token{}, &Error{Kind: KindOther, Status: resp.StatusCode, msg: "token response is not valid"}
	}
	return c.toToken(r, c.recvTime())
}

type tokenBody struct {
	AccessToken redact.Secret `json:"access_token"`
	TokenType   string        `json:"token_type"`
	ExpiresAt   string        `json:"expires_at"`
	ExpiresIn   int64         `json:"expires_in"`
}

func (c *Client) recvTime() time.Time { return c.now() }

func (c *Client) toToken(r tokenBody, recv time.Time) (Token, error) {
	in := time.Duration(r.ExpiresIn) * time.Second
	d := in
	t := Token{Access: r.AccessToken, ReceivedAt: recv}
	if at, err := time.Parse(time.RFC3339, r.ExpiresAt); err == nil {
		fromAt := at.Sub(recv)
		diff := fromAt - in
		if diff < 0 {
			diff = -diff
		}
		if r.ExpiresIn > 0 && diff > 60*time.Second {
			t.Disagreed = true
			c.log().Warn("expires_at and expires_in disagree by more than 60 s; using expires_in from receipt", "component", "tokenclient")
		} else {
			d = fromAt
		}
	}
	d -= skew
	if d <= 0 {
		return Token{}, &Error{Kind: KindOther, msg: "token response carries no usable lifetime"}
	}
	t.Lifetime = d
	// time.Now() keeps a monotonic reading; Add keeps it. Tests with a fake clock get a plain time.
	t.Deadline = recv.Add(d)
	return t, nil
}

// EnrollResult is the answer of /v1/enroll. The credential is shown only once.
type EnrollResult struct {
	AgentID    string        `json:"agent_id"`
	TenantID   string        `json:"tenant_id"`
	AgentKind  string        `json:"agent_kind"`
	Credential redact.Secret `json:"credential"`
	tokenBody
	Token Token `json:"-"`
}

// Enroll posts the key and the agent UUID to /v1/enroll.
func (c *Client) Enroll(ctx context.Context, key redact.Secret, agentUUID string) (EnrollResult, error) {
	body, _ := json.Marshal(map[string]string{"agent_uuid": agentUUID})
	resp, rb, err := c.do(ctx, "/v1/enroll", key, body)
	if err != nil {
		return EnrollResult{}, err
	}
	if resp.StatusCode != http.StatusOK {
		return EnrollResult{}, classify(resp, rb, "enroll")
	}
	var r EnrollResult
	if err := json.Unmarshal(rb, &r); err != nil || r.Credential.Empty() {
		return EnrollResult{}, &Error{Kind: KindOther, Status: resp.StatusCode, msg: "enroll response is not valid"}
	}
	if !r.AccessToken.Empty() {
		if t, err := c.toToken(r.tokenBody, c.recvTime()); err == nil {
			r.Token = t
		}
	}
	return r, nil
}

func (c *Client) do(ctx context.Context, path string, bearer redact.Secret, body []byte) (*http.Response, []byte, error) {
	var rd io.Reader
	if body != nil {
		rd = bytes.NewReader(body)
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, c.BaseURL+path, rd)
	if err != nil {
		return nil, nil, &Error{Kind: KindOther, msg: "cannot build the request"}
	}
	req.Header.Set("Authorization", "Bearer "+bearer.Reveal())
	req.Header.Set("Accept", "application/json")
	req.Header.Set("Cache-Control", "no-store")
	if body != nil {
		req.Header.Set("Content-Type", "application/json")
	}
	if c.EndpointID != "" {
		req.Header.Set("X-Piko-Endpoint-Id", c.EndpointID)
	}
	resp, err := c.HTTP.Do(req)
	if err != nil {
		if ctx.Err() != nil {
			return nil, nil, ctx.Err()
		}
		return nil, nil, transportError(err)
	}
	defer resp.Body.Close()
	b, err := io.ReadAll(io.LimitReader(resp.Body, 64<<10))
	if err != nil {
		return nil, nil, &Error{Kind: KindTransient, msg: "response unreadable"}
	}
	return resp, b, nil
}

// transportError classifies a failure before any HTTP status: a TLS rejection is a certificate
// problem (reload, back off); everything else is transient. The text never includes the URL.
func transportError(err error) error {
	var ce *tls.CertificateVerificationError
	var ua x509.UnknownAuthorityError
	var ci x509.CertificateInvalidError
	var ae tls.AlertError
	var rh tls.RecordHeaderError
	switch {
	case errors.As(err, &ce), errors.As(err, &ua), errors.As(err, &ci), errors.As(err, &ae), errors.As(err, &rh),
		strings.Contains(err.Error(), "remote error: tls:"):
		return &Error{Kind: KindEdge, msg: "TLS handshake with the edge was rejected (certificate problem)"}
	}
	var ne net.Error
	if errors.As(err, &ne) && ne.Timeout() {
		return &Error{Kind: KindTransient, msg: "network timeout"}
	}
	return &Error{Kind: KindTransient, msg: "network error"}
}

func isJSON(h http.Header) bool {
	mt, _, err := mime.ParseMediaType(h.Get("Content-Type"))
	return err == nil && (mt == "application/json" || strings.HasSuffix(mt, "+json"))
}

func classify(resp *http.Response, body []byte, what string) error {
	e := &Error{Status: resp.StatusCode}
	jsonBody := isJSON(resp.Header)
	var jb struct {
		Error     string `json:"error"`
		AgentKind string `json:"agent_kind"`
	}
	if jsonBody {
		_ = json.Unmarshal(body, &jb)
	}
	switch s := resp.StatusCode; {
	case s == 401:
		e.Kind = KindUnauthorized
	case s == 403 && jsonBody:
		e.Kind = KindRevoked
	case s == 403 || s == 495 || s == 496 || (s == 400 && !jsonBody):
		e.Kind = KindEdge
	case s == 400:
		e.Kind = KindBadRequest
	case s == 409 && what == "enroll":
		e.Kind = KindAlreadyEnrolled
		if jb.AgentKind == "replicated" || jb.AgentKind == "single" {
			e.AgentKind = jb.AgentKind
		}
	case s == 429:
		e.Kind = KindRateLimited
		if n, err := strconv.Atoi(strings.TrimSpace(resp.Header.Get("Retry-After"))); err == nil && n >= 0 && n <= 3600 {
			e.RetryAfter = time.Duration(n) * time.Second
		}
	case s >= 500:
		e.Kind = KindTransient
	default:
		e.Kind = KindOther
	}
	e.msg = fmt.Sprintf("%s: HTTP %d (%s)", what, resp.StatusCode, e.Kind)
	return e
}

// KindOf returns the kind of an error from this package, or KindOther.
func KindOf(err error) Kind {
	var e *Error
	if errors.As(err, &e) {
		return e.Kind
	}
	return KindOther
}
