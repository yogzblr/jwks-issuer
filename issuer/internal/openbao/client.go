// Package openbao is a small OpenBao (Vault API compatible) client over net/http.
//
// No HashiCorp or OpenBao library is used (licence rule). It covers what the issuer needs: Transit sign,
// read, create and rotate for one key, token renewal, and health. Tokens come from a file (re-read when
// it changes and after a 403) or from the kubernetes auth method.
package openbao

import (
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/tls"
	"crypto/x509"
	"encoding/base64"
	"encoding/json"
	"encoding/pem"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"os"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"
)

// Errors returned to callers. Anything wrapping ErrUnavailable maps to HTTP 503 at the issuer.
var (
	ErrUnavailable = errors.New("openbao unavailable")
	ErrDenied      = errors.New("openbao denied the request")
	ErrNotFound    = errors.New("openbao: not found")
	ErrBadResponse = errors.New("openbao: unexpected response")
)

// Observer receives request outcomes for metrics. All methods must be safe for concurrent use.
type Observer interface {
	// Request records one call: op is a fixed name, code the HTTP status (0 for a transport error).
	Request(op string, code int, d time.Duration)
	// Up records the last known reachability.
	Up(up bool)
}

type nopObserver struct{}

func (nopObserver) Request(string, int, time.Duration) {}
func (nopObserver) Up(bool)                            {}

// Options configure a Client.
type Options struct {
	Addr         string
	CACertFile   string
	Mount        string // Transit mount, default "transit"
	Key          string // Transit key name
	Token        TokenSource
	RotateToken  TokenSource // optional; needed for CreateKey and RotateKey
	Observer     Observer
	MaxInflight  int           // bounded concurrency, default 32
	DialTimeout  time.Duration // default 2s
	TotalTimeout time.Duration // default 5s
	// Circuit breaker: after BreakerFailures consecutive failures calls fail fast for BreakerOpenFor.
	BreakerFailures int
	BreakerOpenFor  time.Duration
	Now             func() time.Time
}

// Client talks to one Transit key.
type Client struct {
	base    string
	mount   string
	key     string
	httpc   *http.Client
	tok     TokenSource
	rotTok  TokenSource
	obs     Observer
	sem     chan struct{}
	breaker *breaker
}

// New builds a client. It does not contact the server.
func New(o Options) (*Client, error) {
	if o.Addr == "" || o.Key == "" || o.Token == nil {
		return nil, errors.New("openbao: Addr, Key and Token are required")
	}
	u, err := url.Parse(o.Addr)
	if err != nil || (u.Scheme != "http" && u.Scheme != "https") || u.Host == "" {
		return nil, fmt.Errorf("openbao: bad address %q", o.Addr)
	}
	if o.Mount == "" {
		o.Mount = "transit"
	}
	if o.Observer == nil {
		o.Observer = nopObserver{}
	}
	if o.MaxInflight <= 0 {
		o.MaxInflight = 32
	}
	if o.DialTimeout == 0 {
		o.DialTimeout = 2 * time.Second
	}
	if o.TotalTimeout == 0 {
		o.TotalTimeout = 5 * time.Second
	}
	if o.BreakerFailures == 0 {
		o.BreakerFailures = 5
	}
	if o.BreakerOpenFor == 0 {
		o.BreakerOpenFor = 5 * time.Second
	}
	if o.Now == nil {
		o.Now = time.Now
	}
	tr := &http.Transport{
		DialContext:           (&net.Dialer{Timeout: o.DialTimeout, KeepAlive: 30 * time.Second}).DialContext,
		TLSHandshakeTimeout:   o.DialTimeout,
		MaxIdleConnsPerHost:   o.MaxInflight,
		IdleConnTimeout:       60 * time.Second,
		ResponseHeaderTimeout: o.TotalTimeout,
		ForceAttemptHTTP2:     true,
	}
	if o.CACertFile != "" {
		pemBytes, err := os.ReadFile(o.CACertFile)
		if err != nil {
			return nil, fmt.Errorf("openbao: CA file: %w", err)
		}
		pool := x509.NewCertPool()
		if !pool.AppendCertsFromPEM(pemBytes) {
			return nil, errors.New("openbao: CA file holds no certificate")
		}
		tr.TLSClientConfig = &tls.Config{RootCAs: pool, MinVersion: tls.VersionTLS12}
	}
	return &Client{
		base:    strings.TrimRight(o.Addr, "/"),
		mount:   strings.Trim(o.Mount, "/"),
		key:     o.Key,
		httpc:   &http.Client{Transport: tr, Timeout: o.TotalTimeout},
		tok:     o.Token,
		rotTok:  o.RotateToken,
		obs:     o.Observer,
		sem:     make(chan struct{}, o.MaxInflight),
		breaker: newBreaker(o.BreakerFailures, o.BreakerOpenFor, o.Now),
	}, nil
}

// call performs one request. op is the metric label. ts supplies the token.
// A 403 reloads the token once and retries.
func (c *Client) call(ctx context.Context, ts TokenSource, op, method, path string, body any, out any) error {
	if !c.breaker.allow() {
		c.obs.Request(op, 0, 0)
		return fmt.Errorf("%w: circuit open", ErrUnavailable)
	}
	select {
	case c.sem <- struct{}{}:
		defer func() { <-c.sem }()
	case <-ctx.Done():
		return fmt.Errorf("%w: %v", ErrUnavailable, ctx.Err())
	}
	var raw []byte
	if body != nil {
		var err error
		if raw, err = json.Marshal(body); err != nil {
			return err
		}
	}
	for attempt := 0; ; attempt++ {
		token := ""
		if ts != nil {
			var err error
			if token, err = ts.Token(ctx); err != nil {
				c.breaker.record(false)
				c.obs.Request(op, 0, 0)
				c.obs.Up(false)
				return fmt.Errorf("%w: token: %v", ErrUnavailable, err)
			}
		}
		start := time.Now()
		req, err := http.NewRequestWithContext(ctx, method, c.base+"/v1/"+path, bytes.NewReader(raw))
		if err != nil {
			return err
		}
		if token != "" {
			req.Header.Set("X-Vault-Token", token)
		}
		if raw != nil {
			req.Header.Set("Content-Type", "application/json")
		}
		resp, err := c.httpc.Do(req)
		if err != nil {
			c.breaker.record(false)
			c.obs.Request(op, 0, time.Since(start))
			c.obs.Up(false)
			return fmt.Errorf("%w: %v", ErrUnavailable, scrub(err))
		}
		data, rerr := io.ReadAll(io.LimitReader(resp.Body, 1<<20))
		resp.Body.Close()
		c.obs.Request(op, resp.StatusCode, time.Since(start))
		if rerr != nil {
			c.breaker.record(false)
			c.obs.Up(false)
			return fmt.Errorf("%w: read: %v", ErrUnavailable, rerr)
		}
		switch {
		case resp.StatusCode >= 500 || resp.StatusCode == 429:
			c.breaker.record(false)
			c.obs.Up(false)
			return fmt.Errorf("%w: status %d", ErrUnavailable, resp.StatusCode)
		case resp.StatusCode == http.StatusForbidden:
			c.breaker.record(true) // the server answered
			c.obs.Up(true)
			if attempt == 0 && ts != nil {
				ts.Invalidate()
				continue
			}
			return fmt.Errorf("%w: %s", ErrDenied, apiError(data))
		case resp.StatusCode == http.StatusNotFound:
			c.breaker.record(true)
			c.obs.Up(true)
			return fmt.Errorf("%w: %s", ErrNotFound, apiError(data))
		case resp.StatusCode < 200 || resp.StatusCode > 299:
			c.breaker.record(true)
			c.obs.Up(true)
			return fmt.Errorf("%w: status %d: %s", ErrBadResponse, resp.StatusCode, apiError(data))
		}
		c.breaker.record(true)
		c.obs.Up(true)
		if out != nil && len(data) > 0 {
			if err := json.Unmarshal(data, out); err != nil {
				return fmt.Errorf("%w: %v", ErrBadResponse, err)
			}
		}
		return nil
	}
}

func apiError(data []byte) string {
	var e struct {
		Errors []string `json:"errors"`
	}
	if json.Unmarshal(data, &e) == nil && len(e.Errors) > 0 {
		return strings.Join(e.Errors, "; ")
	}
	return "no detail"
}

// scrub removes the URL (which carries no secret, but is noisy) from transport errors.
func scrub(err error) error {
	var ue *url.Error
	if errors.As(err, &ue) {
		return ue.Err
	}
	return err
}

// Sign signs input with the given key version using sha2-256 and JWS marshaling and returns the raw
// 64-byte r||s signature. It never falls back to anything else.
func (c *Client) Sign(ctx context.Context, version int, input []byte) ([]byte, error) {
	var out struct {
		Data struct {
			Signature string `json:"signature"`
		} `json:"data"`
	}
	err := c.call(ctx, c.tok, "sign", http.MethodPost, c.mount+"/sign/"+c.key, map[string]any{
		"input":                base64.StdEncoding.EncodeToString(input),
		"key_version":          version,
		"hash_algorithm":       "sha2-256",
		"marshaling_algorithm": "jws",
	}, &out)
	if err != nil {
		return nil, err
	}
	return ParseJWSSignature(out.Data.Signature, version)
}

// ParseJWSSignature decodes "vault:v<N>:<unpadded base64url r||s>" and checks the version.
func ParseJWSSignature(s string, wantVersion int) ([]byte, error) {
	parts := strings.SplitN(s, ":", 3)
	if len(parts) != 3 || parts[0] != "vault" || !strings.HasPrefix(parts[1], "v") {
		return nil, fmt.Errorf("%w: signature format", ErrBadResponse)
	}
	v, err := strconv.Atoi(parts[1][1:])
	if err != nil || v != wantVersion {
		return nil, fmt.Errorf("%w: signature made with key version %q, wanted %d", ErrBadResponse, parts[1], wantVersion)
	}
	sig, err := base64.RawURLEncoding.DecodeString(parts[2])
	if err != nil || len(sig) != 64 {
		return nil, fmt.Errorf("%w: signature is not 64 raw bytes", ErrBadResponse)
	}
	return sig, nil
}

// PublicKey is one version of the Transit key.
type PublicKey struct {
	Version   int
	Key       *ecdsa.PublicKey
	CreatedAt time.Time
}

// KeyInfo describes the Transit key.
type KeyInfo struct {
	Type                 string
	LatestVersion        int
	MinAvailableVersion  int
	Exportable           bool
	AllowPlaintextBackup bool
	Versions             []PublicKey // ascending by version; only keys still available
}

// ReadKey reads the key and its public keys.
func (c *Client) ReadKey(ctx context.Context) (*KeyInfo, error) {
	var out struct {
		Data struct {
			Type                 string                     `json:"type"`
			LatestVersion        int                        `json:"latest_version"`
			MinAvailableVersion  int                        `json:"min_available_version"`
			Exportable           bool                       `json:"exportable"`
			AllowPlaintextBackup bool                       `json:"allow_plaintext_backup"`
			Keys                 map[string]json.RawMessage `json:"keys"`
		} `json:"data"`
	}
	if err := c.call(ctx, c.tok, "read_key", http.MethodGet, c.mount+"/keys/"+c.key, nil, &out); err != nil {
		return nil, err
	}
	d := out.Data
	ki := &KeyInfo{Type: d.Type, LatestVersion: d.LatestVersion, MinAvailableVersion: d.MinAvailableVersion,
		Exportable: d.Exportable, AllowPlaintextBackup: d.AllowPlaintextBackup}
	for vs, raw := range d.Keys {
		v, err := strconv.Atoi(vs)
		if err != nil {
			return nil, fmt.Errorf("%w: key version %q", ErrBadResponse, vs)
		}
		var k struct {
			PublicKey    string `json:"public_key"`
			CreationTime string `json:"creation_time"`
		}
		if err := json.Unmarshal(raw, &k); err != nil {
			return nil, fmt.Errorf("%w: key version %d: %v", ErrBadResponse, v, err)
		}
		pk, err := ParseECPublicKeyPEM(k.PublicKey)
		if err != nil {
			return nil, fmt.Errorf("%w: key version %d: %v", ErrBadResponse, v, err)
		}
		t, _ := time.Parse(time.RFC3339Nano, k.CreationTime)
		ki.Versions = append(ki.Versions, PublicKey{Version: v, Key: pk, CreatedAt: t})
	}
	sort.Slice(ki.Versions, func(i, j int) bool { return ki.Versions[i].Version < ki.Versions[j].Version })
	return ki, nil
}

// ParseECPublicKeyPEM parses a PKIX PEM public key and requires EC P-256.
func ParseECPublicKeyPEM(s string) (*ecdsa.PublicKey, error) {
	block, _ := pem.Decode([]byte(s))
	if block == nil {
		return nil, errors.New("not PEM")
	}
	pub, err := x509.ParsePKIXPublicKey(block.Bytes)
	if err != nil {
		return nil, err
	}
	ec, ok := pub.(*ecdsa.PublicKey)
	if !ok || ec.Curve != elliptic.P256() {
		return nil, errors.New("not an EC P-256 key")
	}
	return ec, nil
}

// CreateKey creates the Transit key (non-exportable, no plaintext backup). Needs the rotation token.
func (c *Client) CreateKey(ctx context.Context) error {
	if c.rotTok == nil {
		return errors.New("openbao: no rotation token configured")
	}
	return c.call(ctx, c.rotTok, "create_key", http.MethodPost, c.mount+"/keys/"+c.key, map[string]any{
		"type": "ecdsa-p256", "exportable": false, "allow_plaintext_backup": false,
	}, nil)
}

// RotateKey adds a new key version. Needs the rotation token.
func (c *Client) RotateKey(ctx context.Context) error {
	if c.rotTok == nil {
		return errors.New("openbao: no rotation token configured")
	}
	return c.call(ctx, c.rotTok, "rotate_key", http.MethodPost, c.mount+"/keys/"+c.key+"/rotate", map[string]any{}, nil)
}

// Health reports whether the server answers and is unsealed (active or standby). It sends no token.
func (c *Client) Health(ctx context.Context) error {
	return c.call(ctx, nil, "health", http.MethodGet, "sys/health?standbyok=true&perfstandbyok=true", nil, nil)
}

// TokenTTL returns the remaining lifetime of the signing token (lookup-self).
func (c *Client) TokenTTL(ctx context.Context) (time.Duration, error) {
	var out struct {
		Data struct {
			TTL int64 `json:"ttl"`
		} `json:"data"`
	}
	if err := c.call(ctx, c.tok, "lookup_self", http.MethodGet, "auth/token/lookup-self", nil, &out); err != nil {
		return 0, err
	}
	return time.Duration(out.Data.TTL) * time.Second, nil
}

// RenewToken renews the signing token (renew-self).
func (c *Client) RenewToken(ctx context.Context) error {
	return c.call(ctx, c.tok, "renew_self", http.MethodPost, "auth/token/renew-self", map[string]any{}, nil)
}

// RenewRotateToken renews the rotation token if one is configured.
func (c *Client) RenewRotateToken(ctx context.Context) error {
	if c.rotTok == nil {
		return nil
	}
	return c.call(ctx, c.rotTok, "renew_self", http.MethodPost, "auth/token/renew-self", map[string]any{}, nil)
}

// RunRenewer renews the signing and rotation tokens until ctx ends. Periodic tokens are renewed at a third
// of their remaining life (bounded to 10 s .. 1 h); a failure is retried after 30 s. Failures are reported
// through onError (may be nil); the issuer keeps running because a rotated token file is picked up too.
func (c *Client) RunRenewer(ctx context.Context, onError func(error)) {
	wait := time.Second
	for {
		select {
		case <-ctx.Done():
			return
		case <-time.After(wait):
		}
		ttl, err := c.TokenTTL(ctx)
		if err == nil {
			err = c.RenewToken(ctx)
		}
		if err == nil {
			err = c.RenewRotateToken(ctx)
		}
		if err != nil {
			if onError != nil && ctx.Err() == nil {
				onError(err)
			}
			wait = 30 * time.Second
			continue
		}
		wait = ttl / 3
		if wait < 10*time.Second {
			wait = 10 * time.Second
		}
		if wait > time.Hour {
			wait = time.Hour
		}
	}
}

// breaker is a minimal consecutive-failure circuit breaker.
type breaker struct {
	mu        sync.Mutex
	threshold int
	openFor   time.Duration
	now       func() time.Time
	fails     int
	openUntil time.Time
	probing   bool
}

func newBreaker(threshold int, openFor time.Duration, now func() time.Time) *breaker {
	return &breaker{threshold: threshold, openFor: openFor, now: now}
}

func (b *breaker) allow() bool {
	b.mu.Lock()
	defer b.mu.Unlock()
	if b.openUntil.IsZero() {
		return true
	}
	if b.now().Before(b.openUntil) {
		return false
	}
	if b.probing {
		return false // one trial request at a time while half-open
	}
	b.probing = true
	return true
}

func (b *breaker) record(ok bool) {
	b.mu.Lock()
	defer b.mu.Unlock()
	b.probing = false
	if ok {
		b.fails = 0
		b.openUntil = time.Time{}
		return
	}
	b.fails++
	if b.fails >= b.threshold {
		b.openUntil = b.now().Add(b.openFor)
	}
}
