// Package token builds and signs the agent access tokens (JWT profile, prompt 3 section 4).
//
// Header {"alg":"ES256","typ":"at+jwt","kid":<RFC 7638 thumbprint>}; claims iss, aud, sub, client_id,
// tenant, iat, exp, jti and piko.endpoints. The signature is made by OpenBao Transit and verified locally
// against the cached public key before a token is returned. There is never a local-key fallback.
package token

import (
	"context"
	"crypto/ecdsa"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"math/big"
	"sort"
	"strings"
	"time"

	"github.com/yogzblr/jwks-issuer/issuer/internal/clock"
	"github.com/yogzblr/jwks-issuer/issuer/internal/keyring"
	"github.com/yogzblr/jwks-issuer/issuer/internal/uuidx"
)

// MaxTTL is the hard maximum token lifetime, enforced in configuration and again at signing.
const MaxTTL = 900 * time.Second

// Errors. ErrSign and ErrNoKey map to HTTP 503; the others are caller errors.
var (
	ErrNoEndpoints    = errors.New("token: no endpoints")
	ErrUnknownCluster = errors.New("token: unknown cluster")
	ErrBadRequest     = errors.New("token: bad request")
	ErrSign           = errors.New("token: signing failed")
	ErrNoKey          = errors.New("token: no active signing key")
)

// Signer signs with a Transit key version and returns raw r||s (64 bytes).
type Signer interface {
	Sign(ctx context.Context, version int, input []byte) ([]byte, error)
}

// Keys provides the active signing key.
type Keys interface {
	Active() (keyring.Key, error)
}

// Observer records signing outcomes for metrics (may be nil).
type Observer interface {
	Signed(d time.Duration, err error)
	LocalVerifyFailed()
}

// Config configures an Issuer.
type Config struct {
	IssuerURL string
	Audiences map[string]string // cluster name -> audience
	TTL       time.Duration
	Signer    Signer
	Keys      Keys
	Clock     clock.Clock
	Observer  Observer
}

// Issuer creates tokens.
type Issuer struct{ c Config }

// New validates the configuration.
func New(c Config) (*Issuer, error) {
	if c.IssuerURL == "" || c.Signer == nil || c.Keys == nil || len(c.Audiences) == 0 {
		return nil, errors.New("token: IssuerURL, Signer, Keys and Audiences are required")
	}
	if c.TTL <= 0 || c.TTL > MaxTTL {
		return nil, fmt.Errorf("token: TTL %s outside (0, %s]", c.TTL, MaxTTL)
	}
	for cl, aud := range c.Audiences {
		if aud == "" || strings.HasPrefix(strings.ToLower(aud), "piko-proxy:") {
			return nil, fmt.Errorf("token: cluster %q has a forbidden audience %q (no proxy audiences, D-14)", cl, aud)
		}
	}
	if c.Clock == nil {
		c.Clock = clock.Real{}
	}
	return &Issuer{c: c}, nil
}

// TTL returns the configured lifetime.
func (i *Issuer) TTL() time.Duration { return i.c.TTL }

// Request is what the caller has already decided is allowed. The issuer builds the token from it and
// only checks the invariants of the profile.
type Request struct {
	Cluster   string
	AgentID   string
	TenantID  string
	Endpoints []string
}

// Issued is a signed token.
type Issued struct {
	Raw       string
	IssuedAt  time.Time
	ExpiresAt time.Time
	ExpiresIn int
	Kid       string
	JTI       string
	Audience  string
}

type header struct {
	Alg string `json:"alg"`
	Typ string `json:"typ"`
	Kid string `json:"kid"`
}

type pikoClaims struct {
	Endpoints []string `json:"endpoints"`
}

type claims struct {
	Iss      string     `json:"iss"`
	Aud      string     `json:"aud"`
	Sub      string     `json:"sub"`
	ClientID string     `json:"client_id"`
	Tenant   string     `json:"tenant"`
	Iat      int64      `json:"iat"`
	Exp      int64      `json:"exp"`
	Jti      string     `json:"jti"`
	Piko     pikoClaims `json:"piko"`
}

// Issue builds, signs and locally verifies a token.
func (i *Issuer) Issue(ctx context.Context, r Request) (*Issued, error) {
	aud, ok := i.c.Audiences[r.Cluster]
	if !ok {
		return nil, ErrUnknownCluster
	}
	if strings.HasPrefix(strings.ToLower(aud), "piko-proxy:") { // defence in depth, also checked in New
		return nil, ErrUnknownCluster
	}
	if r.AgentID == "" || r.TenantID == "" {
		return nil, fmt.Errorf("%w: agent and tenant are required", ErrBadRequest)
	}
	eps, err := cleanEndpoints(r.Endpoints)
	if err != nil {
		return nil, err
	}
	if i.c.TTL > MaxTTL { // cannot happen after New; checked again at signing as the spec requires
		return nil, fmt.Errorf("%w: ttl above maximum", ErrBadRequest)
	}
	key, err := i.c.Keys.Active()
	if err != nil {
		return nil, fmt.Errorf("%w: %v", ErrNoKey, err)
	}

	now := i.c.Clock.Now().UTC().Truncate(time.Second)
	exp := now.Add(i.c.TTL)
	jti := uuidx.New4()
	hb, _ := json.Marshal(header{Alg: "ES256", Typ: "at+jwt", Kid: key.Kid})
	cb, _ := json.Marshal(claims{
		Iss: i.c.IssuerURL, Aud: aud, Sub: r.AgentID, ClientID: r.AgentID, Tenant: r.TenantID,
		Iat: now.Unix(), Exp: exp.Unix(), Jti: jti, Piko: pikoClaims{Endpoints: eps},
	})
	signingInput := base64.RawURLEncoding.EncodeToString(hb) + "." + base64.RawURLEncoding.EncodeToString(cb)

	start := time.Now()
	sig, err := i.c.Signer.Sign(ctx, key.Version, []byte(signingInput))
	if i.c.Observer != nil {
		i.c.Observer.Signed(time.Since(start), err)
	}
	if err != nil {
		return nil, fmt.Errorf("%w: %v", ErrSign, err)
	}
	if !VerifyES256(key.Public, []byte(signingInput), sig) {
		if i.c.Observer != nil {
			i.c.Observer.LocalVerifyFailed()
		}
		return nil, fmt.Errorf("%w: signature does not verify against key %s", ErrSign, key.Kid)
	}
	return &Issued{
		Raw:       signingInput + "." + base64.RawURLEncoding.EncodeToString(sig),
		IssuedAt:  now,
		ExpiresAt: exp,
		ExpiresIn: int(i.c.TTL / time.Second),
		Kid:       key.Kid,
		JTI:       jti,
		Audience:  aud,
	}, nil
}

// VerifyES256 verifies a raw r||s signature over input with SHA-256.
func VerifyES256(pub *ecdsa.PublicKey, input, sig []byte) bool {
	if pub == nil || len(sig) != 64 {
		return false
	}
	h := sha256.Sum256(input)
	return ecdsa.Verify(pub, h[:], new(big.Int).SetBytes(sig[:32]), new(big.Int).SetBytes(sig[32:]))
}

// cleanEndpoints trims, rejects empty and control-character names, removes duplicates and sorts.
// An empty result is an error: piko.endpoints must never be empty (Piko grants every endpoint then).
func cleanEndpoints(in []string) ([]string, error) {
	seen := map[string]bool{}
	var out []string
	for _, e := range in {
		if e == "" || len(e) > 256 || strings.TrimSpace(e) != e {
			return nil, fmt.Errorf("%w: invalid endpoint name", ErrBadRequest)
		}
		for _, r := range e {
			if r < 0x20 || r == 0x7f {
				return nil, fmt.Errorf("%w: invalid endpoint name", ErrBadRequest)
			}
		}
		if !seen[e] {
			seen[e] = true
			out = append(out, e)
		}
	}
	if len(out) == 0 {
		return nil, ErrNoEndpoints
	}
	sort.Strings(out)
	return out, nil
}
