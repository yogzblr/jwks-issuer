package testutil

import (
	"bytes"
	"crypto/ecdh"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"math/big"
	"strings"
	"time"

	golangjwt "github.com/golang-jwt/jwt/v5"

	"github.com/yogzblr/jwks-issuer/issuer/internal/uuidx"
)

// ParseJWKS is a strict JWKS reader: every key must be EC P-256 with kid, alg ES256, use sig, and nothing
// else (no oct or RSA key, no jku or other unknown member). It is independent of the issuer's own code.
func ParseJWKS(data []byte) (map[string]*ecdsa.PublicKey, error) {
	var set struct {
		Keys []json.RawMessage `json:"keys"`
	}
	dec := json.NewDecoder(bytes.NewReader(data))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&set); err != nil {
		return nil, fmt.Errorf("jwks: %w", err)
	}
	if len(set.Keys) == 0 {
		return nil, errors.New("jwks: empty key set")
	}
	out := map[string]*ecdsa.PublicKey{}
	for _, raw := range set.Keys {
		var k struct {
			Kty string `json:"kty"`
			Crv string `json:"crv"`
			X   string `json:"x"`
			Y   string `json:"y"`
			Kid string `json:"kid"`
			Alg string `json:"alg"`
			Use string `json:"use"`
		}
		d := json.NewDecoder(bytes.NewReader(raw))
		d.DisallowUnknownFields()
		if err := d.Decode(&k); err != nil {
			return nil, fmt.Errorf("jwks: key: %w", err)
		}
		if k.Kty != "EC" || k.Crv != "P-256" || k.Alg != "ES256" || k.Use != "sig" || k.Kid == "" {
			return nil, fmt.Errorf("jwks: key %q is not an EC P-256 ES256 signing key", k.Kid)
		}
		xb, err1 := base64.RawURLEncoding.DecodeString(k.X)
		yb, err2 := base64.RawURLEncoding.DecodeString(k.Y)
		if err1 != nil || err2 != nil || len(xb) != 32 || len(yb) != 32 {
			return nil, fmt.Errorf("jwks: key %q has bad coordinates", k.Kid)
		}
		pub := &ecdsa.PublicKey{Curve: elliptic.P256(), X: new(big.Int).SetBytes(xb), Y: new(big.Int).SetBytes(yb)}
		if _, err := ecdh.P256().NewPublicKey(append(append([]byte{4}, xb...), yb...)); err != nil { // checks the point is on the curve
			return nil, fmt.Errorf("jwks: key %q is not on the curve", k.Kid)
		}
		// kid must be the RFC 7638 thumbprint.
		canon := `{"crv":"P-256","kty":"EC","x":"` + k.X + `","y":"` + k.Y + `"}`
		sum := sha256.Sum256([]byte(canon))
		if want := base64.RawURLEncoding.EncodeToString(sum[:]); want != k.Kid {
			return nil, fmt.Errorf("jwks: kid %q is not the RFC 7638 thumbprint %q", k.Kid, want)
		}
		if _, dup := out[k.Kid]; dup {
			return nil, fmt.Errorf("jwks: duplicate kid %q", k.Kid)
		}
		out[k.Kid] = pub
	}
	return out, nil
}

// VerifiedClaims are the claims of a token that passed the strict verifier.
type VerifiedClaims struct {
	Iss, Aud, Sub, ClientID, Tenant, Jti string
	Iat, Exp                             int64
	Endpoints                            []string
	Kid                                  string
}

// Strict is the independent strict verifier. It accepts only what the profile in prompt 3 section 4 allows.
type Strict struct {
	Issuer      string
	Audience    string
	Keys        map[string]*ecdsa.PublicKey
	Now         func() time.Time
	MaxLifetime time.Duration // default 900 s
}

// Verify parses and verifies raw.
func (s Strict) Verify(raw string) (*VerifiedClaims, error) {
	now := time.Now
	if s.Now != nil {
		now = s.Now
	}
	max := s.MaxLifetime
	if max == 0 {
		max = 900 * time.Second
	}
	parts := strings.Split(raw, ".")
	if len(parts) != 3 {
		return nil, errors.New("not three segments")
	}
	hb, err := base64.RawURLEncoding.DecodeString(parts[0])
	if err != nil {
		return nil, errors.New("header encoding")
	}
	var h map[string]any
	if err := json.Unmarshal(hb, &h); err != nil {
		return nil, errors.New("header json")
	}
	for k := range h {
		if k != "alg" && k != "typ" && k != "kid" {
			return nil, fmt.Errorf("unexpected header parameter %q", k)
		}
	}
	if h["alg"] != "ES256" {
		return nil, fmt.Errorf("alg %v is not ES256", h["alg"])
	}
	if h["typ"] != "at+jwt" {
		return nil, fmt.Errorf("typ %v is not at+jwt", h["typ"])
	}
	kid, _ := h["kid"].(string)
	pub := s.Keys[kid]
	if kid == "" || pub == nil {
		return nil, fmt.Errorf("unknown kid %q", kid)
	}
	sig, err := base64.RawURLEncoding.DecodeString(parts[2])
	if err != nil || len(sig) != 64 {
		return nil, errors.New("signature is not 64 raw bytes")
	}
	digest := sha256.Sum256([]byte(parts[0] + "." + parts[1]))
	if !ecdsa.Verify(pub, digest[:], new(big.Int).SetBytes(sig[:32]), new(big.Int).SetBytes(sig[32:])) {
		return nil, errors.New("bad signature")
	}
	cb, err := base64.RawURLEncoding.DecodeString(parts[1])
	if err != nil {
		return nil, errors.New("claims encoding")
	}
	var c struct {
		Iss      string `json:"iss"`
		Aud      any    `json:"aud"`
		Sub      string `json:"sub"`
		ClientID string `json:"client_id"`
		Tenant   string `json:"tenant"`
		Iat      *int64 `json:"iat"`
		Exp      *int64 `json:"exp"`
		Nbf      *int64 `json:"nbf"`
		Jti      string `json:"jti"`
		Piko     *struct {
			Endpoints []string `json:"endpoints"`
		} `json:"piko"`
	}
	if err := json.Unmarshal(cb, &c); err != nil {
		return nil, errors.New("claims json")
	}
	aud, ok := c.Aud.(string)
	switch {
	case c.Iss != s.Issuer:
		return nil, fmt.Errorf("iss %q", c.Iss)
	case !ok || aud != s.Audience:
		return nil, fmt.Errorf("aud %v", c.Aud)
	case c.Exp == nil || c.Iat == nil:
		return nil, errors.New("exp and iat are required")
	case c.Nbf != nil:
		return nil, errors.New("nbf must be absent")
	case c.Sub == "" || c.Sub != c.ClientID || c.Tenant == "":
		return nil, errors.New("sub, client_id and tenant must be set, sub == client_id")
	case uuidx.Validate(c.Jti) != nil:
		return nil, errors.New("jti is not a uuid")
	case c.Piko == nil || len(c.Piko.Endpoints) == 0:
		return nil, errors.New("piko.endpoints is empty or missing")
	}
	for _, e := range c.Piko.Endpoints {
		if e == "" {
			return nil, errors.New("empty endpoint name")
		}
	}
	exp, iat := time.Unix(*c.Exp, 0), time.Unix(*c.Iat, 0)
	if !now().Before(exp) {
		return nil, errors.New("expired")
	}
	if iat.After(now().Add(time.Second)) {
		return nil, errors.New("iat in the future")
	}
	if exp.Sub(iat) > max || exp.Sub(iat) <= 0 {
		return nil, fmt.Errorf("lifetime %s outside (0, %s]", exp.Sub(iat), max)
	}
	return &VerifiedClaims{Iss: c.Iss, Aud: aud, Sub: c.Sub, ClientID: c.ClientID, Tenant: c.Tenant, Jti: c.Jti,
		Iat: *c.Iat, Exp: *c.Exp, Endpoints: c.Piko.Endpoints, Kid: kid}, nil
}

// LibVerify verifies with golang-jwt/jwt/v5 configured strictly: only ES256, expiry required, issuer and
// audience checked. It is the second, third-party verifier required by the spec.
func LibVerify(raw string, keys map[string]*ecdsa.PublicKey, issuer, audience string, now func() time.Time) (golangjwt.MapClaims, error) {
	if now == nil {
		now = time.Now
	}
	p := golangjwt.NewParser(
		golangjwt.WithValidMethods([]string{"ES256"}),
		golangjwt.WithExpirationRequired(),
		golangjwt.WithIssuedAt(),
		golangjwt.WithIssuer(issuer),
		golangjwt.WithAudience(audience),
		golangjwt.WithTimeFunc(now),
	)
	claims := golangjwt.MapClaims{}
	tok, err := p.ParseWithClaims(raw, claims, func(t *golangjwt.Token) (any, error) {
		kid, _ := t.Header["kid"].(string)
		if k := keys[kid]; k != nil {
			return k, nil
		}
		return nil, fmt.Errorf("unknown kid %q", kid)
	})
	if err != nil {
		return nil, err
	}
	if !tok.Valid {
		return nil, errors.New("invalid token")
	}
	return claims, nil
}
