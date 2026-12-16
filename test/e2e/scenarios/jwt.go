package scenarios

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"math/big"
	"strings"
)

// Claims of the issuer's access token, as far as the scenarios check them.
type Claims struct {
	Iss      string          `json:"iss"`
	Aud      json.RawMessage `json:"aud"`
	Sub      string          `json:"sub"`
	ClientID string          `json:"client_id"`
	Exp      int64           `json:"exp"`
	Iat      int64           `json:"iat"`
	Jti      string          `json:"jti"`
	Piko     struct {
		Endpoints []string `json:"endpoints"`
		TenantID  string   `json:"tenant_id"`
	} `json:"piko"`
	Raw map[string]any `json:"-"`
}

// Audience returns aud as a list (the claim may be a string or an array).
func (c Claims) Audience() []string {
	var one string
	if json.Unmarshal(c.Aud, &one) == nil {
		return []string{one}
	}
	var many []string
	_ = json.Unmarshal(c.Aud, &many)
	return many
}

// Header of a JWT.
type Header struct {
	Alg string `json:"alg"`
	Typ string `json:"typ"`
	Kid string `json:"kid"`
}

// DecodeJWT splits a compact JWT. It does not verify anything; errors never include the token.
func DecodeJWT(tok string) (Header, Claims, error) {
	var h Header
	var c Claims
	p := strings.Split(tok, ".")
	if len(p) != 3 {
		return h, c, errors.New("not a three part token")
	}
	hb, err1 := base64.RawURLEncoding.DecodeString(p[0])
	cb, err2 := base64.RawURLEncoding.DecodeString(p[1])
	if err1 != nil || err2 != nil {
		return h, c, errors.New("bad base64url")
	}
	if json.Unmarshal(hb, &h) != nil || json.Unmarshal(cb, &c) != nil || json.Unmarshal(cb, &c.Raw) != nil {
		return h, c, errors.New("bad JSON")
	}
	return h, c, nil
}

// JWK is one EC key of a JWKS.
type JWK struct {
	Kty, Crv, Alg, Kid, X, Y string
}

// ParseJWKS reads a JWKS document.
func ParseJWKS(b []byte) ([]JWK, error) {
	var d struct{ Keys []JWK }
	if err := json.Unmarshal(b, &d); err != nil {
		return nil, errors.New("JWKS is not JSON")
	}
	return d.Keys, nil
}

// VerifyES256 checks the token's signature with the JWKS key named by its kid.
func VerifyES256(tok string, keys []JWK) error {
	h, _, err := DecodeJWT(tok)
	if err != nil {
		return err
	}
	if h.Alg != "ES256" {
		return fmt.Errorf("alg %q", h.Alg)
	}
	for _, k := range keys {
		if k.Kid != h.Kid {
			continue
		}
		x, err1 := base64.RawURLEncoding.DecodeString(k.X)
		y, err2 := base64.RawURLEncoding.DecodeString(k.Y)
		if err1 != nil || err2 != nil || k.Crv != "P-256" {
			return errors.New("bad JWK")
		}
		pt := append(append([]byte{4}, x...), y...)
		pub, err := ecdsa.ParseUncompressedPublicKey(elliptic.P256(), pt)
		if err != nil {
			return errors.New("JWK is not a P-256 point")
		}
		i := strings.LastIndexByte(tok, '.')
		sig, err := base64.RawURLEncoding.DecodeString(tok[i+1:])
		if err != nil || len(sig) != 64 {
			return errors.New("bad signature encoding")
		}
		sum := sha256.Sum256([]byte(tok[:i]))
		if !ecdsa.Verify(pub, sum[:], new(big.Int).SetBytes(sig[:32]), new(big.Int).SetBytes(sig[32:])) {
			return errors.New("signature does not verify")
		}
		return nil
	}
	return fmt.Errorf("kid %q is not in the JWKS", h.Kid)
}
