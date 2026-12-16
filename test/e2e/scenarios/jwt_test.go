package scenarios

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"testing"
)

func TestDecodeAndVerify(t *testing.T) {
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	enc := base64.RawURLEncoding.EncodeToString
	in := enc([]byte(`{"alg":"ES256","typ":"at+jwt","kid":"k1"}`)) + "." + enc([]byte(`{"aud":"piko-k8","piko":{"endpoints":["a"],"tenant_id":"p"}}`))
	sum := sha256.Sum256([]byte(in))
	r, s, err := ecdsa.Sign(rand.Reader, key, sum[:])
	if err != nil {
		t.Fatal(err)
	}
	sig := make([]byte, 64)
	r.FillBytes(sig[:32])
	s.FillBytes(sig[32:])
	tok := in + "." + enc(sig)
	pt, _ := key.PublicKey.Bytes()
	keys := []JWK{{Crv: "P-256", Kid: "k1", X: enc(pt[1:33]), Y: enc(pt[33:])}}
	if err := VerifyES256(tok, keys); err != nil {
		t.Fatal(err)
	}
	h, c, err := DecodeJWT(tok)
	if err != nil || h.Typ != "at+jwt" || c.Audience()[0] != "piko-k8" || c.Piko.TenantID != "p" {
		t.Fatal(h, c, err)
	}
	if VerifyES256(tok[:len(tok)-4]+"AAAA", keys) == nil {
		t.Fatal("a changed signature verified")
	}
	if VerifyES256(tok, nil) == nil {
		t.Fatal("unknown kid accepted")
	}
}
