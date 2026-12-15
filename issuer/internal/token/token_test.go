package token_test

import (
	"context"
	"crypto/hmac"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"errors"
	"math/rand"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/yogzblr/jwks-issuer/issuer/internal/clock"
	"github.com/yogzblr/jwks-issuer/issuer/internal/keyring"
	"github.com/yogzblr/jwks-issuer/issuer/internal/openbao"
	"github.com/yogzblr/jwks-issuer/issuer/internal/testutil"
	"github.com/yogzblr/jwks-issuer/issuer/internal/token"
)

const issuerURL = "https://issuer.example"

type fixture struct {
	bao  *testutil.FakeBao
	ring *keyring.Ring
	clk  *clock.Fake
	iss  *token.Issuer
	obs  *obsRec
}

type obsRec struct{ signs, localFails atomic.Int64 }

func (o *obsRec) Signed(time.Duration, error) { o.signs.Add(1) }
func (o *obsRec) LocalVerifyFailed()          { o.localFails.Add(1) }

func setup(t *testing.T, ttl time.Duration) *fixture {
	t.Helper()
	f := testutil.NewFakeBao(true)
	t.Cleanup(f.Close)
	cl, err := openbao.New(openbao.Options{Addr: f.URL(), Key: "piko-jwt", Token: openbao.StaticToken(f.Token)})
	if err != nil {
		t.Fatal(err)
	}
	clk := clock.NewFake(time.Now().UTC().Truncate(time.Second))
	ring := keyring.New(keyring.Options{Transit: cl, Store: &keyring.MemStore{}, Clock: clk})
	if err := ring.Reconcile(context.Background()); err != nil {
		t.Fatal(err)
	}
	o := &obsRec{}
	iss, err := token.New(token.Config{IssuerURL: issuerURL, Audiences: map[string]string{"k8": "piko-k8", "agent": "piko-agent"},
		TTL: ttl, Signer: cl, Keys: ring, Clock: clk, Observer: o})
	if err != nil {
		t.Fatal(err)
	}
	return &fixture{bao: f, ring: ring, clk: clk, iss: iss, obs: o}
}

func (fx *fixture) verifier(t *testing.T, aud string) testutil.Strict {
	t.Helper()
	b, err := fx.ring.JWKS()
	if err != nil {
		t.Fatal(err)
	}
	keys, err := testutil.ParseJWKS(b)
	if err != nil {
		t.Fatal(err)
	}
	return testutil.Strict{Issuer: issuerURL, Audience: aud, Keys: keys, Now: fx.clk.Now}
}

func req() token.Request {
	return token.Request{Cluster: "k8", AgentID: "6ba7b810-9dad-41d1-80b4-00c04fd430c8", TenantID: "payments", Endpoints: []string{"orders-api", "billing"}}
}

// J-01 / J-04: every claim and header the profile requires, verified by two independent verifiers.
func TestTokenVerifiesWithStrictVerifierAndGolangJWT(t *testing.T) {
	fx := setup(t, 600*time.Second)
	got, err := fx.iss.Issue(context.Background(), req())
	if err != nil {
		t.Fatal(err)
	}
	v := fx.verifier(t, "piko-k8")
	c, err := v.Verify(got.Raw)
	if err != nil {
		t.Fatalf("strict verifier: %v", err)
	}
	if c.Sub != req().AgentID || c.ClientID != c.Sub || c.Tenant != "payments" || c.Aud != "piko-k8" || c.Iss != issuerURL {
		t.Fatalf("%+v", c)
	}
	if c.Exp-c.Iat != 600 || got.ExpiresIn != 600 {
		t.Fatalf("lifetime %d / %d", c.Exp-c.Iat, got.ExpiresIn)
	}
	if strings.Join(c.Endpoints, ",") != "billing,orders-api" {
		t.Fatalf("endpoints %v", c.Endpoints)
	}
	if _, err := testutil.LibVerify(got.Raw, v.Keys, issuerURL, "piko-k8", fx.clk.Now); err != nil {
		t.Fatalf("golang-jwt/jwt/v5: %v", err)
	}
	// Header and claim shape, byte for byte.
	parts := strings.Split(got.Raw, ".")
	hb, _ := base64.RawURLEncoding.DecodeString(parts[0])
	var h map[string]string
	_ = json.Unmarshal(hb, &h)
	if len(h) != 3 || h["alg"] != "ES256" || h["typ"] != "at+jwt" || h["kid"] != got.Kid {
		t.Fatalf("header %v", h)
	}
	cb, _ := base64.RawURLEncoding.DecodeString(parts[1])
	var m map[string]any
	_ = json.Unmarshal(cb, &m)
	for _, k := range []string{"iss", "aud", "sub", "client_id", "tenant", "iat", "exp", "jti", "piko"} {
		if _, ok := m[k]; !ok {
			t.Errorf("claim %s missing", k)
		}
	}
	if _, ok := m["nbf"]; ok {
		t.Error("nbf must be absent")
	}
}

// J-02: piko.endpoints is never empty.
func TestEmptyEndpointsNeverIssued(t *testing.T) {
	fx := setup(t, 600*time.Second)
	for _, eps := range [][]string{nil, {}, {""}, {" "}, {"a\nb"}, {"ok", ""}} {
		r := req()
		r.Endpoints = eps
		if _, err := fx.iss.Issue(context.Background(), r); err == nil {
			t.Errorf("issued for endpoints %q", eps)
		}
	}
	if fx.bao.SignCalls.Load() != 0 {
		t.Fatal("nothing may be signed for an invalid request")
	}
}

// The property test of the spec: random inputs never produce a token with empty piko.endpoints.
func TestPropertyNoEmptyEndpointsEver(t *testing.T) {
	fx := setup(t, 600*time.Second)
	v := fx.verifier(t, "piko-k8")
	rng := rand.New(rand.NewSource(7))
	alphabet := []string{"", "a", "orders-api", " ", "x\x00", "é", strings.Repeat("z", 300), "ok.1"}
	issued := 0
	for i := 0; i < 400; i++ {
		var eps []string
		for n := rng.Intn(4); n > 0; n-- {
			eps = append(eps, alphabet[rng.Intn(len(alphabet))])
		}
		r := req()
		r.Endpoints = eps
		tok, err := fx.iss.Issue(context.Background(), r)
		if err != nil {
			continue
		}
		issued++
		c, verr := v.Verify(tok.Raw)
		if verr != nil || len(c.Endpoints) == 0 {
			t.Fatalf("issued a token that fails the profile: %v %v (input %q)", verr, c, eps)
		}
	}
	if issued == 0 {
		t.Fatal("property test never issued; alphabet too hostile")
	}
}

// J-05: aud comes from the cluster only; a token for one cluster fails the other cluster's verifier (T-03).
func TestClusterSelectsAudience(t *testing.T) {
	fx := setup(t, 600*time.Second)
	r := req()
	r.Cluster = "agent"
	tok, err := fx.iss.Issue(context.Background(), r)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := fx.verifier(t, "piko-agent").Verify(tok.Raw); err != nil {
		t.Fatal(err)
	}
	if _, err := fx.verifier(t, "piko-k8").Verify(tok.Raw); err == nil {
		t.Fatal("agent token accepted by the k8 verifier")
	}
	if _, err := testutil.LibVerify(tok.Raw, fx.verifier(t, "x").Keys, issuerURL, "piko-k8", fx.clk.Now); err == nil {
		t.Fatal("golang-jwt accepted the wrong audience")
	}
	r.Cluster = "nope"
	if _, err := fx.iss.Issue(context.Background(), r); !errors.Is(err, token.ErrUnknownCluster) {
		t.Fatalf("got %v", err)
	}
}

// D-14 control 8: no proxy audience can be configured or produced.
func TestNoProxyAudience(t *testing.T) {
	fx := setup(t, 600*time.Second)
	_, err := token.New(token.Config{IssuerURL: issuerURL, Audiences: map[string]string{"k8": "piko-proxy:k8"}, TTL: time.Minute, Signer: fakeSigner{}, Keys: fx.ring})
	if err == nil {
		t.Fatal("proxy audience accepted")
	}
	_, err = token.New(token.Config{IssuerURL: issuerURL, Audiences: map[string]string{"k8": "Piko-Proxy:k8"}, TTL: time.Minute, Signer: fakeSigner{}, Keys: fx.ring})
	if err == nil {
		t.Fatal("proxy audience (other case) accepted")
	}
}

type fakeSigner struct{}

func (fakeSigner) Sign(context.Context, int, []byte) ([]byte, error) { return make([]byte, 64), nil }

// J-01: the hard maximum of 900 s is enforced at construction (and again at signing).
func TestTTLCap(t *testing.T) {
	fx := setup(t, 900*time.Second)
	got, err := fx.iss.Issue(context.Background(), req())
	if err != nil || got.ExpiresIn != 900 {
		t.Fatalf("%v %v", got, err)
	}
	for _, ttl := range []time.Duration{0, -time.Second, 901 * time.Second, time.Hour} {
		if _, err := token.New(token.Config{IssuerURL: issuerURL, Audiences: map[string]string{"k8": "a"}, TTL: ttl, Signer: fakeSigner{}, Keys: fx.ring}); err == nil {
			t.Errorf("ttl %s accepted", ttl)
		}
	}
}

// J-04 tamper cases: each must be rejected by both verifiers.
func TestTamperedTokensRejected(t *testing.T) {
	fx := setup(t, 600*time.Second)
	good, err := fx.iss.Issue(context.Background(), req())
	if err != nil {
		t.Fatal(err)
	}
	v := fx.verifier(t, "piko-k8")
	parts := strings.Split(good.Raw, ".")
	enc := func(m any) string { b, _ := json.Marshal(m); return base64.RawURLEncoding.EncodeToString(b) }
	claims := func(mut func(map[string]any)) string {
		cb, _ := base64.RawURLEncoding.DecodeString(parts[1])
		m := map[string]any{}
		_ = json.Unmarshal(cb, &m)
		mut(m)
		return enc(m)
	}
	header := func(mut func(map[string]any)) string {
		hb, _ := base64.RawURLEncoding.DecodeString(parts[0])
		m := map[string]any{}
		_ = json.Unmarshal(hb, &m)
		mut(m)
		return enc(m)
	}
	pub := fx.ring.Keys()[0].Public
	_ = pub
	hmacSig := func(h, c string) string {
		// Classic key-confusion: HS256 signed with the public key bytes.
		b, _ := fx.ring.JWKS()
		mac := hmac.New(sha256.New, b)
		mac.Write([]byte(h + "." + c))
		return base64.RawURLEncoding.EncodeToString(mac.Sum(nil))
	}
	hHS := header(func(m map[string]any) { m["alg"] = "HS256" })
	hNone := header(func(m map[string]any) { m["alg"] = "none" })
	cases := map[string]string{
		"alg none":              hNone + "." + parts[1] + ".",
		"alg none with sig":     hNone + "." + parts[1] + "." + parts[2],
		"alg HS256 public key":  hHS + "." + parts[1] + "." + hmacSig(hHS, parts[1]),
		"alg changed, same sig": header(func(m map[string]any) { m["alg"] = "ES384" }) + "." + parts[1] + "." + parts[2],
		"altered claims":        parts[0] + "." + claims(func(m map[string]any) { m["tenant"] = "retail" }) + "." + parts[2],
		"extra endpoint":        parts[0] + "." + claims(func(m map[string]any) { m["piko"] = map[string]any{"endpoints": []string{"x"}} }) + "." + parts[2],
		"wrong typ":             header(func(m map[string]any) { m["typ"] = "JWT" }) + "." + parts[1] + "." + parts[2],
		"unknown kid":           header(func(m map[string]any) { m["kid"] = "nope" }) + "." + parts[1] + "." + parts[2],
		"jku header":            header(func(m map[string]any) { m["jku"] = "http://evil/jwks" }) + "." + parts[1] + "." + parts[2],
		"truncated signature":   parts[0] + "." + parts[1] + "." + parts[2][:40],
		"two segments":          parts[0] + "." + parts[1],
		"empty":                 "",
	}
	for name, raw := range cases {
		if _, err := v.Verify(raw); err == nil {
			t.Errorf("%s: strict verifier accepted", name)
		}
		if _, err := testutil.LibVerify(raw, v.Keys, issuerURL, "piko-k8", fx.clk.Now); err == nil {
			t.Errorf("%s: golang-jwt accepted", name)
		}
	}
	// Wrong aud / iss / expired on a validly signed token.
	if _, err := fx.verifier(t, "piko-agent").Verify(good.Raw); err == nil {
		t.Error("wrong aud accepted")
	}
	wrongIss := v
	wrongIss.Issuer = "https://other"
	if _, err := wrongIss.Verify(good.Raw); err == nil {
		t.Error("wrong iss accepted")
	}
	fx.clk.Advance(601 * time.Second)
	if _, err := v.Verify(good.Raw); err == nil {
		t.Error("expired token accepted")
	}
	if _, err := testutil.LibVerify(good.Raw, v.Keys, issuerURL, "piko-k8", fx.clk.Now); err == nil {
		t.Error("golang-jwt accepted an expired token")
	}
}

// "Never fall back to a local key": no signature means no token (503 at the edge).
func TestNoTokenWithoutSignature(t *testing.T) {
	fx := setup(t, 600*time.Second)
	fx.bao.SetDown(true)
	if _, err := fx.iss.Issue(context.Background(), req()); !errors.Is(err, token.ErrSign) {
		t.Fatalf("got %v", err)
	}
	fx.bao.SetDown(false)
	if _, err := fx.iss.Issue(context.Background(), req()); err != nil {
		t.Fatalf("recovery without restart: %v", err)
	}
}

// Every fresh signature is verified locally; a wrong signature is never returned.
func TestLocalVerificationOfFreshSignature(t *testing.T) {
	fx := setup(t, 600*time.Second)
	fx.bao.BadSignature.Store(true)
	_, err := fx.iss.Issue(context.Background(), req())
	if !errors.Is(err, token.ErrSign) {
		t.Fatalf("got %v", err)
	}
	if fx.obs.localFails.Load() != 1 {
		t.Fatal("local verification failure not counted")
	}
}

func TestUniqueJTIAndConcurrentIssue(t *testing.T) {
	fx := setup(t, 600*time.Second)
	const n = 50
	out := make(chan string, n)
	errc := make(chan error, n)
	for i := 0; i < n; i++ {
		go func() {
			tk, err := fx.iss.Issue(context.Background(), req())
			if err != nil {
				errc <- err
				return
			}
			out <- tk.JTI
		}()
	}
	seen := map[string]bool{}
	for i := 0; i < n; i++ {
		select {
		case e := <-errc:
			t.Fatal(e)
		case j := <-out:
			if seen[j] {
				t.Fatal("duplicate jti")
			}
			seen[j] = true
		}
	}
}

func TestSigningUsesActiveKeyVersion(t *testing.T) {
	fx := setup(t, 600*time.Second)
	got, err := fx.iss.Issue(context.Background(), req())
	if err != nil {
		t.Fatal(err)
	}
	a, _ := fx.ring.Active()
	if got.Kid != a.Kid {
		t.Fatalf("kid %s != active %s", got.Kid, a.Kid)
	}
}
