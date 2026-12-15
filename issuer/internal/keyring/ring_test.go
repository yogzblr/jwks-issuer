package keyring_test

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"encoding/json"
	"testing"
	"time"

	"github.com/yogzblr/jwks-issuer/issuer/internal/clock"
	"github.com/yogzblr/jwks-issuer/issuer/internal/keyring"
	"github.com/yogzblr/jwks-issuer/issuer/internal/openbao"
	"github.com/yogzblr/jwks-issuer/issuer/internal/testutil"
)

type fixture struct {
	bao   *testutil.FakeBao
	store *keyring.MemStore
	clk   *clock.Fake
	ring  *keyring.Ring
}

func setup(t *testing.T, withKey, autoCreate bool) *fixture {
	t.Helper()
	f := testutil.NewFakeBao(withKey)
	t.Cleanup(f.Close)
	c, err := openbao.New(openbao.Options{Addr: f.URL(), Key: "piko-jwt", Token: openbao.StaticToken(f.Token), RotateToken: openbao.StaticToken(f.Rotate)})
	if err != nil {
		t.Fatal(err)
	}
	fx := &fixture{bao: f, store: &keyring.MemStore{}, clk: clock.NewFake(time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC))}
	fx.ring = keyring.New(keyring.Options{Transit: c, Store: fx.store, Clock: fx.clk, AutoCreateKey: autoCreate, RetireKeep: time.Hour})
	return fx
}

func TestBootstrapMakesFirstKeyActive(t *testing.T) {
	fx := setup(t, true, false)
	if _, err := fx.ring.Active(); err != keyring.ErrNotLoaded {
		t.Fatalf("before load: %v", err)
	}
	if err := fx.ring.Reconcile(context.Background()); err != nil {
		t.Fatal(err)
	}
	k, err := fx.ring.Active()
	if err != nil || k.Version != 1 || k.State != keyring.Active {
		t.Fatalf("%+v %v", k, err)
	}
	want, _ := keyring.Thumbprint(fx.bao.PublicKey(1))
	if k.Kid != want {
		t.Fatal("kid is not the thumbprint of the Transit public key")
	}
}

func TestNewVersionsBecomeNextNotActive(t *testing.T) {
	fx := setup(t, true, false)
	ctx := context.Background()
	if err := fx.ring.Reconcile(ctx); err != nil {
		t.Fatal(err)
	}
	fx.bao.Rotated()
	if err := fx.ring.Reconcile(ctx); err != nil {
		t.Fatal(err)
	}
	keys := fx.ring.Keys()
	if len(keys) != 2 || keys[0].State != keyring.Active || keys[0].Version != 1 || keys[1].State != keyring.Next || keys[1].Version != 2 {
		t.Fatalf("%+v", keys)
	}
	if a, _ := fx.ring.Active(); a.Version != 1 {
		t.Fatal("signing key must stay v1 until promotion (session 4)")
	}
}

func TestAutoCreateKey(t *testing.T) {
	fx := setup(t, false, false)
	if err := fx.ring.Reconcile(context.Background()); err == nil {
		t.Fatal("missing key without AUTO_CREATE_KEY must fail")
	}
	fx = setup(t, false, true)
	if err := fx.ring.Reconcile(context.Background()); err != nil {
		t.Fatal(err)
	}
	if _, err := fx.ring.Active(); err != nil {
		t.Fatal(err)
	}
}

func TestJWKSContainsOnlyP256ES256AndStrictParserAcceptsIt(t *testing.T) {
	fx := setup(t, true, false)
	fx.bao.Rotated()
	if err := fx.ring.Reconcile(context.Background()); err != nil {
		t.Fatal(err)
	}
	b, err := fx.ring.JWKS()
	if err != nil {
		t.Fatal(err)
	}
	keys, err := testutil.ParseJWKS(b)
	if err != nil || len(keys) != 2 {
		t.Fatalf("%v %d", err, len(keys))
	}
	var raw struct {
		Keys []map[string]any `json:"keys"`
	}
	if err := json.Unmarshal(b, &raw); err != nil {
		t.Fatal(err)
	}
	for _, k := range raw.Keys {
		if len(k) != 7 || k["kty"] != "EC" || k["crv"] != "P-256" || k["alg"] != "ES256" || k["use"] != "sig" || k["kid"] == "" {
			t.Fatalf("unexpected JWK members: %v", k)
		}
		for _, bad := range []string{"d", "jku", "x5u", "k", "n", "e"} {
			if _, ok := k[bad]; ok {
				t.Fatalf("JWK carries %q", bad)
			}
		}
	}
}

func TestStrictJWKSParserRejects(t *testing.T) {
	fx := setup(t, true, false)
	_ = fx.ring.Reconcile(context.Background())
	good, _ := fx.ring.JWKS()
	var set struct {
		Keys []map[string]any `json:"keys"`
	}
	_ = json.Unmarshal(good, &set)
	mutate := func(f func(m map[string]any)) []byte {
		m := map[string]any{}
		for k, v := range set.Keys[0] {
			m[k] = v
		}
		f(m)
		b, _ := json.Marshal(map[string]any{"keys": []any{m}})
		return b
	}
	cases := map[string][]byte{
		"oct key":      mutate(func(m map[string]any) { m["kty"] = "oct"; m["k"] = "AAAA" }),
		"rsa":          mutate(func(m map[string]any) { m["kty"] = "RSA" }),
		"wrong alg":    mutate(func(m map[string]any) { m["alg"] = "RS256" }),
		"jku":          mutate(func(m map[string]any) { m["jku"] = "http://evil" }),
		"wrong kid":    mutate(func(m map[string]any) { m["kid"] = "abc" }),
		"enc use":      mutate(func(m map[string]any) { m["use"] = "enc" }),
		"p384":         mutate(func(m map[string]any) { m["crv"] = "P-384" }),
		"empty set":    []byte(`{"keys":[]}`),
		"private part": mutate(func(m map[string]any) { m["d"] = "AAAA" }),
	}
	for name, b := range cases {
		if _, err := testutil.ParseJWKS(b); err == nil {
			t.Errorf("%s: accepted", name)
		}
	}
}

func TestKeepsLastGoodSetWhenOpenBaoDown(t *testing.T) {
	fx := setup(t, true, false)
	if err := fx.ring.Reconcile(context.Background()); err != nil {
		t.Fatal(err)
	}
	before, _ := fx.ring.JWKS()
	fx.bao.SetDown(true)
	if err := fx.ring.Reconcile(context.Background()); err == nil {
		t.Fatal("reconcile must report the failure")
	}
	after, err := fx.ring.JWKS()
	if err != nil || string(before) != string(after) {
		t.Fatal("JWKS must keep serving the last good set")
	}
	if _, err := fx.ring.Active(); err != nil {
		t.Fatal("active key must stay available")
	}
}

func TestRetiredKeysStayPublishedThenDrop(t *testing.T) {
	fx := setup(t, true, false)
	ctx := context.Background()
	_ = fx.ring.Reconcile(ctx)
	fx.bao.Rotated()
	_ = fx.ring.Reconcile(ctx)
	rows, _ := fx.store.ListKeys(ctx)
	var oldKid, newKid string
	for _, r := range rows {
		if r.Version == 1 {
			oldKid = r.Kid
		} else {
			newKid = r.Kid
		}
	}
	// Simulate the session-4 promotion: v1 retired, v2 active.
	now := fx.clk.Now()
	fx.store.Update(oldKid, func(r *keyring.Row) { r.State = keyring.Retired; r.RetiredAt = &now })
	fx.store.Update(newKid, func(r *keyring.Row) { r.State = keyring.Active; r.ActivatedAt = &now })
	if err := fx.ring.Reconcile(ctx); err != nil {
		t.Fatal(err)
	}
	if _, ok := fx.ring.ByKid(oldKid); !ok {
		t.Fatal("retired key must stay in the JWKS")
	}
	if a, _ := fx.ring.Active(); a.Kid != newKid {
		t.Fatal("new key must be active")
	}
	fx.clk.Advance(61 * time.Minute)
	if err := fx.ring.Reconcile(ctx); err != nil {
		t.Fatal(err)
	}
	if _, ok := fx.ring.ByKid(oldKid); ok {
		t.Fatal("retired key past RetireKeep must be dropped")
	}
}

func TestRefusesInconsistentState(t *testing.T) {
	fx := setup(t, true, false)
	ctx := context.Background()
	_ = fx.ring.Reconcile(ctx)
	rows, _ := fx.store.ListKeys(ctx)
	// Same version, wrong key material in the store: the ring must not publish a mismatching key.
	other, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	fx2 := setup(t, true, false)
	fx2.store.InsertKey(ctx, keyring.Row{Kid: rows[0].Kid, Version: 1, State: keyring.Active, PublicPEM: pemOf(t, other), CreatedAt: fx2.clk.Now(), PublishedAt: fx2.clk.Now()})
	if err := fx2.ring.Reconcile(ctx); err == nil {
		t.Fatal("a row whose kid does not match its key must be refused")
	}
}

func TestExportableOrWrongTypeKeyRefused(t *testing.T) {
	fx := setup(t, true, false)
	fx.bao.Exportable.Store(true)
	if err := fx.ring.Reconcile(context.Background()); err == nil {
		t.Fatal("an exportable key must be refused")
	}
	fx.bao.Exportable.Store(false)
	fx.bao.KeyType.Store("rsa-2048")
	if err := fx.ring.Reconcile(context.Background()); err == nil {
		t.Fatal("a non ecdsa-p256 key must be refused")
	}
	fx.bao.KeyType.Store("ecdsa-p256")
	if err := fx.ring.Reconcile(context.Background()); err != nil {
		t.Fatal(err)
	}
}

func TestReconcileIsIdempotent(t *testing.T) {
	fx := setup(t, true, false)
	for i := 0; i < 3; i++ {
		if err := fx.ring.Reconcile(context.Background()); err != nil {
			t.Fatal(err)
		}
	}
	rows, _ := fx.store.ListKeys(context.Background())
	if len(rows) != 1 {
		t.Fatalf("rows=%d", len(rows))
	}
}

func TestKidIsIndependentlyRecomputedThumbprint(t *testing.T) {
	// ParseJWKS recomputes the RFC 7638 thumbprint from kty, crv, x, y on its own and rejects a different kid.
	fx := setup(t, true, false)
	_ = fx.ring.Reconcile(context.Background())
	b, _ := fx.ring.JWKS()
	if _, err := testutil.ParseJWKS(b); err != nil {
		t.Fatal(err)
	}
}

func pemOf(t *testing.T, k *ecdsa.PrivateKey) string {
	t.Helper()
	return testutil.PublicPEM(&k.PublicKey)
}
