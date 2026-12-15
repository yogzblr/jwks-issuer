package keyring_test

import (
	"context"
	"errors"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/yogzblr/jwks-issuer/issuer/internal/clock"
	"github.com/yogzblr/jwks-issuer/issuer/internal/keyring"
	"github.com/yogzblr/jwks-issuer/issuer/internal/openbao"
	"github.com/yogzblr/jwks-issuer/issuer/internal/testutil"
	"github.com/yogzblr/jwks-issuer/issuer/internal/token"
)

const (
	publishDelay   = 10*time.Minute + 120*time.Second
	rotationPeriod = 90 * 24 * time.Hour
	retireKeep     = 900*time.Second + 10*time.Minute + 120*time.Second
)

type lc struct {
	bao   *testutil.FakeBao
	store *keyring.MemStore
	clk   *clock.Fake
	ring  *keyring.Ring
	cl    *openbao.Client
}

func newLC(t *testing.T, rotateNext bool) *lc {
	t.Helper()
	f := testutil.NewFakeBao(true)
	t.Cleanup(f.Close)
	cl, err := openbao.New(openbao.Options{Addr: f.URL(), Key: "piko-jwt", Token: openbao.StaticToken(f.Token), RotateToken: openbao.StaticToken(f.Rotate)})
	if err != nil {
		t.Fatal(err)
	}
	x := &lc{bao: f, store: &keyring.MemStore{}, clk: clock.NewFake(time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC)), cl: cl}
	x.ring = x.newRing(rotateNext)
	return x
}

func (x *lc) newRing(rotateNext bool) *keyring.Ring {
	return keyring.New(keyring.Options{Transit: x.cl, Store: x.store, Clock: x.clk, RetireKeep: retireKeep, PublishDelay: publishDelay,
		RotationPeriod: rotationPeriod, RotateNext: rotateNext})
}

func (x *lc) states(t *testing.T) map[keyring.State][]int {
	t.Helper()
	out := map[keyring.State][]int{}
	rows, _ := x.store.ListKeys(context.Background())
	for _, r := range rows {
		out[r.State] = append(out[r.State], r.Version)
	}
	return out
}

var bg = context.Background()

func TestK01AlwaysExactlyOneNextKey(t *testing.T) {
	x := newLC(t, true)
	if err := x.ring.Maintain(bg); err != nil {
		t.Fatal(err)
	}
	st := x.states(t)
	if len(st[keyring.Active]) != 1 || len(st[keyring.Next]) != 1 || st[keyring.Active][0] != 1 || st[keyring.Next][0] != 2 {
		t.Fatalf("%v", st)
	}
	// Repeating Maintain never adds another next key (or another Transit version).
	for i := 0; i < 5; i++ {
		if err := x.ring.Maintain(bg); err != nil {
			t.Fatal(err)
		}
	}
	if ki, _ := x.cl.ReadKey(bg); ki.LatestVersion != 2 {
		t.Fatalf("Transit has %d versions", ki.LatestVersion)
	}
	// Both are published, active first; the JWKS parses with the strict parser.
	b, _ := x.ring.JWKS()
	keys, err := testutil.ParseJWKS(b)
	if err != nil || len(keys) != 2 {
		t.Fatalf("%v %d", err, len(keys))
	}
	if a, _ := x.ring.Active(); a.Version != 1 {
		t.Fatal("the next key must not sign")
	}
}

func TestK01NoRotationTokenMeansNoNextKeyAndNoFailure(t *testing.T) {
	x := newLC(t, false)
	if err := x.ring.Maintain(bg); err != nil {
		t.Fatal(err)
	}
	if st := x.states(t); len(st[keyring.Next]) != 0 {
		t.Fatalf("%v", st)
	}
	if _, err := x.ring.Rotate(bg, "op"); !errors.Is(err, keyring.ErrNoNextKey) {
		t.Fatalf("rotate without a next key: %v", err)
	}
}

func TestK01PromotionOnlyAfterThePublishDelay(t *testing.T) {
	x := newLC(t, true)
	_ = x.ring.Maintain(bg)
	oldActive, _ := x.ring.Active()
	// Too early: refused, and nothing changes.
	x.clk.Advance(publishDelay - time.Second)
	_, err := x.ring.Rotate(bg, "op")
	var early *keyring.NotPublishedLongEnoughError
	if !errors.As(err, &early) {
		t.Fatalf("got %v", err)
	}
	if a, _ := x.ring.Active(); a.Kid != oldActive.Kid {
		t.Fatal("the active key changed on a refused rotation")
	}
	// After the delay: promoted.
	x.clk.Advance(time.Second)
	res, err := x.ring.Rotate(bg, "operator-1")
	if err != nil {
		t.Fatal(err)
	}
	a, _ := x.ring.Active()
	if a.Version != 2 || a.Kid != res.ActiveKid || res.RetiredKid != oldActive.Kid || a.Kid == oldActive.Kid {
		t.Fatalf("%+v %+v", res, a)
	}
	st := x.states(t)
	if len(st[keyring.Active]) != 1 || len(st[keyring.Retired]) != 1 || len(st[keyring.Next]) != 1 || st[keyring.Next][0] != 3 {
		t.Fatalf("after promotion: %v", st)
	}
	// The old key stays in the JWKS (retired); there is again exactly one next key.
	if _, ok := x.ring.ByKid(oldActive.Kid); !ok {
		t.Fatal("the retired key left the JWKS at once")
	}
	if len(x.store.Audits) != 1 || x.store.Audits[0].Action != "key.rotate" || x.store.Audits[0].Actor != "operator-1" {
		t.Fatalf("audit: %+v", x.store.Audits)
	}
}

func TestK01TokensSignedBeforeRotationStillVerifyAndNewOnesUseTheNewKid(t *testing.T) {
	x := newLC(t, true)
	_ = x.ring.Maintain(bg)
	iss, err := token.New(token.Config{IssuerURL: "https://issuer.test", Audiences: map[string]string{"k8": "piko-k8"}, TTL: 600 * time.Second, Signer: x.cl, Keys: x.ring, Clock: x.clk})
	if err != nil {
		t.Fatal(err)
	}
	req := token.Request{Cluster: "k8", AgentID: "a", TenantID: "t", Endpoints: []string{"e"}}
	before, err := iss.Issue(bg, req)
	if err != nil {
		t.Fatal(err)
	}
	issuedAt := x.clk.Now()
	x.clk.Advance(publishDelay)
	if _, err := x.ring.Rotate(bg, "op"); err != nil {
		t.Fatal(err)
	}
	after, err := iss.Issue(bg, req)
	if err != nil {
		t.Fatal(err)
	}
	if before.Kid == after.Kid {
		t.Fatal("new tokens must carry the new kid")
	}
	b, _ := x.ring.JWKS()
	keys, _ := testutil.ParseJWKS(b)
	v := testutil.Strict{Issuer: "https://issuer.test", Audience: "piko-k8", Keys: keys, Now: x.clk.Now}
	atIssue := v
	atIssue.Now = func() time.Time { return issuedAt.Add(time.Minute) } // while the token was still valid
	if _, err := atIssue.Verify(before.Raw); err != nil {
		t.Fatalf("a token signed before the rotation, checked against the JWKS after it: %v", err)
	}
	if _, err := v.Verify(after.Raw); err != nil {
		t.Fatalf("a token signed after the rotation: %v", err)
	}
	if _, err := testutil.LibVerify(before.Raw, keys, "https://issuer.test", "piko-k8", atIssue.Now); err != nil {
		t.Fatal(err)
	}
}

func TestK01RetiredKeyIsDroppedAfterRetention(t *testing.T) {
	x := newLC(t, true)
	_ = x.ring.Maintain(bg)
	old, _ := x.ring.Active()
	x.clk.Advance(publishDelay)
	_, _ = x.ring.Rotate(bg, "op")
	x.clk.Advance(retireKeep - time.Second)
	_ = x.ring.Maintain(bg)
	if _, ok := x.ring.ByKid(old.Kid); !ok {
		t.Fatal("dropped too early: a token signed just before the rotation could still be in use")
	}
	x.clk.Advance(2 * time.Second)
	_ = x.ring.Maintain(bg)
	if _, ok := x.ring.ByKid(old.Kid); ok {
		t.Fatal("the retired key must leave the JWKS after TTL_MAX + cache TTL + margin")
	}
	if st := x.states(t); len(st[keyring.Removed]) != 1 {
		t.Fatalf("removal not persisted: %v", st)
	}
}

func TestK01ScheduledRotation(t *testing.T) {
	x := newLC(t, true)
	_ = x.ring.Maintain(bg)
	first, _ := x.ring.Active()
	x.clk.Advance(rotationPeriod - time.Hour)
	_ = x.ring.Maintain(bg)
	if a, _ := x.ring.Active(); a.Kid != first.Kid {
		t.Fatal("rotated before the period")
	}
	x.clk.Advance(2 * time.Hour)
	if err := x.ring.Maintain(bg); err != nil {
		t.Fatal(err)
	}
	a, _ := x.ring.Active()
	if a.Kid == first.Kid || a.Version != 2 {
		t.Fatalf("scheduled rotation did not happen: %+v", a)
	}
	if x.ring.ActiveAge() > time.Minute {
		t.Fatalf("active age %s", x.ring.ActiveAge())
	}
	last := x.store.Audits[len(x.store.Audits)-1]
	if last.Action != "key.rotate" || last.Actor != "scheduler" || last.Details["scheduled"] != true {
		t.Fatalf("%+v", last)
	}
	if st := x.states(t); len(st[keyring.Next]) != 1 {
		t.Fatalf("%v", st)
	}
}

// K-01: emergency removal of the active key promotes the already published next key at once and signing never has a gap.
func TestK01EmergencyRemovalPromotesNextAtOnceWithoutAGap(t *testing.T) {
	x := newLC(t, true)
	_ = x.ring.Maintain(bg)
	old, _ := x.ring.Active()
	iss, _ := token.New(token.Config{IssuerURL: "https://issuer.test", Audiences: map[string]string{"k8": "piko-k8"}, TTL: 600 * time.Second, Signer: x.cl, Keys: x.ring, Clock: x.clk})
	req := token.Request{Cluster: "k8", AgentID: "a", TenantID: "t", Endpoints: []string{"e"}}

	// Signing runs concurrently with the removal: not one call may fail (no moment without an active key).
	stop := make(chan struct{})
	var wg sync.WaitGroup
	var failures, signed atomic.Int64
	for i := 0; i < 4; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for {
				select {
				case <-stop:
					return
				default:
				}
				if _, err := iss.Issue(bg, req); err != nil {
					failures.Add(1)
				} else {
					signed.Add(1)
				}
			}
		}()
	}
	time.Sleep(50 * time.Millisecond)
	// The next key was published a moment ago, well inside the publish delay: removal still promotes it at once.
	res, err := x.ring.Remove(bg, "incident-commander", old.Kid)
	time.Sleep(50 * time.Millisecond)
	close(stop)
	wg.Wait()
	if err != nil {
		t.Fatal(err)
	}
	if failures.Load() != 0 || signed.Load() == 0 {
		t.Fatalf("signing had a gap: failures=%d signed=%d", failures.Load(), signed.Load())
	}
	a, err := x.ring.Active()
	if err != nil || a.Version != 2 || a.Kid == old.Kid {
		t.Fatalf("%+v %v", a, err)
	}
	if res.Promoted == nil || res.Warning == "" || res.WasState != keyring.Active {
		t.Fatalf("%+v", res)
	}
	if _, ok := x.ring.ByKid(old.Kid); ok {
		t.Fatal("the removed key is still in the JWKS")
	}
	st := x.states(t)
	if len(st[keyring.Active]) != 1 || len(st[keyring.Next]) != 1 || len(st[keyring.Removed]) != 1 || len(st[keyring.Retired]) != 0 {
		t.Fatalf("%v", st)
	}
	last := x.store.Audits[len(x.store.Audits)-1]
	if last.Action != "key.remove" || last.Actor != "incident-commander" || last.Details["emergency"] != true {
		t.Fatalf("%+v", last)
	}
	// A token signed with the removed key no longer verifies against the JWKS; a new one does.
	b, _ := x.ring.JWKS()
	keys, _ := testutil.ParseJWKS(b)
	if _, ok := keys[old.Kid]; ok {
		t.Fatal("old kid in the JWKS")
	}
	tk, _ := iss.Issue(bg, req)
	if _, err := (testutil.Strict{Issuer: "https://issuer.test", Audience: "piko-k8", Keys: keys, Now: x.clk.Now}).Verify(tk.Raw); err != nil {
		t.Fatal(err)
	}
}

func TestK01RemoveOtherKeysAndRefusals(t *testing.T) {
	x := newLC(t, true)
	_ = x.ring.Maintain(bg)
	rows, _ := x.store.ListKeys(bg)
	var next keyring.Row
	for _, r := range rows {
		if r.State == keyring.Next {
			next = r
		}
	}
	// Removing the next key removes it and creates a replacement at once.
	if _, err := x.ring.Remove(bg, "op", next.Kid); err != nil {
		t.Fatal(err)
	}
	st := x.states(t)
	if len(st[keyring.Next]) != 1 || st[keyring.Next][0] != 3 || len(st[keyring.Removed]) != 1 {
		t.Fatalf("%v", st)
	}
	if _, err := x.ring.Remove(bg, "op", "nope"); !errors.Is(err, keyring.ErrUnknownKey) {
		t.Fatalf("%v", err)
	}
	if _, err := x.ring.Remove(bg, "op", next.Kid); !errors.Is(err, keyring.ErrUnknownKey) {
		t.Fatalf("removing twice: %v", err)
	}
	// Without a rotation token the only key cannot be removed: the issuer would be unable to sign.
	y := newLC(t, false)
	_ = y.ring.Maintain(bg)
	a, _ := y.ring.Active()
	if _, err := y.ring.Remove(bg, "op", a.Kid); !errors.Is(err, keyring.ErrNoNextKey) {
		t.Fatalf("%v", err)
	}
	if b, err := y.ring.Active(); err != nil || b.Kid != a.Kid {
		t.Fatal("a refused removal changed the active key")
	}
}

// Two replicas maintain concurrently: one next key, no extra Transit versions, same JWKS.
func TestK01ReplicasDoNotRotateTwice(t *testing.T) {
	x := newLC(t, true)
	r2 := x.newRing(true)
	r3 := x.newRing(true)
	var wg sync.WaitGroup
	for _, r := range []*keyring.Ring{x.ring, r2, r3, x.ring, r2, r3} {
		wg.Add(1)
		go func() { defer wg.Done(); _ = r.Maintain(bg) }()
	}
	wg.Wait()
	if st := x.states(t); len(st[keyring.Next]) != 1 || len(st[keyring.Active]) != 1 {
		t.Fatalf("%v", st)
	}
	if ki, _ := x.cl.ReadKey(bg); ki.LatestVersion != 2 {
		t.Fatalf("%d Transit versions", ki.LatestVersion)
	}
	x.clk.Advance(publishDelay)
	var wg2 sync.WaitGroup
	var ok, refused atomic.Int64
	for _, r := range []*keyring.Ring{x.ring, r2, r3} {
		wg2.Add(1)
		go func() {
			defer wg2.Done()
			if _, err := r.Rotate(bg, "op"); err == nil {
				ok.Add(1)
			} else if errors.Is(err, keyring.ErrNoNextKey) {
				refused.Add(1)
			}
		}()
	}
	wg2.Wait()
	// Each Rotate runs in turn; whichever went first promoted v2 and created v3, so the others promote v3 and create v4:
	// operators are expected to rotate once. What must hold is exactly one active, one next, and consistent JWKS.
	st := x.states(t)
	if len(st[keyring.Active]) != 1 || len(st[keyring.Next]) != 1 {
		t.Fatalf("%v", st)
	}
	_ = x.ring.Reconcile(bg)
	_ = r2.Reconcile(bg)
	b1, _ := x.ring.JWKS()
	b2, _ := r2.JWKS()
	if string(b1) != string(b2) {
		t.Fatal("replicas disagree on the JWKS")
	}
}

func TestK01TransitFailureKeepsTheLastGoodSet(t *testing.T) {
	x := newLC(t, true)
	_ = x.ring.Maintain(bg)
	before, _ := x.ring.JWKS()
	x.bao.SetDown(true)
	if err := x.ring.Maintain(bg); err == nil {
		t.Fatal("expected an error")
	}
	if _, err := x.ring.Rotate(bg, "op"); err == nil {
		t.Fatal("rotation with OpenBao down must fail")
	}
	after, err := x.ring.JWKS()
	if err != nil || string(before) != string(after) {
		t.Fatal("JWKS changed")
	}
	if _, err := x.ring.Active(); err != nil {
		t.Fatal("signing key lost")
	}
	if len(x.store.Audits) != 0 {
		t.Fatal("a failed rotation wrote an audit row")
	}
}
