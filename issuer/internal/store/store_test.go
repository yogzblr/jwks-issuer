package store_test

import (
	"context"
	"errors"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/jackc/pgx/v5"

	"github.com/yogzblr/jwks-issuer/issuer/internal/secrets"
	"github.com/yogzblr/jwks-issuer/issuer/internal/store"
	"github.com/yogzblr/jwks-issuer/issuer/internal/testutil"
	"github.com/yogzblr/jwks-issuer/issuer/internal/uuidx"
)

var ctx = context.Background()
var t0 = time.Date(2026, 6, 1, 12, 0, 0, 0, time.UTC)

func fixture(t *testing.T) *store.DB {
	t.Helper()
	db := testutil.IntegrationEnv(t).SchemaDB(t)
	if _, err := store.InsertTenant(ctx, db.Pool, store.Tenant{ID: "payments", Name: "Payments"}, t0); err != nil {
		t.Fatal(err)
	}
	return db
}

func newKey(t *testing.T, db *store.DB, kind string, maxUses int, ttl time.Duration) (store.EnrollKey, string) {
	t.Helper()
	secret := secrets.NewEnrollmentKey()
	k, err := store.InsertEnrollKey(ctx, db.Pool, store.EnrollKey{ID: uuidx.New4(), Kind: kind, TenantID: "payments", Cluster: "k8", MaxUses: maxUses,
		ExpiresAt: t0.Add(ttl), CreatedBy: "test", Hash: secrets.Hash(secret)}, t0)
	if err != nil {
		t.Fatal(err)
	}
	return k, secret
}

func TestTenantsAndEndpointsCRUD(t *testing.T) {
	db := fixture(t)
	tn, err := store.GetTenant(ctx, db.Pool, "payments", false)
	if err != nil || tn.Status != "active" || len(tn.DefaultEndpoints) != 0 {
		t.Fatalf("%+v %v", tn, err)
	}
	if _, err := store.InsertTenant(ctx, db.Pool, store.Tenant{ID: "payments"}, t0); !errors.Is(err, store.ErrConflict) {
		t.Fatalf("duplicate tenant: %v", err)
	}
	if _, err := store.InsertTenant(ctx, db.Pool, store.Tenant{ID: "Bad Id"}, t0); !errors.Is(err, store.ErrInvalid) {
		t.Fatalf("bad tenant id: %v", err)
	}
	if _, err := store.GetTenant(ctx, db.Pool, "nope", false); !errors.Is(err, store.ErrNotFound) {
		t.Fatalf("missing: %v", err)
	}
	st := "disabled"
	def := []string{"orders-api"}
	tn, err = store.UpdateTenant(ctx, db.Pool, "payments", store.TenantPatch{Status: &st, DefaultEndpoints: &def}, t0.Add(time.Minute))
	if err != nil || tn.Status != "disabled" || len(tn.DefaultEndpoints) != 1 || tn.Name != "Payments" {
		t.Fatalf("%+v %v", tn, err)
	}
	if _, err := store.InsertEndpoint(ctx, db.Pool, store.Endpoint{ID: "orders-api", TenantID: "nope", Cluster: "k8"}, t0); !errors.Is(err, store.ErrInvalid) {
		t.Fatalf("endpoint of unknown tenant: %v", err)
	}
	if _, err := store.InsertEndpoint(ctx, db.Pool, store.Endpoint{ID: "orders-api", TenantID: "payments", Cluster: "k8"}, t0); err != nil {
		t.Fatal(err)
	}
	if _, err := store.InsertEndpoint(ctx, db.Pool, store.Endpoint{ID: "orders-api", TenantID: "payments", Cluster: "agent"}, t0); !errors.Is(err, store.ErrConflict) {
		t.Fatalf("endpoint id must be unique across clusters: %v", err)
	}
}

// Session 2 exit: one-time use of single keys, exact use counting of tenant keys, at the store level.
func TestSingleKeyOneTimeUse(t *testing.T) {
	db := fixture(t)
	k, _ := newKey(t, db, "single", 1, time.Hour)
	used, max, err := store.UseKey(ctx, db.Pool, k.ID, t0)
	if err != nil || used != 1 || max != 1 {
		t.Fatalf("%d %d %v", used, max, err)
	}
	if _, _, err := store.UseKey(ctx, db.Pool, k.ID, t0); !errors.Is(err, store.ErrKeyUnusable) {
		t.Fatalf("second use: %v", err)
	}
	got, _ := store.GetEnrollKey(ctx, db.Pool, k.ID)
	if got.Status != "used" || got.UsedCount != 1 || got.UsedAt == nil {
		t.Fatalf("%+v", got)
	}
}

func TestExactUseCountingUnderConcurrency(t *testing.T) {
	db := fixture(t)
	const maxUses, workers = 7, 30
	k, _ := newKey(t, db, "tenant", maxUses, time.Hour)
	var ok, refused atomic.Int64
	var wg sync.WaitGroup
	start := make(chan struct{})
	for i := 0; i < workers; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			<-start
			err := db.InTx(ctx, func(tx pgx.Tx) error {
				// The redemption order: lock the key row, then count the use.
				locked, err := store.FindEnrollKeyByHash(ctx, tx, k.Hash, true)
				if err != nil {
					return err
				}
				_, _, err = store.UseKey(ctx, tx, locked.ID, t0)
				return err
			})
			switch {
			case err == nil:
				ok.Add(1)
			case errors.Is(err, store.ErrKeyUnusable):
				refused.Add(1)
			default:
				t.Errorf("unexpected: %v", err)
			}
		}()
	}
	close(start)
	wg.Wait()
	if ok.Load() != maxUses || refused.Load() != workers-maxUses {
		t.Fatalf("ok=%d refused=%d, want %d and %d", ok.Load(), refused.Load(), maxUses, workers-maxUses)
	}
	got, _ := store.GetEnrollKey(ctx, db.Pool, k.ID)
	if got.UsedCount != maxUses || got.Status != "used" {
		t.Fatalf("used_count=%d status=%s", got.UsedCount, got.Status)
	}
	// The database refuses to go past max_uses even for a hand-written statement.
	if _, err := db.Pool.Exec(ctx, `UPDATE enrollment_tokens SET used_count = max_uses + 1 WHERE id=$1`, k.ID); err == nil {
		t.Fatal("used_count > max_uses must violate the constraint")
	}
}

func TestKeyExpiryIsExactAndRevokedIsRefused(t *testing.T) {
	db := fixture(t)
	k, _ := newKey(t, db, "tenant", 5, 15*time.Minute)
	if _, _, err := store.UseKey(ctx, db.Pool, k.ID, t0.Add(15*time.Minute-time.Nanosecond)); err != nil {
		t.Fatalf("just before expiry: %v", err)
	}
	if _, _, err := store.UseKey(ctx, db.Pool, k.ID, t0.Add(15*time.Minute)); !errors.Is(err, store.ErrKeyUnusable) {
		t.Fatalf("at expiry must be refused: %v", err)
	}
	k2, _ := newKey(t, db, "tenant", 5, time.Hour)
	rk, err := store.RevokeEnrollKey(ctx, db.Pool, k2.ID)
	if err != nil || rk.Status != "revoked" {
		t.Fatalf("%+v %v", rk, err)
	}
	if _, _, err := store.UseKey(ctx, db.Pool, k2.ID, t0); !errors.Is(err, store.ErrKeyUnusable) {
		t.Fatalf("revoked key used: %v", err)
	}
	if again, err := store.RevokeEnrollKey(ctx, db.Pool, k2.ID); err != nil || again.Status != "revoked" {
		t.Fatalf("revoke twice: %+v %v", again, err)
	}
	if _, err := store.RevokeEnrollKey(ctx, db.Pool, uuidx.New4()); !errors.Is(err, store.ErrNotFound) {
		t.Fatalf("unknown: %v", err)
	}
}

func TestKeyStoredOnlyAsHash(t *testing.T) {
	db := fixture(t)
	k, secret := newKey(t, db, "single", 1, time.Hour)
	if got, err := store.FindEnrollKeyByHash(ctx, db.Pool, secrets.Hash(secret), false); err != nil || got.ID != k.ID {
		t.Fatalf("lookup by hash: %v", err)
	}
	var n int
	if err := db.Pool.QueryRow(ctx, `SELECT count(*) FROM enrollment_tokens WHERE token_hash = $1`, []byte(secret)).Scan(&n); err != nil || n != 0 {
		t.Fatal("the plain secret must not be what is stored")
	}
	if _, err := store.FindEnrollKeyByHash(ctx, db.Pool, secrets.Hash("pke_unknown"), false); !errors.Is(err, store.ErrNotFound) {
		t.Fatalf("unknown hash: %v", err)
	}
}

func addAgent(t *testing.T, db *store.DB, id, tenant string) {
	t.Helper()
	cred := secrets.NewCredential()
	if err := store.InsertAgent(ctx, db.Pool, store.Agent{ID: id, TenantID: tenant, AgentKind: "single"}, secrets.Hash(cred), t0); err != nil {
		t.Fatal(err)
	}
}

func TestEndpointAssignmentRules(t *testing.T) {
	db := fixture(t)
	mustEP := func(id, tenant string, shared bool) {
		if _, err := store.InsertEndpoint(ctx, db.Pool, store.Endpoint{ID: id, TenantID: tenant, Cluster: "k8", Shared: shared}, t0); err != nil {
			t.Fatal(err)
		}
	}
	if _, err := store.InsertTenant(ctx, db.Pool, store.Tenant{ID: "retail"}, t0); err != nil {
		t.Fatal(err)
	}
	mustEP("orders", "payments", false)
	mustEP("billing", "payments", true)
	mustEP("retail-ep", "retail", false)
	a1, a2 := "11111111-1111-4111-8111-111111111111", "22222222-2222-4222-8222-222222222222"
	addAgent(t, db, a1, "payments")
	addAgent(t, db, a2, "payments")
	problem := func(err error) string {
		var p *store.EndpointProblem
		if errors.As(err, &p) {
			return p.Reason
		}
		return ""
	}
	if err := store.SetAgentEndpoints(ctx, db.Pool, a1, "payments", []string{"orders", "billing"}, t0); err != nil {
		t.Fatal(err)
	}
	// A second agent cannot take a non-shared endpoint; it can take the shared one.
	if r := problem(store.SetAgentEndpoints(ctx, db.Pool, a2, "payments", []string{"orders"}, t0)); r != "conflict" {
		t.Fatalf("conflict: %q", r)
	}
	if err := store.SetAgentEndpoints(ctx, db.Pool, a2, "payments", []string{"billing"}, t0); err != nil {
		t.Fatalf("shared endpoint: %v", err)
	}
	if r := problem(store.SetAgentEndpoints(ctx, db.Pool, a2, "payments", []string{"retail-ep"}, t0)); r != "tenant_mismatch" {
		t.Fatalf("tenant mismatch: %q", r)
	}
	if r := problem(store.SetAgentEndpoints(ctx, db.Pool, a2, "payments", []string{"ghost"}, t0)); r != "unknown" {
		t.Fatalf("unknown: %q", r)
	}
	// A failed assignment changes nothing.
	got, _ := store.GetAgent(ctx, db.Pool, a2, false)
	if len(got.Endpoints) != 1 || got.Endpoints[0] != "billing" {
		t.Fatalf("failed assignment changed state: %v", got.Endpoints)
	}
	// Re-assigning the same set to the same agent is fine; revoked endpoints are refused.
	if err := store.SetAgentEndpoints(ctx, db.Pool, a1, "payments", []string{"orders"}, t0); err != nil {
		t.Fatal(err)
	}
	rev := "revoked"
	if _, err := store.UpdateEndpoint(ctx, db.Pool, "orders", store.EndpointPatch{Status: &rev}, t0); err != nil {
		t.Fatal(err)
	}
	if r := problem(store.SetAgentEndpoints(ctx, db.Pool, a1, "payments", []string{"orders"}, t0)); r != "revoked" {
		t.Fatalf("revoked: %q", r)
	}
}

func TestConcurrentAssignmentOfOneEndpointHasOneWinner(t *testing.T) {
	db := fixture(t)
	if _, err := store.InsertEndpoint(ctx, db.Pool, store.Endpoint{ID: "solo", TenantID: "payments", Cluster: "k8"}, t0); err != nil {
		t.Fatal(err)
	}
	ids := []string{"11111111-1111-4111-8111-111111111111", "22222222-2222-4222-8222-222222222222", "33333333-3333-4333-8333-333333333333", "44444444-4444-4444-8444-444444444444"}
	for _, id := range ids {
		addAgent(t, db, id, "payments")
	}
	var wins atomic.Int64
	var wg sync.WaitGroup
	for _, id := range ids {
		wg.Add(1)
		go func() {
			defer wg.Done()
			err := db.InTx(ctx, func(tx pgx.Tx) error {
				return store.SetAgentEndpoints(ctx, tx, id, "payments", []string{"solo"}, t0)
			})
			if err == nil {
				wins.Add(1)
			}
		}()
	}
	wg.Wait()
	if wins.Load() != 1 {
		t.Fatalf("%d agents got the same non-shared endpoint", wins.Load())
	}
}

func TestOneCertificateOneAgentAndCascade(t *testing.T) {
	db := fixture(t)
	a1, a2 := "11111111-1111-4111-8111-111111111111", "22222222-2222-4222-8222-222222222222"
	addAgent(t, db, a1, "payments")
	addAgent(t, db, a2, "payments")
	fp1, fp2 := make([]byte, 32), make([]byte, 32)
	fp1[0], fp2[0] = 1, 2
	if err := store.BindCert(ctx, db.Pool, a1, "aabb", "0102", fp1, t0); err != nil {
		t.Fatal(err)
	}
	if err := store.BindCert(ctx, db.Pool, a2, "aabb", "0102", fp2, t0); !errors.Is(err, store.ErrConflict) {
		t.Fatalf("same registry key twice: %v", err)
	}
	if err := store.BindCert(ctx, db.Pool, a2, "aabb", "0103", fp1, t0); !errors.Is(err, store.ErrConflict) {
		t.Fatalf("same fingerprint twice: %v", err)
	}
	cert, err := store.InsertClientCert(ctx, db.Pool, store.ClientCert{IssuerID: "aabb", Serial: "0102", TenantID: "payments", AgentKind: "single",
		NotAfter: t0.Add(24 * time.Hour), CreatedBy: "pipeline"}, t0)
	if err != nil || cert.Endpoints != nil || cert.Status != "active" {
		t.Fatalf("%+v %v", cert, err)
	}
	if _, err := store.InsertClientCert(ctx, db.Pool, store.ClientCert{IssuerID: "aabb", Serial: "0102", TenantID: "payments", AgentKind: "single", NotAfter: t0}, t0); !errors.Is(err, store.ErrConflict) {
		t.Fatalf("duplicate registry key: %v", err)
	}
	if _, err := store.InsertClientCert(ctx, db.Pool, store.ClientCert{IssuerID: "AABB", Serial: "1", TenantID: "payments", AgentKind: "single", NotAfter: t0}, t0); !errors.Is(err, store.ErrInvalid) {
		t.Fatalf("non-canonical key must violate the check constraint: %v", err)
	}
	// Patch with endpoints set to a list, then back to null (default policy), then leave it alone.
	set, err := store.UpdateClientCert(ctx, db.Pool, "aabb", "0102", store.ClientCertPatch{EndpointsSet: true, Endpoints: []string{"orders"}}, t0)
	if err != nil || len(set.Endpoints) != 1 {
		t.Fatalf("%+v %v", set, err)
	}
	same, _ := store.UpdateClientCert(ctx, db.Pool, "aabb", "0102", store.ClientCertPatch{}, t0)
	if len(same.Endpoints) != 1 {
		t.Fatal("absent endpoints must not change the list")
	}
	null, _ := store.UpdateClientCert(ctx, db.Pool, "aabb", "0102", store.ClientCertPatch{EndpointsSet: true}, t0)
	if null.Endpoints != nil {
		t.Fatalf("null expected: %v", null.Endpoints)
	}
	// Cascade: the bound agent is disabled, the other is untouched; no bound agent is not an error.
	id, found, err := store.DisableAgentBoundToCert(ctx, db.Pool, "aabb", "0102", t0)
	if err != nil || !found || id != a1 {
		t.Fatalf("%q %v %v", id, found, err)
	}
	if _, found, err := store.DisableAgentBoundToCert(ctx, db.Pool, "aabb", "ffff", t0); err != nil || found {
		t.Fatalf("unbound: %v %v", found, err)
	}
	g1, _ := store.GetAgent(ctx, db.Pool, a1, false)
	g2, _ := store.GetAgent(ctx, db.Pool, a2, false)
	if g1.Status != "disabled" || !g1.HasCredential || g2.Status != "active" || g1.CertIssuerID != "aabb" || g1.CertSerial != "0102" {
		t.Fatalf("%+v %+v", g1, g2)
	}
}

func TestCredentialRotationGraceAndReset(t *testing.T) {
	db := fixture(t)
	id := "11111111-1111-4111-8111-111111111111"
	old := secrets.NewCredential()
	if err := store.InsertAgent(ctx, db.Pool, store.Agent{ID: id, TenantID: "payments", AgentKind: "replicated"}, secrets.Hash(old), t0); err != nil {
		t.Fatal(err)
	}
	if c, ok, err := store.AgentCredentialByHash(ctx, db.Pool, secrets.Hash(old), t0); err != nil || !ok || c.ID != id {
		t.Fatalf("current credential: %v %v", ok, err)
	}
	fresh := secrets.NewCredential()
	grace := t0.Add(10 * time.Minute)
	if err := store.RotateCredential(ctx, db.Pool, id, secrets.Hash(fresh), grace, t0); err != nil {
		t.Fatal(err)
	}
	if _, ok, _ := store.AgentCredentialByHash(ctx, db.Pool, secrets.Hash(fresh), t0); !ok {
		t.Fatal("new credential refused")
	}
	if _, ok, _ := store.AgentCredentialByHash(ctx, db.Pool, secrets.Hash(old), t0.Add(9*time.Minute)); !ok {
		t.Fatal("old credential must work inside the grace window")
	}
	if _, ok, _ := store.AgentCredentialByHash(ctx, db.Pool, secrets.Hash(old), t0.Add(10*time.Minute)); ok {
		t.Fatal("old credential must be refused after the grace window")
	}
	if err := store.RotateCredential(ctx, db.Pool, "nope", secrets.Hash(fresh), grace, t0); !errors.Is(err, store.ErrNotFound) {
		t.Fatalf("unknown agent: %v", err)
	}
	// Reset removes the agent, credential, binding and assignments; the UUID is free again.
	fp := make([]byte, 32)
	fp[0] = 9
	if err := store.BindCert(ctx, db.Pool, id, "aabb", "0102", fp, t0); err != nil {
		t.Fatal(err)
	}
	gone, err := store.ResetAgent(ctx, db.Pool, id)
	if err != nil || gone.ID != id || gone.AgentKind != "replicated" {
		t.Fatalf("%+v %v", gone, err)
	}
	if _, ok, _ := store.AgentCredentialByHash(ctx, db.Pool, secrets.Hash(fresh), t0); ok {
		t.Fatal("credential survived reset")
	}
	if _, err := store.GetAgent(ctx, db.Pool, id, false); !errors.Is(err, store.ErrNotFound) {
		t.Fatalf("agent survived reset: %v", err)
	}
	if err := store.InsertAgent(ctx, db.Pool, store.Agent{ID: id, TenantID: "payments", AgentKind: "single"}, secrets.Hash(secrets.NewCredential()), t0); err != nil {
		t.Fatalf("UUID not free after reset: %v", err)
	}
	if err := store.BindCert(ctx, db.Pool, id, "aabb", "0102", fp, t0); err != nil {
		t.Fatalf("certificate not free after reset: %v", err)
	}
	if _, err := store.ResetAgent(ctx, db.Pool, "nope"); !errors.Is(err, store.ErrNotFound) {
		t.Fatal(err)
	}
}

func TestRevokeAllForTenant(t *testing.T) {
	db := fixture(t)
	if _, err := store.InsertEndpoint(ctx, db.Pool, store.Endpoint{ID: "orders", TenantID: "payments", Cluster: "k8"}, t0); err != nil {
		t.Fatal(err)
	}
	addAgent(t, db, "11111111-1111-4111-8111-111111111111", "payments")
	k, _ := newKey(t, db, "tenant", 3, time.Hour)
	c, err := store.RevokeAllForTenant(ctx, db.Pool, "payments", t0)
	if err != nil || c.Endpoints != 1 || c.Agents != 1 || c.Keys != 1 {
		t.Fatalf("%+v %v", c, err)
	}
	tn, _ := store.GetTenant(ctx, db.Pool, "payments", false)
	ag, _ := store.GetAgent(ctx, db.Pool, "11111111-1111-4111-8111-111111111111", false)
	ep, _ := store.GetEndpoint(ctx, db.Pool, "orders")
	kk, _ := store.GetEnrollKey(ctx, db.Pool, k.ID)
	if tn.Status != "revoked" || ag.Status != "disabled" || ep.Status != "revoked" || kk.Status != "revoked" {
		t.Fatalf("%s %s %s %s", tn.Status, ag.Status, ep.Status, kk.Status)
	}
	if _, err := store.RevokeAllForTenant(ctx, db.Pool, "nope", t0); !errors.Is(err, store.ErrNotFound) {
		t.Fatal(err)
	}
}

func TestAuditRoundTripAndTransactionalFailure(t *testing.T) {
	db := fixture(t)
	if err := store.InsertAudit(ctx, db.Pool, store.AuditRow{At: t0, RequestID: "r1", Actor: "admin", Action: "tenant.create", Result: "ok", TenantID: "payments", Details: map[string]any{"n": 1}}); err != nil {
		t.Fatal(err)
	}
	rows, err := store.ListAudit(ctx, db.Pool, t0.Add(-time.Second), 10)
	if err != nil || len(rows) < 1 || rows[len(rows)-1].Action != "tenant.create" || rows[len(rows)-1].Details["n"] != float64(1) {
		t.Fatalf("%+v %v", rows, err)
	}
	if rows, _ := store.ListAudit(ctx, db.Pool, t0.Add(time.Second), 10); len(rows) != 0 {
		t.Fatal("since filter")
	}
	// A change and its audit row are one transaction: if the audit write fails, the change is rolled back.
	err = db.InTx(ctx, func(tx pgx.Tx) error {
		if _, err := store.InsertTenant(ctx, tx, store.Tenant{ID: "rolled-back"}, t0); err != nil {
			return err
		}
		return errors.New("audit write failed")
	})
	if err == nil {
		t.Fatal("expected failure")
	}
	if _, err := store.GetTenant(ctx, db.Pool, "rolled-back", false); !errors.Is(err, store.ErrNotFound) {
		t.Fatal("change survived a failed audit")
	}
}
