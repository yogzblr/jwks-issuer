package credstore

import (
	"context"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"

	"errors"

	"github.com/yogzblr/jwks-issuer/agent/test/fakek8s"
)

var ctx = context.Background()

// P-17: the file store writes atomically with mode 0600.
func TestFileStore(t *testing.T) {
	dir := t.TempDir()
	s := NewFile(filepath.Join(dir, "sub", "credential"))
	if err := s.Probe(ctx); err != nil {
		t.Fatal(err)
	}
	if ents, _ := os.ReadDir(filepath.Join(dir, "sub")); len(ents) != 0 {
		t.Fatalf("probe left files behind: %v", ents)
	}
	rec, err := s.Load(ctx)
	if err != nil || rec.HasCredential() || rec.AgentUUID != "" {
		t.Fatalf("empty load: %+v %v", rec, err)
	}
	u, err := s.SaveUUID(ctx, "11111111-1111-4111-8111-111111111111")
	if err != nil || u != "11111111-1111-4111-8111-111111111111" {
		t.Fatal(u, err)
	}
	// The second writer adopts the first UUID (replicas on a shared volume).
	u2, _ := s.SaveUUID(ctx, "22222222-2222-4222-8222-222222222222")
	if u2 != u {
		t.Fatalf("second SaveUUID returned %s", u2)
	}
	c, ours, err := s.SaveCredential(ctx, "pkc_abc")
	if err != nil || !ours || c != "pkc_abc" {
		t.Fatal(c, ours, err)
	}
	fi, err := os.Stat(filepath.Join(dir, "sub", "credential"))
	if err != nil || fi.Mode().Perm() != 0o600 {
		t.Fatalf("mode: %v %v", fi, err)
	}
	rec, _ = s.Load(ctx)
	if rec.Credential != "pkc_abc" || rec.AgentUUID != u {
		t.Fatalf("load: %+v", rec)
	}
	if ents, _ := os.ReadDir(filepath.Join(dir, "sub")); len(ents) != 2 {
		t.Fatalf("temp files left: %v", ents)
	}
	if !s.Shared() || s.CacheCredential() {
		t.Fatal("file store flags")
	}
}

func TestFileStoreConcurrentUUID(t *testing.T) {
	dir := t.TempDir()
	var wg sync.WaitGroup
	res := make([]string, 8)
	for i := range res {
		wg.Add(1)
		go func() {
			defer wg.Done()
			s := NewFile(filepath.Join(dir, "credential"))
			res[i], _ = s.SaveUUID(ctx, strings.Repeat(string(rune('a'+i)), 8)+"-0000-4000-8000-000000000000")
		}()
	}
	wg.Wait()
	for _, r := range res {
		if r != res[0] || r == "" {
			t.Fatalf("replicas disagree: %v", res)
		}
	}
}

// P-18 (store half): an unwritable directory fails the probe.
func TestFileProbeUnwritable(t *testing.T) {
	if os.Geteuid() == 0 {
		t.Skip("running as root: directory permissions are not enforced")
	}
	dir := t.TempDir()
	os.Chmod(dir, 0o500)
	defer os.Chmod(dir, 0o700)
	if err := NewFile(filepath.Join(dir, "credential")).Probe(ctx); err == nil {
		t.Fatal("probe passed on a read-only directory")
	}
}

func TestFileProbeUnwritableViaFileAsDir(t *testing.T) {
	// Works as root too: the "directory" is a regular file.
	f := filepath.Join(t.TempDir(), "afile")
	os.WriteFile(f, nil, 0o600)
	if err := NewFile(filepath.Join(f, "credential")).Probe(ctx); err == nil {
		t.Fatal("probe passed under a regular file")
	}
}

// ---- Kubernetes store against a fake API server ----

func newFakeAPI(t *testing.T) (*fakek8s.API, K8sConfig) {
	f := fakek8s.New(t)
	return f, K8sConfig{BaseURL: f.BaseURL, TokenFile: f.TokenFile, CAFile: f.CAFile, NSFile: f.NSFile,
		Name: fakek8s.SecretName, Key: "credential"}
}

func b64(s string) string { return fakek8s.B64(s) }

func newK8s(t *testing.T, cfg K8sConfig) *K8s {
	s, err := NewK8s(cfg)
	if err != nil {
		t.Fatal(err)
	}
	return s
}

// P-28: Load decodes the key, empty is "not found", a missing Secret is an error, and the
// projected token file is re-read on every request.
func TestK8sLoad(t *testing.T) {
	f, cfg := newFakeAPI(t)
	s := newK8s(t, cfg)
	rec, err := s.Load(ctx)
	if err != nil || rec.HasCredential() {
		t.Fatalf("empty key: %+v %v", rec, err)
	}
	f.Data["credential"] = b64("pkc_xyz\n")
	f.Data["agent_uuid"] = b64("33333333-3333-4333-8333-333333333333")
	rec, err = s.Load(ctx)
	if err != nil || rec.Credential != "pkc_xyz" || rec.AgentUUID != "33333333-3333-4333-8333-333333333333" {
		t.Fatalf("load: %+v %v", rec, err)
	}
	os.WriteFile(cfg.TokenFile, []byte("sa-token-2"), 0o600)
	s.Load(ctx)
	if f.Tokens[0] != "Bearer sa-token-1" || f.Tokens[len(f.Tokens)-1] != "Bearer sa-token-2" {
		t.Fatalf("token not re-read: %v", f.Tokens)
	}
	f.Missing = true
	if _, err := s.Load(ctx); !errors.Is(err, ErrSecretMissing) {
		t.Fatalf("missing Secret: %v", err)
	}
	if !s.Shared() || !s.CacheCredential() {
		t.Fatal("k8s store flags")
	}
}

func TestK8sNamespaceDefaultsAndOutsideCluster(t *testing.T) {
	_, cfg := newFakeAPI(t)
	s := newK8s(t, cfg)
	if s.ns != "payments" {
		t.Fatalf("namespace from the file: %q", s.ns)
	}
	cfg.Namespace = "other"
	if s2 := newK8s(t, cfg); s2.ns != "other" {
		t.Fatal("explicit namespace ignored")
	}
	if _, err := NewK8s(K8sConfig{Name: "x"}); !errors.Is(err, ErrNotInCluster) {
		t.Fatalf("outside a cluster: %v", err)
	}
}

// P-29: the probe is a dry-run patch; 403 and 404 are named errors.
func TestK8sProbe(t *testing.T) {
	f, cfg := newFakeAPI(t)
	s := newK8s(t, cfg)
	if err := s.Probe(ctx); err != nil {
		t.Fatal(err)
	}
	if !strings.HasPrefix(f.Calls[0], "PATCH ") || !strings.Contains(f.Calls[0], "dryRun=All") {
		t.Fatalf("probe call: %v", f.Calls)
	}
	if len(f.Data) != 0 || f.RV != 1 {
		t.Fatal("the probe changed the Secret")
	}
	f.Status["PATCH"] = 403
	if err := s.Probe(ctx); !errors.Is(err, ErrNoPermission) || !strings.Contains(err.Error(), "acme-cred") {
		t.Fatalf("403: %v", err)
	}
	f.Status["PATCH"] = 404
	if err := s.Probe(ctx); !errors.Is(err, ErrSecretMissing) {
		t.Fatalf("404: %v", err)
	}
}

// P-30: Save writes with the observed resourceVersion and keeps other keys.
func TestK8sSave(t *testing.T) {
	f, cfg := newFakeAPI(t)
	s := newK8s(t, cfg)
	if u, err := s.SaveUUID(ctx, "44444444-4444-4444-8444-444444444444"); err != nil || u != "44444444-4444-4444-8444-444444444444" {
		t.Fatal(u, err)
	}
	c, ours, err := s.SaveCredential(ctx, "pkc_new")
	if err != nil || !ours || c != "pkc_new" {
		t.Fatal(c, ours, err)
	}
	if f.Data["credential"] != b64("pkc_new") || f.Data["agent_uuid"] != b64("44444444-4444-4444-8444-444444444444") {
		t.Fatalf("stored: %v", f.Data)
	}
}

func TestK8sSaveConflictKeyFilledByOther(t *testing.T) {
	f, cfg := newFakeAPI(t)
	s := newK8s(t, cfg)
	f.OnPut = func(f *fakek8s.API) { // a sibling fills the key between our GET and our PUT
		f.Data["credential"] = b64("pkc_sibling")
		f.RV++
		f.OnPut = nil
	}
	c, ours, err := s.SaveCredential(ctx, "pkc_mine")
	if err != nil || ours || c != "pkc_sibling" {
		t.Fatalf("expected the sibling's credential: %q %v %v", c, ours, err)
	}
	if f.Data["credential"] != b64("pkc_sibling") {
		t.Fatal("the sibling's credential was overwritten")
	}
}

func TestK8sSaveConflictRetriesThenGivesUp(t *testing.T) {
	f, cfg := newFakeAPI(t)
	s := newK8s(t, cfg)
	f.Conflict = 2
	if _, ours, err := s.SaveCredential(ctx, "pkc_a"); err != nil || !ours {
		t.Fatalf("two conflicts then success: %v %v", ours, err)
	}
	f.Data = map[string]string{}
	f.Conflict = 5
	before := f.Count("PUT")
	if _, _, err := s.SaveCredential(ctx, "pkc_b"); err == nil {
		t.Fatal("expected an error after repeated conflicts")
	}
	if got := f.Count("PUT") - before; got != 3 {
		t.Fatalf("expected exactly 3 PUT attempts, got %d", got)
	}
}

func TestK8sSaveForbidden(t *testing.T) {
	f, cfg := newFakeAPI(t)
	s := newK8s(t, cfg)
	f.Status["PUT"] = 403
	if _, _, err := s.SaveCredential(ctx, "pkc_a"); !errors.Is(err, ErrNoPermission) {
		t.Fatalf("%v", err)
	}
}

// 5xx is retried once.
func TestK8sRetriesOnce(t *testing.T) {
	f, cfg := newFakeAPI(t)
	s := newK8s(t, cfg)
	f.Status["GET"] = 503
	if _, err := s.Load(ctx); err == nil {
		t.Fatal("expected an error")
	}
	if len(f.Calls) != 2 {
		t.Fatalf("expected 1 retry (2 calls), got %v", f.Calls)
	}
}

// The Secret body and the credential never appear in an error.
func TestK8sErrorsHaveNoSecret(t *testing.T) {
	f, cfg := newFakeAPI(t)
	s := newK8s(t, cfg)
	f.Data["credential"] = b64("pkc_TOPSECRET")
	f.Status["GET"] = 500
	_, err := s.Load(ctx)
	if err == nil || strings.Contains(err.Error(), "TOPSECRET") {
		t.Fatalf("%v", err)
	}
}
