package enroll

import (
	"bytes"
	"context"
	"log/slog"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/yogzblr/jwks-issuer/agent/internal/config"
	"github.com/yogzblr/jwks-issuer/agent/internal/credstore"
	"github.com/yogzblr/jwks-issuer/agent/internal/exit"
	"github.com/yogzblr/jwks-issuer/agent/internal/redact"
	"github.com/yogzblr/jwks-issuer/agent/internal/tokenclient"
	"github.com/yogzblr/jwks-issuer/agent/test/fakebackend"
	"github.com/yogzblr/jwks-issuer/agent/test/fakek8s"
)

var ctx = context.Background()

const key = "pke_AbC-123_xyz"

type harness struct {
	f      *fakebackend.Fake
	client *tokenclient.Client
	logs   *bytes.Buffer
	log    *slog.Logger
}

func newHarness(t *testing.T) *harness {
	f := fakebackend.New(t)
	f.AddEnrollKey(key)
	var logs bytes.Buffer
	h := &harness{f: f, logs: &logs, log: slog.New(slog.NewJSONHandler(&syncWriter{w: &logs}, nil))}
	h.client = &tokenclient.Client{BaseURL: f.URL + "/proxy/k8",
		HTTP: tokenclient.NewHTTPClient(nil, nil), Log: h.log}
	return h
}

type syncWriter struct {
	mu sync.Mutex
	w  *bytes.Buffer
}

func (s *syncWriter) Write(p []byte) (int, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.w.Write(p)
}

func (h *harness) params(store credstore.Store) Params {
	return Params{Store: store, Client: h.client, Log: h.log, Timeout: 2 * time.Second, TokenEnv: key,
		PollInterval: 5 * time.Millisecond, Backoff: func(int) time.Duration { return time.Millisecond }}
}

func codeOf(t *testing.T, err error) int {
	t.Helper()
	if err == nil {
		t.Fatal("expected an error")
	}
	return exit.CodeOf(err)
}

// P-35: the UUID is a canonical lowercase v4 UUID from crypto/rand, saved before /v1/enroll.
func TestUUIDGeneratedAndSavedBeforeEnroll(t *testing.T) {
	h := newHarness(t)
	store := credstore.NewMemory(false)
	var seenInStore string
	h.f.EnrollHook = func(r *fakebackend.Request) *fakebackend.Response {
		rec, _ := store.Load(ctx)
		seenInStore = rec.AgentUUID
		return nil
	}
	res, err := Bootstrap(ctx, h.params(store))
	if err != nil {
		t.Fatal(err)
	}
	if !config.IsCanonicalUUIDv4(res.Record.AgentUUID) {
		t.Fatalf("uuid %q is not a canonical v4 UUID", res.Record.AgentUUID)
	}
	if seenInStore != res.Record.AgentUUID {
		t.Fatalf("the UUID was not in the store when /v1/enroll was called (%q)", seenInStore)
	}
	if !strings.Contains(string(h.f.Requests()[0].Body), res.Record.AgentUUID) {
		t.Fatal("the UUID was not sent in the body")
	}
	if a, b := NewUUIDv4(), NewUUIDv4(); a == b || !config.IsCanonicalUUIDv4(a) {
		t.Fatalf("generator: %s %s", a, b)
	}
}

// P-35: a lost response (200 never reaches the agent) followed by a retry reuses the same UUID, and
// a restart reuses it too.
func TestUUIDReusedAfterLostResponseAndRestart(t *testing.T) {
	h := newHarness(t)
	store := credstore.NewFile(filepath.Join(t.TempDir(), "credential"))
	var calls atomic.Int32
	h.f.EnrollHook = func(r *fakebackend.Request) *fakebackend.Response {
		if calls.Add(1) == 1 {
			return &fakebackend.Response{Status: 503, Body: `{}`} // the answer is lost
		}
		return nil
	}
	res, err := Bootstrap(ctx, h.params(store))
	if err != nil {
		t.Fatal(err)
	}
	reqs := h.f.Requests()
	if len(reqs) != 2 || !bytes.Equal(reqs[0].Body, reqs[1].Body) {
		t.Fatalf("retry changed the UUID: %d requests", len(reqs))
	}
	// Restart: the credential exists, the backend is not called and the UUID is the same.
	res2, err := Bootstrap(ctx, h.params(store))
	if err != nil || res2.Enrolled || res2.Record.AgentUUID != res.Record.AgentUUID || len(h.f.Requests()) != 2 {
		t.Fatalf("restart: %+v %v", res2, err)
	}
	// A UUID saved by a run that died before the backend call is reused by the next start.
	h2 := newHarness(t)
	store2 := credstore.NewMemory(false)
	store2.Set(credstore.Record{AgentUUID: "55555555-5555-4555-8555-555555555555"})
	res3, err := Bootstrap(ctx, h2.params(store2))
	if err != nil || res3.Record.AgentUUID != "55555555-5555-4555-8555-555555555555" {
		t.Fatalf("%+v %v", res3, err)
	}
}

// P-35: PIKO_AGENT_UUID overrides; a malformed value is a configuration error (exit 78).
func TestUUIDOverride(t *testing.T) {
	h := newHarness(t)
	store := credstore.NewMemory(false)
	p := h.params(store)
	p.UUID = "66666666-6666-4666-8666-666666666666"
	res, err := Bootstrap(ctx, p)
	if err != nil || res.Record.AgentUUID != p.UUID {
		t.Fatalf("%+v %v", res, err)
	}
	h2 := newHarness(t)
	p2 := h2.params(credstore.NewMemory(false))
	p2.UUID = "garbage"
	if _, err := Bootstrap(ctx, p2); codeOf(t, err) != 78 || len(h2.f.Requests()) != 0 {
		t.Fatalf("malformed override: %v", err)
	}
	// An override that disagrees with the stored UUID is refused before the backend is called.
	h3 := newHarness(t)
	s3 := credstore.NewMemory(false)
	s3.Set(credstore.Record{AgentUUID: "77777777-7777-4777-8777-777777777777"})
	p3 := h3.params(s3)
	p3.UUID = "88888888-8888-4888-8888-888888888888"
	if _, err := Bootstrap(ctx, p3); codeOf(t, err) != 78 || len(h3.f.Requests()) != 0 {
		t.Fatalf("conflicting override: %v", err)
	}
}

// P-17: success writes the credential atomically with mode 0600 before the first token is used; the
// enrollment token file is not read on the next start.
func TestEnrollWritesCredentialAndNeverReadsTokenAgain(t *testing.T) {
	h := newHarness(t)
	dir := t.TempDir()
	cred := filepath.Join(dir, "credential")
	tokFile := filepath.Join(dir, "enroll.token")
	os.WriteFile(tokFile, []byte(key+"\n"), 0o600)
	store := credstore.NewFile(cred)
	p := h.params(store)
	p.TokenEnv, p.TokenFile = "", tokFile
	res, err := Bootstrap(ctx, p)
	if err != nil {
		t.Fatal(err)
	}
	if !res.Enrolled || res.FirstToken.Access.Empty() {
		t.Fatalf("enrolled=%v token empty=%v", res.Enrolled, res.FirstToken.Access.Empty())
	}
	b, err := os.ReadFile(cred)
	if err != nil || strings.TrimSpace(string(b)) != res.Record.Credential.Reveal() {
		t.Fatalf("credential file: %q %v", b, err)
	}
	if fi, _ := os.Stat(cred); fi.Mode().Perm() != 0o600 {
		t.Fatalf("mode %v", fi.Mode().Perm())
	}
	// P-27: the spent token file was truncated and removed.
	if _, err := os.Stat(tokFile); !os.IsNotExist(err) {
		t.Fatalf("the spent token file still exists: %v", err)
	}
	// Next start: a file that would fail validation is never read, the backend is not called.
	os.WriteFile(tokFile, []byte("this is not a token"), 0o600)
	n := len(h.f.Requests())
	res2, err := Bootstrap(ctx, p)
	if err != nil || res2.Enrolled || res2.Record.Credential != res.Record.Credential || len(h.f.Requests()) != n {
		t.Fatalf("restart: %+v %v", res2, err)
	}
	b2, _ := os.ReadFile(tokFile)
	if string(b2) != "this is not a token" {
		t.Fatal("the token file was touched on the next start")
	}
}

// P-27: a read-only token file location only warns.
func TestSpentTokenFileRemovalFailureIsAWarning(t *testing.T) {
	if os.Geteuid() == 0 {
		t.Skip("running as root: a read-only directory does not stop remove")
	}
	h := newHarness(t)
	ro := t.TempDir()
	tokFile := filepath.Join(ro, "enroll.token")
	os.WriteFile(tokFile, []byte(key), 0o644)
	os.Chmod(ro, 0o500)
	defer os.Chmod(ro, 0o700)
	p := h.params(credstore.NewFile(filepath.Join(t.TempDir(), "credential")))
	p.TokenEnv, p.TokenFile = "", tokFile
	if _, err := Bootstrap(ctx, p); err != nil {
		t.Fatalf("enrollment must still succeed: %v", err)
	}
}

// P-24: the environment source behaves exactly like the file source (same request, same result).
func TestEnvAndFileSourcesAreEquivalent(t *testing.T) {
	var bodies []string
	for _, useEnv := range []bool{true, false} {
		h := newHarness(t)
		store := credstore.NewFile(filepath.Join(t.TempDir(), "credential"))
		store.SaveUUID(ctx, "99999999-9999-4999-8999-999999999999")
		p := h.params(store)
		if !useEnv {
			f := filepath.Join(t.TempDir(), "tok")
			os.WriteFile(f, []byte(key), 0o600)
			p.TokenEnv, p.TokenFile = "", f
		}
		res, err := Bootstrap(ctx, p)
		if err != nil || !res.Enrolled {
			t.Fatalf("env=%v: %v", useEnv, err)
		}
		r := h.f.Requests()[0]
		if r.Header.Get("Authorization") != "Bearer "+key || r.Path != "/proxy/k8/v1/enroll" {
			t.Fatalf("request: %v %s", r.Header, r.Path)
		}
		bodies = append(bodies, string(r.Body))
		fi, _ := os.Stat(filepath.Join(filepath.Dir(p.Store.(*credstore.File).Path()), "credential"))
		if fi.Mode().Perm() != 0o600 {
			t.Fatalf("mode %v", fi.Mode().Perm())
		}
	}
	if bodies[0] != bodies[1] {
		t.Fatalf("different requests: %v", bodies)
	}
}

// P-25: wrong-format tokens exit 78 before any call and the message does not echo the value.
func TestTokenFormatRejected(t *testing.T) {
	for _, bad := range []string{"", "   ", "abc_secretvalue", "pke_", "pke_has space", "pke_bad!char", "PKE_upper"} {
		h := newHarness(t)
		p := h.params(credstore.NewMemory(false))
		p.TokenEnv = redact.Secret(bad)
		_, err := Bootstrap(ctx, p)
		if bad == "" {
			// no token at all: "no enrollment token is given"
			if codeOf(t, err) != 78 {
				t.Fatalf("empty: %v", err)
			}
			continue
		}
		if codeOf(t, err) != 78 || len(h.f.Requests()) != 0 {
			t.Fatalf("%q: %v", bad, err)
		}
		if t2 := strings.TrimSpace(bad); t2 != "" && strings.Contains(err.Error(), t2) {
			t.Fatalf("the message echoes the value %q: %v", bad, err)
		}
	}
	// No credential and no token at all.
	h := newHarness(t)
	p := h.params(credstore.NewMemory(false))
	p.TokenEnv = ""
	if _, err := Bootstrap(ctx, p); codeOf(t, err) != 78 {
		t.Fatal(err)
	}
}

// P-18: an unwritable store exits 78 before /v1/enroll and does not burn the token.
func TestUnwritableStoreExits78BeforeEnroll(t *testing.T) {
	h := newHarness(t)
	f := filepath.Join(t.TempDir(), "afile")
	os.WriteFile(f, nil, 0o600)
	_, err := Bootstrap(ctx, h.params(credstore.NewFile(filepath.Join(f, "credential"))))
	if codeOf(t, err) != 78 || len(h.f.Requests()) != 0 {
		t.Fatalf("%v (requests %d)", err, len(h.f.Requests()))
	}
	// The token is still usable afterwards.
	if _, err := Bootstrap(ctx, h.params(credstore.NewFile(filepath.Join(t.TempDir(), "credential")))); err != nil {
		t.Fatalf("the token was burnt: %v", err)
	}
}

// P-29: the Kubernetes dry-run probe runs before /v1/enroll; 403 and 404 exit 78 naming the permission.
func TestK8sProbeBeforeEnroll(t *testing.T) {
	for _, st := range []int{403, 404} {
		h := newHarness(t)
		api := fakek8s.New(t)
		api.Status["PATCH"] = st
		s := k8sStore(t, api)
		_, err := Bootstrap(ctx, h.params(s))
		if codeOf(t, err) != 78 || len(h.f.Requests()) != 0 {
			t.Fatalf("status %d: %v", st, err)
		}
		if st == 403 && !strings.Contains(err.Error(), "patch") {
			t.Fatalf("message does not name the permission: %v", err)
		}
	}
	h := newHarness(t)
	api := fakek8s.New(t)
	s := k8sStore(t, api)
	res, err := Bootstrap(ctx, h.params(s))
	if err != nil || !res.Enrolled {
		t.Fatal(err)
	}
	if api.Data["credential"] != fakek8s.B64(res.Record.Credential.Reveal()) {
		t.Fatal("credential not in the Secret")
	}
	// A missing Secret at the first Load exits 78 before anything else.
	api.Missing = true
	h2 := newHarness(t)
	if _, err := Bootstrap(ctx, h2.params(s)); codeOf(t, err) != 78 || len(h2.f.Requests()) != 0 {
		t.Fatalf("missing Secret: %v", err)
	}
}

func k8sStore(t *testing.T, api *fakek8s.API) *credstore.K8s {
	s, err := credstore.NewK8s(credstore.K8sConfig{BaseURL: api.BaseURL, TokenFile: api.TokenFile, CAFile: api.CAFile,
		NSFile: api.NSFile, Name: fakek8s.SecretName, Key: "credential"})
	if err != nil {
		t.Fatal(err)
	}
	return s
}

// P-19 and P-40: 401, 403 and 400 exit 78 with a clear message, no polling, no secret in the text.
func TestRefusalsExit78(t *testing.T) {
	cases := []struct {
		name string
		resp fakebackend.Response
		want string
	}{
		{"401", fakebackend.Response{Status: 401, Body: `{"error":"unauthorized"}`}, "401"},
		{"403", fakebackend.Response{Status: 403, Body: `{"error":"forbidden","detail":"owner is agent-x"}`}, "403"},
		{"400", fakebackend.Response{Status: 400, Body: `{"error":"bad_request"}`}, "400"},
		{"edge 403", fakebackend.Response{Status: 403, ContentType: "text/html", Body: "<html>"}, "edge"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			h := newHarness(t)
			resp := tc.resp
			h.f.EnrollHook = func(*fakebackend.Request) *fakebackend.Response { return &resp }
			store := credstore.NewMemory(true)
			_, err := Bootstrap(ctx, h.params(store))
			if codeOf(t, err) != 78 || !strings.Contains(err.Error(), tc.want) {
				t.Fatalf("%v", err)
			}
			if len(h.f.Requests()) != 1 {
				t.Fatalf("retried: %d requests", len(h.f.Requests()))
			}
			// One load at the start; a 401 may read the store once more (a sibling may have enrolled).
			maxLoads := 1
			if tc.name == "401" {
				maxLoads = 2
			}
			if store.Loads > maxLoads {
				t.Fatalf("polled the store: %d loads", store.Loads)
			}
			rec, _ := store.Load(ctx)
			all := err.Error() + h.logs.String()
			for _, leak := range []string{key, rec.AgentUUID, "agent-x"} {
				if leak != "" && strings.Contains(all, leak) {
					t.Fatalf("leaked %q in %s", leak, all)
				}
			}
		})
	}
}

// P-19/P-37: 409 for a single agent (or a store that is not shared) exits 78 at once, no polling;
// the message covers the lost-response case.
func TestConflictSingleExitsAtOnce(t *testing.T) {
	for _, tc := range []struct {
		name   string
		kind   string
		shared bool
	}{{"single shared", "single", true}, {"replicated not shared", "replicated", false}} {
		t.Run(tc.name, func(t *testing.T) {
			h := newHarness(t)
			h.f.EnrollHook = func(*fakebackend.Request) *fakebackend.Response {
				return &fakebackend.Response{Status: 409, Body: `{"error":"already_enrolled","agent_kind":"` + tc.kind + `"}`}
			}
			store := credstore.NewMemory(tc.shared)
			store.Set(credstore.Record{})
			start := time.Now()
			_, err := Bootstrap(ctx, h.params(store))
			if codeOf(t, err) != 78 || !strings.Contains(err.Error(), "reset-enrollment") || !strings.Contains(err.Error(), "lost its response") {
				t.Fatalf("%v", err)
			}
			if store.Loads != 1 || time.Since(start) > time.Second {
				t.Fatalf("polled: loads=%d", store.Loads)
			}
		})
	}
}

// P-36: replicated 409 with a shared store: poll, adopt the sibling's UUID and credential.
func TestConflictReplicatedAdoptsSibling(t *testing.T) {
	h := newHarness(t)
	h.f.AgentKind = "replicated"
	h.f.EnrollHook = func(*fakebackend.Request) *fakebackend.Response {
		return &fakebackend.Response{Status: 409, Body: `{"error":"already_enrolled","agent_kind":"replicated"}`}
	}
	store := credstore.NewMemory(true)
	go func() {
		time.Sleep(60 * time.Millisecond)
		store.Set(credstore.Record{AgentUUID: "aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaaaa", Credential: "pkc_sibling"})
	}()
	res, err := Bootstrap(ctx, h.params(store))
	if err != nil {
		t.Fatal(err)
	}
	if !res.Adopted || res.Enrolled || res.Record.Credential != "pkc_sibling" || res.Record.AgentUUID != "aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaaaa" {
		t.Fatalf("%+v", res)
	}
	if !strings.Contains(h.logs.String(), "sibling") {
		t.Fatal("the adoption is not logged")
	}
	if store.Loads < 3 {
		t.Fatalf("did not poll: %d", store.Loads)
	}
}

// A one-time key spent by a sibling replica answers 401, not 409. If the sibling's credential is in
// the shared store by then, adopt it (the second replica must not exit 78).
func TestUnauthorizedAdoptsSiblingCredential(t *testing.T) {
	h := newHarness(t)
	store := credstore.NewMemory(true)
	h.f.EnrollHook = func(*fakebackend.Request) *fakebackend.Response {
		store.Set(credstore.Record{AgentUUID: "aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaaaa", Credential: "pkc_sibling"})
		return &fakebackend.Response{Status: 401, Body: `{"error":"unauthorized"}`}
	}
	res, err := Bootstrap(ctx, h.params(store))
	if err != nil {
		t.Fatal(err)
	}
	if !res.Adopted || res.Enrolled || res.Record.Credential != "pkc_sibling" {
		t.Fatalf("%+v", res)
	}
	if len(h.f.Requests()) != 1 {
		t.Fatalf("retried: %d requests", len(h.f.Requests()))
	}
}

// P-36: nothing appears before the timeout: exit 78 naming the reset.
func TestConflictReplicatedTimesOut(t *testing.T) {
	h := newHarness(t)
	h.f.EnrollHook = func(*fakebackend.Request) *fakebackend.Response {
		return &fakebackend.Response{Status: 409, Body: `{"error":"already_enrolled","agent_kind":"replicated"}`}
	}
	p := h.params(credstore.NewMemory(true))
	p.Timeout = 80 * time.Millisecond
	_, err := Bootstrap(ctx, p)
	if codeOf(t, err) != 78 || !strings.Contains(err.Error(), "reset") {
		t.Fatalf("%v", err)
	}
}

// Network errors and 5xx are retried until the window closes, then exit 1 (not 78).
func TestTransientRetriesThenExit1(t *testing.T) {
	h := newHarness(t)
	h.f.EnrollHook = func(*fakebackend.Request) *fakebackend.Response {
		return &fakebackend.Response{Status: 503, Body: `{}`}
	}
	p := h.params(credstore.NewMemory(false))
	p.Timeout = 50 * time.Millisecond
	p.Backoff = func(int) time.Duration { return 20 * time.Millisecond }
	_, err := Bootstrap(ctx, p)
	if codeOf(t, err) != 1 {
		t.Fatalf("%v", err)
	}
	if n := len(h.f.Requests()); n < 2 {
		t.Fatalf("not retried: %d", n)
	}
}

func TestRateLimitHonoursRetryAfter(t *testing.T) {
	h := newHarness(t)
	var n atomic.Int32
	h.f.EnrollHook = func(*fakebackend.Request) *fakebackend.Response {
		if n.Add(1) == 1 {
			return &fakebackend.Response{Status: 429, Body: `{}`, RetryAfter: "1"}
		}
		return nil
	}
	var slept time.Duration
	p := h.params(credstore.NewMemory(false))
	p.Sleep = func(_ context.Context, d time.Duration) error { slept += d; return nil }
	if _, err := Bootstrap(ctx, p); err != nil {
		t.Fatal(err)
	}
	if slept < time.Second {
		t.Fatalf("slept %s, expected at least the Retry-After", slept)
	}
}

// If the credential cannot be saved after enrolling, say so clearly (exit 1).
func TestSaveFailureAfterEnroll(t *testing.T) {
	h := newHarness(t)
	store := credstore.NewMemory(false)
	store.SaveCredentialErr = os.ErrPermission
	_, err := Bootstrap(ctx, h.params(store))
	if codeOf(t, err) != 1 || !strings.Contains(err.Error(), "could not be saved") {
		t.Fatalf("%v", err)
	}
}

// P-39: three replicas, one fake API server (Kubernetes store), one fake backend: exactly one
// enrollment is a 200; all end with the same credential and the same UUID.
func TestThreeReplicasShareOneIdentity(t *testing.T) {
	for _, mode := range []string{"k8s-secret", "file"} {
		t.Run(mode, func(t *testing.T) {
			h := newHarness(t)
			h.f.AgentKind = "replicated"
			api := fakek8s.New(t)
			dir := t.TempDir()
			mk := func() credstore.Store {
				if mode == "file" {
					return credstore.NewFile(filepath.Join(dir, "credential"))
				}
				return k8sStore(t, api)
			}
			results := make([]Result, 3)
			errs := make([]error, 3)
			var wg sync.WaitGroup
			for i := range results {
				wg.Add(1)
				go func() {
					defer wg.Done()
					p := h.params(mk())
					p.Timeout = 10 * time.Second
					p.PollInterval = 20 * time.Millisecond
					results[i], errs[i] = Bootstrap(ctx, p)
				}()
			}
			wg.Wait()
			for _, e := range errs {
				if e != nil {
					t.Fatal(e)
				}
			}
			if n := h.f.Enrollments(); n != 1 {
				t.Fatalf("%d successful enrollments, want exactly 1", n)
			}
			enrolled := 0
			for _, r := range results {
				if r.Enrolled {
					enrolled++
				}
				if r.Record.Credential != results[0].Record.Credential || r.Record.AgentUUID != results[0].Record.AgentUUID || !r.Record.HasCredential() {
					t.Fatalf("replicas disagree: %+v vs %+v", r.Record, results[0].Record)
				}
			}
			if enrolled != 1 {
				t.Fatalf("%d replicas report Enrolled, want 1", enrolled)
			}
		})
	}
}

// A concurrent enrollment in the Kubernetes store: the key was filled between enroll and save; use the
// stored credential and warn that an agent record was created in vain.
func TestK8sConcurrentSaveUsesStoredCredential(t *testing.T) {
	h := newHarness(t)
	api := fakek8s.New(t)
	api.OnPut = func(f *fakek8s.API) {
		f.Data["credential"] = fakek8s.B64("pkc_other")
		f.RV++
		f.OnPut = nil
	}
	s, _ := credstore.NewK8s(credstore.K8sConfig{BaseURL: api.BaseURL, TokenFile: api.TokenFile, CAFile: api.CAFile, NSFile: api.NSFile,
		Name: fakek8s.SecretName, Key: "credential", Logger: h.log})
	res, err := Bootstrap(ctx, h.params(s))
	if err != nil {
		t.Fatal(err)
	}
	if res.Enrolled || !res.Adopted || res.Record.Credential != "pkc_other" || !res.FirstToken.Access.Empty() {
		t.Fatalf("%+v", res)
	}
	if !strings.Contains(h.logs.String(), "in vain") {
		t.Fatal("no warning about the unused agent record")
	}
}

// K-7: the winner of a one-time key has not saved its credential yet when the loser gets 401 (the issuer answers the
// loser as soon as the winner's transaction commits). The loser waits one poll interval before its single re-read.
func TestUnauthorizedWaitsForSiblingBeforeReread(t *testing.T) {
	h := newHarness(t)
	store := credstore.NewMemory(true)
	h.f.EnrollHook = func(*fakebackend.Request) *fakebackend.Response {
		return &fakebackend.Response{Status: 401, Body: `{"error":"unauthorized"}`}
	}
	p := h.params(store)
	var slept []time.Duration
	p.Sleep = func(_ context.Context, d time.Duration) error {
		slept = append(slept, d)
		store.Set(credstore.Record{AgentUUID: "aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaaaa", Credential: "pkc_sibling"})
		return nil
	}
	res, err := Bootstrap(ctx, p)
	if err != nil {
		t.Fatal(err)
	}
	if !res.Adopted || res.Record.Credential != "pkc_sibling" || len(slept) != 1 || len(h.f.Requests()) != 1 {
		t.Fatalf("%+v slept=%v requests=%d", res, slept, len(h.f.Requests()))
	}
}
