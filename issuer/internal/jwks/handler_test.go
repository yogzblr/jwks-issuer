package jwks_test

import (
	"errors"
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/yogzblr/jwks-issuer/issuer/internal/jwks"
)

type src struct {
	b   []byte
	err error
}

func (s src) JWKS() ([]byte, error) { return s.b, s.err }

func do(h http.Handler, method, path string) *httptest.ResponseRecorder {
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, httptest.NewRequest(method, path, nil))
	return rec
}

func TestServesKeySet(t *testing.T) {
	h := jwks.Handler(src{b: []byte(`{"keys":[]}`)})
	r := do(h, "GET", jwks.Path)
	if r.Code != 200 || r.Body.String() != `{"keys":[]}` {
		t.Fatalf("%d %q", r.Code, r.Body.String())
	}
	if cc := r.Header().Get("Cache-Control"); cc != "public, max-age=60" {
		t.Fatalf("cache-control %q", cc)
	}
	if ct := r.Header().Get("Content-Type"); ct != "application/jwk-set+json" {
		t.Fatalf("content-type %q", ct)
	}
}

func TestNothingElseAnswers(t *testing.T) {
	h := jwks.Handler(src{b: []byte(`{}`)})
	for _, p := range []string{"/", "/healthz", "/metrics", "/v1/token", "/v1/enroll", "/internal/v1/tenants", "/.well-known/jwks.json/", "/.well-known/", "/.well-known/openid-configuration"} {
		if r := do(h, "GET", p); r.Code != 404 {
			t.Errorf("%s: %d", p, r.Code)
		}
	}
	for _, m := range []string{"POST", "PUT", "DELETE", "PATCH"} {
		r := do(h, m, jwks.Path)
		if r.Code != 405 || r.Header().Get("Allow") == "" {
			t.Errorf("%s: %d", m, r.Code)
		}
	}
}

func TestNotLoadedIs503NoCache(t *testing.T) {
	h := jwks.Handler(src{err: errors.New("not loaded")})
	r := do(h, "GET", jwks.Path)
	if r.Code != 503 || r.Header().Get("Cache-Control") != "no-store" {
		t.Fatalf("%d %q", r.Code, r.Header().Get("Cache-Control"))
	}
}
