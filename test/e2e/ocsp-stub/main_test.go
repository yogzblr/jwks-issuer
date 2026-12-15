package main

import (
	"net/http"
	"net/http/httptest"
	"net/url"
	"testing"
)

func do(t *testing.T, h http.Handler, method, path string, hdr map[string]string) int {
	t.Helper()
	r := httptest.NewRequest(method, path, nil)
	for k, v := range hdr {
		r.Header.Set(k, v)
	}
	w := httptest.NewRecorder()
	h.ServeHTTP(w, r)
	return w.Code
}

func TestRevokeAndRestore(t *testing.T) {
	h := (&store{revoked: map[string]bool{}}).handler()
	issuer := "CN=Test CA,O=Piko Test"
	hdr := map[string]string{"X-Client-Issuer": issuer, "X-Client-Serial": "0abc"}
	if c := do(t, h, "GET", "/v1/status", hdr); c != 200 {
		t.Fatalf("good: %d", c)
	}
	p := "/v1/revocations/" + url.PathEscape(issuer) + "/0ABC"
	if c := do(t, h, "PUT", p, nil); c != 204 {
		t.Fatalf("put: %d", c)
	}
	if c := do(t, h, "GET", "/v1/status", hdr); c != 403 {
		t.Fatalf("revoked: %d", c)
	}
	if c := do(t, h, "DELETE", p, nil); c != 204 {
		t.Fatalf("delete: %d", c)
	}
	if c := do(t, h, "GET", "/v1/status", hdr); c != 200 {
		t.Fatalf("restored: %d", c)
	}
}

func TestMissingHeadersRefused(t *testing.T) {
	h := (&store{revoked: map[string]bool{}}).handler()
	if c := do(t, h, "GET", "/v1/status", nil); c != 403 {
		t.Fatalf("got %d", c)
	}
}
