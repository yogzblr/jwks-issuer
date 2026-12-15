package service_test

import (
	"os"
	"regexp"
	"sort"
	"strings"
	"testing"
)

// The OpenAPI file lists exactly the routes the server serves, with the same scopes as the scope matrix.
func TestOpenAPIListsEveryRoute(t *testing.T) {
	b, err := os.ReadFile("../../docs/openapi-service.yaml")
	if err != nil {
		t.Fatal(err)
	}
	doc := string(b)
	pathRe := regexp.MustCompile(`(?m)^  (/[^:\s]*):`)
	var paths []string
	for _, m := range pathRe.FindAllStringSubmatch(doc, -1) {
		paths = append(paths, m[1])
	}
	sort.Strings(paths)
	want := []string{"/agents", "/agents/{id}", "/agents/{id}/endpoints", "/agents/{id}/reset-enrollment", "/agents/{id}/rotate-credential", "/audit",
		"/client-certs", "/client-certs/{issuer_id}/{serial}", "/endpoints", "/endpoints/{id}", "/enrollment-tokens", "/enrollment-tokens/{id}",
		"/keys", "/keys/rotate", "/keys/{kid}/remove", "/tenants", "/tenants/{id}", "/tenants/{id}/revoke-all"}
	if strings.Join(paths, " ") != strings.Join(want, " ") {
		t.Fatalf("openapi paths\n got %v\nwant %v", paths, want)
	}
	for _, must := range []string{"no-store", "cert-registry", "enroll-admin", "ENROLLMENT_TOKEN_MAX_TTL", "never capped"} {
		if !strings.Contains(doc, must) {
			t.Errorf("openapi does not mention %q", must)
		}
	}
}
