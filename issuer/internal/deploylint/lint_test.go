// Package deploylint holds lint tests for the deployment files shipped with the issuer: the Piko authentication values
// (one per cluster), the compose Piko configurations, and the proxy-access policy.
package deploylint

import (
	"bytes"
	"errors"
	"io"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"gopkg.in/yaml.v3"
)

func load(t *testing.T, path string) map[string]any {
	t.Helper()
	b, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	var m map[string]any
	if err := yaml.Unmarshal(b, &m); err != nil {
		t.Fatalf("%s: %v", path, err)
	}
	return m
}

func dig(m map[string]any, keys ...string) (any, bool) {
	var cur any = m
	for _, k := range keys {
		mm, ok := cur.(map[string]any)
		if !ok {
			return nil, false
		}
		if cur, ok = mm[k]; !ok {
			return nil, false
		}
	}
	return cur, true
}

// tenantAuth returns the auth block of the Piko tenant "piko-jwt": the agent always sends x-piko-tenant-id: piko-jwt and
// Piko at 5582231 refuses a non-empty tenant id that is not listed under upstream.tenants (K-1).
func tenantAuth(m map[string]any) (map[string]any, bool) {
	ts, _ := dig(m, "upstream", "tenants")
	list, _ := ts.([]any)
	for _, e := range list {
		em, _ := e.(map[string]any)
		if em["id"] == "piko-jwt" {
			a, ok := em["auth"].(map[string]any)
			return a, ok
		}
	}
	return nil, false
}

// authProblems applies the rules of prompt 3 section 10 to one Piko server configuration.
func authProblems(m map[string]any, wantAudience string) []string {
	var out []string
	a, ok := tenantAuth(m)
	if !ok {
		out = append(out, "upstream.tenants has no tenant piko-jwt with an auth block (the agent's tenant id would be refused: unknown tenant)")
		a = map[string]any{}
	}
	if _, has := dig(m, "upstream", "auth"); has {
		out = append(out, "upstream.auth (default tenant) is set; the JWT rules belong under upstream.tenants[piko-jwt].auth")
	}
	for _, k := range []string{"issuer", "audience"} {
		if v, ok := dig(a, k); !ok || v == "" || v == nil {
			out = append(out, "tenant auth."+k+" is missing")
		}
	}
	for _, k := range []string{"endpoint", "cache_ttl", "timeout"} {
		if v, ok := dig(a, "jwks", k); !ok || v == "" || v == nil {
			out = append(out, "tenant auth.jwks."+k+" is missing (Piko has no default)")
		}
	}
	if ep, _ := dig(a, "jwks", "endpoint"); strings.HasPrefix(toString(ep), "file://") {
		out = append(out, "a file:// JWKS never reloads")
	}
	aud, _ := dig(a, "audience")
	if wantAudience != "" && aud != wantAudience {
		out = append(out, "audience is not "+wantAudience)
	}
	if strings.HasPrefix(strings.ToLower(toString(aud)), "piko-proxy:") {
		out = append(out, "a proxy audience (D-14)")
	}
	if _, ok := dig(m, "proxy", "auth"); ok { // D-14: no token authentication on the proxy port in phase 1
		out = append(out, "contains proxy.auth, which decision D-14 forbids in phase 1")
	}
	return out
}

func lintPikoAuth(t *testing.T, name string, m map[string]any, wantAudience string) {
	t.Helper()
	for _, p := range authProblems(m, wantAudience) {
		t.Errorf("%s: %s", name, p)
	}
}

func toString(v any) string { s, _ := v.(string); return s }

func TestValuesAuthPerCluster(t *testing.T) {
	files, _ := filepath.Glob("../../deploy/piko/values-auth-*.yaml")
	if len(files) != 2 {
		t.Fatalf("expected one values file per cluster (k8, agent), found %v", files)
	}
	auds := map[string]string{}
	for _, f := range files {
		cluster := strings.TrimSuffix(strings.TrimPrefix(filepath.Base(f), "values-auth-"), ".yaml")
		m := load(t, f)
		lintPikoAuth(t, f, m, "piko-"+cluster)
		ta, _ := tenantAuth(m)
		a, _ := dig(ta, "audience")
		if prev, dup := auds[toString(a)]; dup {
			t.Errorf("%s and %s share an audience: a token would work on both clusters", f, prev)
		}
		auds[toString(a)] = f
	}
}

// The compose Piko servers follow the same rules (and differ from production only in cache_ttl).
func TestComposePikoConfigs(t *testing.T) {
	for file, aud := range map[string]string{"server-k8.yaml": "piko-k8", "server-agent.yaml": "piko-agent"} {
		m := load(t, filepath.Join("../../../deploy/compose/piko", file))
		lintPikoAuth(t, file, m, aud)
		ta, _ := tenantAuth(m)
		if ttl, _ := dig(ta, "jwks", "cache_ttl"); ttl != "10s" {
			t.Errorf("%s: cache_ttl %v; the compose issuer assumes JWKS_CACHE_TTL=10s", file, ttl)
		}
	}
}

// The linter really fails on bad input.
func TestLintCatchesBadValues(t *testing.T) {
	// tenant wraps an auth block (written at 8 spaces) into the shape Piko needs.
	tenant := func(pre, auth string) string {
		return pre + "upstream:\n  tenants:\n    - id: piko-jwt\n      auth:\n" + auth
	}
	jwks := "        jwks: {endpoint: http://a, cache_ttl: 1m, timeout: 5s}\n"
	good := tenant("", "        issuer: x\n        audience: a\n"+jwks)
	var gm map[string]any
	if err := yaml.Unmarshal([]byte(good), &gm); err != nil {
		t.Fatal(err)
	}
	if p := authProblems(gm, "a"); len(p) != 0 { // the baseline passes, so each case below fails for its own reason
		t.Fatalf("baseline document has problems: %v", p)
	}
	bad := map[string]string{
		"no audience":    tenant("", "        issuer: x\n"+jwks),
		"no cache_ttl":   tenant("", "        issuer: x\n        audience: a\n        jwks: {endpoint: http://a, timeout: 5s}\n"),
		"no timeout":     tenant("", "        issuer: x\n        audience: a\n        jwks: {endpoint: http://a, cache_ttl: 1m}\n"),
		"file jwks":      tenant("", "        issuer: x\n        audience: a\n        jwks: {endpoint: 'file:///k', cache_ttl: 1m, timeout: 5s}\n"),
		"proxy.auth":     tenant("proxy:\n  auth:\n    audience: a\n", "        issuer: x\n        audience: a\n"+jwks),
		"proxy audience": tenant("", "        issuer: x\n        audience: 'piko-proxy:k8'\n"+jwks),
		"K-1 upstream.auth only (the agent's tenant id is refused)": "upstream:\n  auth:\n    issuer: x\n    audience: a\n    jwks: {endpoint: http://a, cache_ttl: 1m, timeout: 5s}\n",
		"another tenant id only":                                    "upstream:\n  tenants:\n    - id: other\n      auth:\n        issuer: x\n        audience: a\n" + jwks,
	}
	for name, doc := range bad {
		var m map[string]any
		if err := yaml.Unmarshal([]byte(doc), &m); err != nil {
			t.Fatal(err)
		}
		if len(authProblems(m, "")) == 0 {
			t.Errorf("%s: the lint did not fail", name)
		}
	}
}

// config/k8s/04-piko-proxy-access.yaml (and the shipped copy) parse and the NetworkPolicy lists ports 8000 to 8003.
func TestProxyAccessPolicy(t *testing.T) {
	for _, path := range []string{"../../../config/k8s/04-piko-proxy-access.yaml", "../../deploy/k8s/piko-proxy-access.yaml"} {
		b, err := os.ReadFile(path)
		if err != nil {
			t.Fatal(err)
		}
		dec := yaml.NewDecoder(bytes.NewReader(b))
		var kinds []string
		ports := map[int]bool{}
		selectsPiko := false
		for {
			var doc map[string]any
			if err := dec.Decode(&doc); err != nil {
				if errors.Is(err, io.EOF) {
					break
				}
				t.Fatalf("%s: %v", path, err)
			}
			if doc == nil {
				continue
			}
			kind := toString(doc["kind"])
			kinds = append(kinds, kind)
			if kind != "NetworkPolicy" {
				continue
			}
			if sel, ok := dig(doc, "spec", "podSelector", "matchLabels", "app.kubernetes.io/name"); ok && sel == "piko" {
				selectsPiko = true
			}
			ing, _ := dig(doc, "spec", "ingress")
			for _, rule := range asList(ing) {
				pl, _ := dig(asMap(rule), "ports")
				for _, p := range asList(pl) {
					if n, ok := asMap(p)["port"].(int); ok {
						ports[n] = true
					}
				}
			}
		}
		if !contains(kinds, "NetworkPolicy") || !contains(kinds, "AuthorizationPolicy") {
			t.Errorf("%s: kinds %v", path, kinds)
		}
		if !selectsPiko {
			t.Errorf("%s: no NetworkPolicy selects the Piko pods", path)
		}
		for _, p := range []int{8000, 8001, 8002, 8003} {
			if !ports[p] {
				t.Errorf("%s: port %d is not listed", path, p)
			}
		}
	}
}

func TestShippedCopyEqualsConfig(t *testing.T) {
	a, _ := os.ReadFile("../../../config/k8s/04-piko-proxy-access.yaml")
	b, _ := os.ReadFile("../../deploy/k8s/piko-proxy-access.yaml")
	if !bytes.Equal(a, b) {
		t.Fatal("deploy/k8s/piko-proxy-access.yaml differs from config/k8s/04-piko-proxy-access.yaml: it is a copy")
	}
}

func asList(v any) []any         { l, _ := v.([]any); return l }
func asMap(v any) map[string]any { m, _ := v.(map[string]any); return m }
func contains(l []string, s string) bool {
	for _, x := range l {
		if x == s {
			return true
		}
	}
	return false
}
