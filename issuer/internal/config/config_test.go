package config

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func base() map[string]string {
	return map[string]string{
		"ISSUER_URL":         "https://issuer.example",
		"CLUSTERS":           "k8=piko-k8,agent=piko-agent",
		"DATABASE_URL":       "postgres://u@h/db",
		"OPENBAO_ADDR":       "http://bao:8200",
		"OPENBAO_TOKEN_FILE": "/tmp/token",
	}
}

func with(kv ...string) map[string]string {
	m := base()
	for i := 0; i < len(kv); i += 2 {
		if kv[i+1] == "-" {
			delete(m, kv[i])
		} else {
			m[kv[i]] = kv[i+1]
		}
	}
	return m
}

func TestDefaults(t *testing.T) {
	c, err := Load(MapEnv(base()))
	if err != nil {
		t.Fatal(err)
	}
	if c.TokenTTL != 600*time.Second || c.EdgeAddr != ":8080" || c.ServiceAddr != ":8443" || c.JWKSAddr != ":8081" || c.OpsAddr != ":9090" {
		t.Fatalf("defaults: %+v", c)
	}
	if c.BreakGlass != "" {
		t.Fatal("break-glass must be off by default")
	}
	if c.CertBinding != "require" || c.CertTenantSource != "registry" || c.AuditFailMode != "closed" || c.ServiceAuth != "mesh" {
		t.Fatalf("secure defaults: %+v", c)
	}
	if len(c.EnrollmentModes) != 1 || c.EnrollmentModes[0] != "single" || c.ModeEnabled("tenant") {
		t.Fatalf("modes: %v", c.EnrollmentModes)
	}
	if c.EnrollmentTokenTTL != 15*time.Minute || c.EnrollmentTokenMax != 48*time.Hour || c.EnrollmentKeyMax != 500 {
		t.Fatalf("enrollment defaults: %+v", c)
	}
	if got := c.PublishDelay(); got != 10*time.Minute+120*time.Second {
		t.Fatalf("publish delay %s", got)
	}
	if a, ok := c.ClusterAudience("agent"); !ok || a != "piko-agent" {
		t.Fatal("cluster audience")
	}
	if _, ok := c.ClusterAudience("nope"); ok {
		t.Fatal("unknown cluster")
	}
}

func TestErrors(t *testing.T) {
	cases := []struct {
		name string
		env  map[string]string
		want string
	}{
		{"ttl over hard max", with("TOKEN_TTL", "901s"), "hard maximum"},
		{"ttl one hour", with("TOKEN_TTL", "1h"), "hard maximum"},
		{"ttl below floor", with("TOKEN_TTL", "20s"), "below the minimum"},
		{"bad duration", with("TOKEN_TTL", "ten"), "not a duration"},
		{"no clusters", with("CLUSTERS", "-"), "CLUSTERS: required"},
		{"bad cluster", with("CLUSTERS", "k8"), "not name=audience"},
		{"dup audience", with("CLUSTERS", "a=x,b=x"), "share the audience"},
		{"proxy audience refused", with("CLUSTERS", "k8=piko-proxy:k8"), "proxy audience"},
		{"issuer url", with("ISSUER_URL", "issuer"), "absolute URL"},
		{"no db", with("DATABASE_URL", "-"), "DATABASE_URL"},
		{"no openbao", with("OPENBAO_ADDR", "-"), "OPENBAO_ADDR"},
		{"no token file", with("OPENBAO_TOKEN_FILE", "-"), "OPENBAO_TOKEN_FILE"},
		{"unknown mode", with("ENROLLMENT_MODES", "single,multi"), "unknown mode"},
		{"enroll ttl over max", with("ENROLLMENT_TOKEN_TTL", "49h"), "exceeds ENROLLMENT_TOKEN_MAX_TTL"},
		{"enroll ttl below 1m", with("ENROLLMENT_TOKEN_TTL", "30s"), "at least 1m"},
		{"enroll max below 1m", with("ENROLLMENT_TOKEN_MAX_TTL", "30s", "ENROLLMENT_TOKEN_TTL", "1m"), "at least 1m"},
		{"enroll ttl unparsable", with("ENROLLMENT_TOKEN_TTL", "soon"), "not a duration"},
		{"subject_ou needs dev", with("CERT_TENANT_SOURCE", "subject_ou"), "DEV_MODE"},
		{"san prefix needs dev", with("CERT_TENANT_SOURCE", "san_uri_prefix:spiffe://x/"), "DEV_MODE"},
		{"unknown tenant source", with("CERT_TENANT_SOURCE", "magic"), "CERT_TENANT_SOURCE"},
		{"binding off needs dev", with("CERT_BINDING", "off"), "DEV_MODE"},
		{"mtls needs files", with("SERVICE_AUTH", "mtls"), "SERVICE_TLS_CERT_FILE"},
		{"unknown service auth", with("SERVICE_AUTH", "none"), "SERVICE_AUTH"},
		{"audit mode", with("AUDIT_FAIL_MODE", "maybe"), "AUDIT_FAIL_MODE"},
		{"k8s needs role", with("OPENBAO_AUTH", "kubernetes"), "OPENBAO_K8S_ROLE"},
		{"breakglass not loopback", with("BREAKGLASS_ADDR", "0.0.0.0:8082"), "loopback"},
		{"breakglass all interfaces", with("BREAKGLASS_ADDR", ":8082"), "loopback"},
		{"breakglass public ip", with("BREAKGLASS_ADDR", "10.1.2.3:8082"), "loopback"},
		{"breakglass no port", with("BREAKGLASS_ADDR", "127.0.0.1"), "loopback"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			_, err := Load(MapEnv(tc.env))
			if err == nil {
				t.Fatal("expected error")
			}
			if !strings.Contains(err.Error(), tc.want) {
				t.Fatalf("error %q does not contain %q", err, tc.want)
			}
		})
	}
}

func TestDevModeAllowsDevSettings(t *testing.T) {
	c, err := Load(MapEnv(with("DEV_MODE", "true", "CERT_TENANT_SOURCE", "subject_ou", "CERT_BINDING", "off")))
	if err != nil {
		t.Fatal(err)
	}
	if c.CertTenantSource != "subject_ou" || c.CertBinding != "off" {
		t.Fatal("dev settings not applied")
	}
}

func TestTestOnlyTTLFloor(t *testing.T) {
	c, err := Load(MapEnv(with("TOKEN_TTL", "20s", "TOKEN_TTL_MIN", "10s")))
	if err != nil {
		t.Fatal(err)
	}
	if c.TokenTTL != 20*time.Second {
		t.Fatal(c.TokenTTL)
	}
	// The hard cap still holds when the floor is lowered.
	if _, err := Load(MapEnv(with("TOKEN_TTL", "901s", "TOKEN_TTL_MIN", "10s"))); err == nil {
		t.Fatal("cap must hold")
	}
}

func TestFileIndirection(t *testing.T) {
	dir := t.TempDir()
	f := filepath.Join(dir, "dburl")
	if err := os.WriteFile(f, []byte("postgres://secret@h/db\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	m := with("DATABASE_URL", "-", "DATABASE_URL_FILE", f)
	c, err := Load(MapEnv(m))
	if err != nil {
		t.Fatal(err)
	}
	if c.DatabaseURL != "postgres://secret@h/db" {
		t.Fatalf("got %q", c.DatabaseURL)
	}
	// A missing file is a configuration error naming the variable, never its content.
	m["DATABASE_URL_FILE"] = filepath.Join(dir, "missing")
	if _, err := Load(MapEnv(m)); err == nil || !strings.Contains(err.Error(), "DATABASE_URL_FILE") {
		t.Fatalf("expected DATABASE_URL_FILE error, got %v", err)
	}
}

func TestAllErrorsReportedTogether(t *testing.T) {
	_, err := Load(MapEnv(map[string]string{}))
	if err == nil {
		t.Fatal("expected error")
	}
	for _, want := range []string{"CLUSTERS", "ISSUER_URL", "DATABASE_URL", "OPENBAO_ADDR"} {
		if !strings.Contains(err.Error(), want) {
			t.Errorf("missing %s in %q", want, err)
		}
	}
}

func TestRetireKeep(t *testing.T) {
	c, _ := Load(MapEnv(with("JWKS_CACHE_TTL", "10s")))
	if c.RetireKeep() != 900*time.Second+10*time.Second+120*time.Second {
		t.Fatal(c.RetireKeep())
	}
}

func TestBreakGlassLoopbackAccepted(t *testing.T) {
	for _, a := range []string{"127.0.0.1:8082", "localhost:8082", "[::1]:8082"} {
		c, err := Load(MapEnv(with("BREAKGLASS_ADDR", a)))
		if err != nil || c.BreakGlass != a {
			t.Errorf("%s: %v", a, err)
		}
	}
}
