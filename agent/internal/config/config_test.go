package config

import (
	"bytes"
	"errors"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/yogzblr/jwks-issuer/agent/internal/exit"
	"github.com/yogzblr/jwks-issuer/agent/internal/redact"
)

type env map[string]string

func (e env) get(k string) string { return e[k] }
func (e env) all() []string {
	var out []string
	for k, v := range e {
		out = append(out, k+"="+v)
	}
	return out
}

var base = []string{"--endpoint-id", "orders", "--endpoint-url", "http://127.0.0.1:3000",
	"--piko-url", "https://piko.example.com/proxy/k8", "--tenant-id", "piko-jwt"}

func parse(t *testing.T, args []string, e env) (*Config, error) {
	t.Helper()
	var out bytes.Buffer
	c, _, err := Parse(args, e.get, e.all, &out)
	return c, err
}

func wantExit78(t *testing.T, err error, contains ...string) {
	t.Helper()
	if err == nil {
		t.Fatal("expected an error")
	}
	if exit.CodeOf(err) != 78 {
		t.Fatalf("exit code %d, want 78 (%v)", exit.CodeOf(err), err)
	}
	if strings.Contains(err.Error(), "\n") {
		t.Fatalf("not a one-line message: %q", err)
	}
	for _, c := range contains {
		if !strings.Contains(err.Error(), c) {
			t.Fatalf("message %q does not mention %q", err, c)
		}
	}
}

// P-01: flag beats variable beats default.
func TestPrecedence(t *testing.T) {
	e := env{"PIKO_ENDPOINT_ID": "from-env", "PIKO_ENDPOINT_URL": "http://127.0.0.1:1", "PIKO_PIKO_URL": "https://a.example/proxy/k8",
		"PIKO_TENANT_ID": "t", "PIKO_DRAIN_TIMEOUT": "7s", "PIKO_LOG_LEVEL": "debug"}
	c, err := parse(t, []string{"--endpoint-id", "from-flag", "--drain-timeout", "9s"}, e)
	if err != nil {
		t.Fatal(err)
	}
	if c.EndpointID != "from-flag" || c.DrainTimeout.Seconds() != 9 {
		t.Fatalf("flag did not win: %+v", c.EndpointID)
	}
	if c.LogLevel != "debug" || c.EndpointURL != "http://127.0.0.1:1" {
		t.Fatalf("variable not applied: %v %v", c.LogLevel, c.EndpointURL)
	}
	if c.MetricsAddr != ":9100" || c.RefreshFrac != 0.6 || c.CredentialFile != "/var/lib/piko-tunnel/credential" {
		t.Fatalf("defaults wrong: %+v", c)
	}
}

// P-32: every flag has its PIKO_ variable, PIKO_URL is an alias.
func TestEveryFlagHasItsVariable(t *testing.T) {
	for _, d := range defs {
		if got, want := EnvName(d.name), "PIKO_"+strings.ToUpper(strings.ReplaceAll(d.name, "-", "_")); got != want {
			t.Errorf("%s: %s != %s", d.name, got, want)
		}
	}
	e := env{"PIKO_ENDPOINT_ID": "x", "PIKO_ENDPOINT_URL": "http://127.0.0.1:1", "PIKO_URL": "https://b.example/proxy/k8", "PIKO_TENANT_ID": "t"}
	c, err := parse(t, nil, e)
	if err != nil || c.PikoURL != "https://b.example/proxy/k8" {
		t.Fatalf("PIKO_URL alias: %v %v", err, c)
	}
	// A trailing slash is normalized away; the token URL defaults to the Piko URL.
	c, err = parse(t, append([]string{}, "--endpoint-id", "x", "--endpoint-url", "http://h:1", "--piko-url", "https://h/proxy/k8/", "--tenant-id", "t"), env{})
	if err != nil || c.PikoURL != "https://h/proxy/k8" || c.TokenURL != "https://h/proxy/k8" {
		t.Fatalf("normalize: %v %+v", err, c)
	}
}

func TestUnknownPikoVariablesWarn(t *testing.T) {
	e := env{"PIKO_CREDENTIAL_FIL": "/x", "PIKO_ENROLLMENT_TOKEN": "", "PIKO_PROXY_AUTH_FILE": ""}
	c, err := parse(t, base, e)
	if err != nil {
		t.Fatal(err)
	}
	found := false
	for _, w := range c.Warnings {
		if strings.Contains(w, "PIKO_CREDENTIAL_FIL") {
			found = true
		}
		if strings.Contains(w, "PIKO_PROXY_AUTH_FILE") || strings.Contains(w, "PIKO_ENROLLMENT_TOKEN") {
			t.Errorf("known variable reported as unknown: %s", w)
		}
	}
	if !found {
		t.Fatalf("typo not reported: %v", c.Warnings)
	}
}

// P-01: each validation error exits 78 with a one-line message naming the flag.
func TestValidationErrors(t *testing.T) {
	tmp := t.TempDir()
	cases := []struct {
		name string
		args []string
		env  env
		want []string
	}{
		{"missing endpoint-id", []string{"--endpoint-url", "http://h:1", "--piko-url", "https://h/p", "--tenant-id", "t"}, nil, []string{"--endpoint-id"}},
		{"missing tenant", []string{"--endpoint-id", "e", "--endpoint-url", "http://h:1", "--piko-url", "https://h/p"}, nil, []string{"--tenant-id"}},
		{"bad endpoint url", append(append([]string{}, base...), "--endpoint-url", "ftp://x"), nil, []string{"--endpoint-url"}},
		{"http piko url", append(append([]string{}, base...), "--piko-url", "http://h/p"), nil, []string{"--piko-url", "--allow-insecure-piko"}},
		{"unparsable piko url", append(append([]string{}, base...), "--piko-url", "://x"), nil, []string{"--piko-url"}},
		{"proxy scheme", append(append([]string{}, base...), "--proxy", "ftp://p:1"), nil, []string{"--proxy", "scheme"}},
		{"proxy credentials", append(append([]string{}, base...), "--proxy", "http://u:p@p:3128"), nil, []string{"credentials", "--proxy-auth-file"}},
		{"mtls without dir", append(append([]string{}, base...), "--mtls=true"), nil, []string{"--mtls-dir"}},
		{"mtls missing folder", append(append([]string{}, base...), "--mtls=true", "--mtls-dir", filepath.Join(tmp, "nope")), nil, []string{"--mtls-dir"}},
		{"static without token file", append(append([]string{}, base...), "--auth-mode", "static"), nil, []string{"--token-file"}},
		{"bad auth mode", append(append([]string{}, base...), "--auth-mode", "x"), nil, []string{"--auth-mode"}},
		{"bad store", append(append([]string{}, base...), "--credential-store", "x"), nil, []string{"--credential-store"}},
		{"k8s without name", append(append([]string{}, base...), "--credential-store", "k8s-secret"), nil, []string{"--credential-secret-name"}},
		{"both token sources", append(append([]string{}, base...), "--enrollment-token-file", "/x"), env{"PIKO_ENROLLMENT_TOKEN": "pke_abc"}, []string{"twice", "PIKO_ENROLLMENT_TOKEN"}},
		{"bad uuid", append(append([]string{}, base...), "--agent-uuid", "not-a-uuid"), nil, []string{"--agent-uuid"}},
		{"bad level", append(append([]string{}, base...), "--log-level", "loud"), nil, []string{"--log-level"}},
		{"bad bool", append(append([]string{}, base...), "--enroll-only=maybe"), nil, []string{"enroll-only"}},
		{"bad duration var", base, env{"PIKO_DRAIN_TIMEOUT": "soon"}, []string{"drain-timeout"}},
		{"bad fraction", append(append([]string{}, base...), "--refresh-fraction", "1.5"), nil, []string{"--refresh-fraction"}},
		{"unknown flag", append(append([]string{}, base...), "--nope"), nil, []string{"unknown flag"}},
		{"positional", append(append([]string{}, base...), "extra"), nil, []string{"unexpected argument"}},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			_, err := parse(t, tc.args, tc.env)
			wantExit78(t, err, tc.want...)
		})
	}
}

// P-26: there is no flag that accepts the enrollment token.
func TestNoEnrollmentTokenFlag(t *testing.T) {
	_, err := parse(t, append(append([]string{}, base...), "--enrollment-token=pke_x"), nil)
	wantExit78(t, err, "unknown flag")
	if strings.Contains(err.Error(), "pke_x") {
		t.Fatalf("the message echoes the value: %v", err)
	}
	var out bytes.Buffer
	_, _, err = Parse([]string{"--help"}, env{}.get, env{}.all, &out)
	if !errors.Is(err, ErrHelp) {
		t.Fatalf("help: %v", err)
	}
	if strings.Contains(out.String(), "--enrollment-token ") || strings.Contains(out.String(), "--enrollment-token=") {
		t.Fatal("help documents an enrollment-token flag")
	}
}

func TestMTLSOffWithDirWarns(t *testing.T) {
	c, err := parse(t, append(append([]string{}, base...), "--mtls-dir", "/some"), nil)
	if err != nil {
		t.Fatal(err)
	}
	if len(c.Warnings) == 0 || !strings.Contains(c.Warnings[0], "--mtls-dir") {
		t.Fatalf("no warning: %v", c.Warnings)
	}
}

func TestInsecureNeedsFlagAndWarns(t *testing.T) {
	c, err := parse(t, append(append([]string{}, base...), "--piko-url", "http://127.0.0.1:1/proxy/k8", "--allow-insecure-piko"), nil)
	if err != nil {
		t.Fatal(err)
	}
	if len(c.Warnings) == 0 {
		t.Fatal("no insecure warning")
	}
}

// P-32: proxy credentials come from the auth file; HTTPS_PROXY only when --proxy is unset.
func TestProxySelection(t *testing.T) {
	authFile := filepath.Join(t.TempDir(), "auth")
	if err := os.WriteFile(authFile, []byte("alice:s3cret\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	target, _ := url.Parse("https://piko.example.com/proxy/k8")

	c, err := parse(t, append(append([]string{}, base...), "--proxy", "http://corp:3128", "--proxy-auth-file", authFile), env{"HTTPS_PROXY": "http://other:1"})
	if err != nil {
		t.Fatal(err)
	}
	p, err := c.ProxyFor(target)
	if err != nil || p.Host != "corp:3128" || p.User == nil || p.User.Username() != "alice" {
		t.Fatalf("explicit proxy with auth file: %v %v", p, err)
	}
	if c.ProxySource != "flag" {
		t.Fatalf("source %q", c.ProxySource)
	}

	c, err = parse(t, base, env{"HTTPS_PROXY": "http://envproxy:8080"})
	if err != nil {
		t.Fatal(err)
	}
	p, _ = c.ProxyFor(target)
	if p == nil || p.Host != "envproxy:8080" {
		t.Fatalf("HTTPS_PROXY not used: %v", p)
	}
	c.NoteEnvProxy(target)
	if c.ProxySource != "HTTPS_PROXY" {
		t.Fatalf("source %q", c.ProxySource)
	}

	c, _ = parse(t, base, env{"HTTPS_PROXY": "http://envproxy:8080", "NO_PROXY": "piko.example.com"})
	if p, _ := c.ProxyFor(target); p != nil {
		t.Fatalf("NO_PROXY ignored: %v", p)
	}
	c, _ = parse(t, base, env{})
	if p, _ := c.ProxyFor(target); p != nil {
		t.Fatalf("proxy with nothing configured: %v", p)
	}
}

// P-32 / P-26: the effective-configuration attributes carry no secret and no file content.
func TestLogAttrsHaveNoSecret(t *testing.T) {
	af := filepath.Join(t.TempDir(), "auth")
	_ = os.WriteFile(af, []byte("bob:hunter2"), 0o600)
	c, err := parse(t, append(append([]string{}, base...), "--proxy", "http://corp:3128", "--proxy-auth-file", af),
		env{"PIKO_ENROLLMENT_TOKEN": "pke_SECRETVALUE"})
	if err != nil {
		t.Fatal(err)
	}
	dump := ""
	for _, a := range c.LogAttrs() {
		dump += " " + strings.TrimSpace(strings.ReplaceAll(sprint(a), "\n", " "))
	}
	for _, bad := range []string{"pke_SECRETVALUE", "hunter2", "bob"} {
		if strings.Contains(dump, bad) {
			t.Fatalf("effective configuration leaks %q: %s", bad, dump)
		}
	}
	if c.EnrollmentTokenEnv != redact.Secret("pke_SECRETVALUE") {
		t.Fatal("token not read")
	}
}

func sprint(v any) string {
	switch x := v.(type) {
	case string:
		return x
	case bool:
		if x {
			return "true"
		}
		return "false"
	default:
		return "?"
	}
}

func TestVersionFlag(t *testing.T) {
	var out bytes.Buffer
	_, v, err := Parse([]string{"--version"}, env{}.get, env{}.all, &out)
	if err != nil || !v {
		t.Fatalf("version: %v %v", v, err)
	}
}

func TestCanonicalUUID(t *testing.T) {
	good := "123e4567-e89b-42d3-a456-426614174000"
	if !IsCanonicalUUIDv4(good) {
		t.Fatal("good uuid rejected")
	}
	for _, bad := range []string{"", "123E4567-E89B-42D3-A456-426614174000", "123e4567-e89b-12d3-a456-426614174000", good + "0", "x"} {
		if IsCanonicalUUIDv4(bad) {
			t.Errorf("accepted %q", bad)
		}
	}
}

// K-8: credentials in HTTPS_PROXY / HTTP_PROXY are refused like those in --proxy (exit 78), and the value is never echoed.
func TestEnvProxyCredentialsAreRefused(t *testing.T) {
	for _, tc := range []struct{ name, val string }{
		{"HTTPS_PROXY", "http://alice:s3cret@corp:3128"},
		{"HTTPS_PROXY", "alice:s3cret@corp:3128"},
		{"HTTP_PROXY", "http://alice@corp:3128"},
	} {
		_, err := parse(t, base, env{tc.name: tc.val})
		wantExit78(t, err, "credentials in the proxy URL")
		if !strings.Contains(err.Error(), tc.name) || strings.Contains(err.Error(), "s3cret") || strings.Contains(err.Error(), "alice") {
			t.Fatalf("%s: message names the variable but must not echo the value: %v", tc.name, err)
		}
	}
	// Without credentials, with and without a scheme, and the environment ignored when --proxy is set.
	for _, v := range []string{"http://corp:3128", "corp:3128", ""} {
		if _, err := parse(t, base, env{"HTTPS_PROXY": v}); err != nil {
			t.Fatalf("%q: %v", v, err)
		}
	}
	if _, err := parse(t, append(append([]string{}, base...), "--proxy", "http://corp:3128"), env{"HTTPS_PROXY": "http://alice:s3cret@other:1"}); err != nil {
		t.Fatalf("an unused environment value must not fail the start: %v", err)
	}
}
