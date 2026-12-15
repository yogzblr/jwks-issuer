package config

import (
	"net/url"
	"regexp"
	"strings"

	"github.com/yogzblr/jwks-issuer/agent/internal/exit"
	"github.com/yogzblr/jwks-issuer/agent/internal/logging"
	"github.com/yogzblr/jwks-issuer/agent/internal/tlsreload"
)

var canonicalUUID = regexp.MustCompile(`^[0-9a-f]{8}-[0-9a-f]{4}-4[0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}$`)

// IsCanonicalUUIDv4 reports whether s is a lowercase canonical version 4 UUID.
func IsCanonicalUUIDv4(s string) bool { return canonicalUUID.MatchString(s) }

func (c *Config) validate(set map[string]bool) error {
	need := func(v, flagName string) error {
		if v == "" {
			return exit.Configf("--%s (or %s) is required", flagName, EnvName(flagName))
		}
		return nil
	}
	if !c.EnrollOnly {
		if err := need(c.EndpointID, "endpoint-id"); err != nil {
			return err
		}
		if err := need(c.EndpointURL, "endpoint-url"); err != nil {
			return err
		}
	}
	if c.PikoURL == "" {
		return exit.Configf("--piko-url (or PIKO_PIKO_URL / PIKO_URL) is required")
	}
	if err := need(c.TenantID, "tenant-id"); err != nil {
		return err
	}
	if c.EndpointURL != "" {
		u, err := url.Parse(c.EndpointURL)
		if err != nil || (u.Scheme != "http" && u.Scheme != "https") || u.Host == "" {
			return exit.Configf("--endpoint-url (PIKO_ENDPOINT_URL): must be http(s)://host:port")
		}
	}
	if c.TokenURL == "" {
		c.TokenURL = c.PikoURL
	}
	for _, p := range []struct{ val, name string }{{c.PikoURL, "piko-url"}, {c.TokenURL, "token-url"}} {
		u, err := url.Parse(p.val)
		if err != nil || u.Host == "" || (u.Scheme != "http" && u.Scheme != "https") {
			return exit.Configf("--%s (%s): not a valid http(s) URL", p.name, EnvName(p.name))
		}
		if u.Scheme == "http" && !c.AllowInsecure {
			return exit.Configf("--%s (%s): an http URL needs --allow-insecure-piko (tests only)", p.name, EnvName(p.name))
		}
		if u.RawQuery != "" || u.Fragment != "" || u.User != nil {
			return exit.Configf("--%s (%s): must not contain credentials, a query or a fragment", p.name, EnvName(p.name))
		}
	}
	if c.AllowInsecure {
		c.Warnings = append(c.Warnings, "--allow-insecure-piko is set: http URLs are accepted (tests only)")
	}
	if _, ok := logging.ParseLevel(c.LogLevel); !ok {
		return exit.Configf("--log-level (PIKO_LOG_LEVEL): must be debug, info, warn or error")
	}
	switch c.AuthMode {
	case "jwt":
	case "static":
		if c.TokenFile == "" {
			return exit.Configf("--auth-mode=static needs --token-file (PIKO_TOKEN_FILE)")
		}
	default:
		return exit.Configf("--auth-mode (PIKO_AUTH_MODE): must be jwt or static")
	}
	switch c.CredentialStore {
	case "file":
		if c.AuthMode == "jwt" && c.CredentialFile == "" {
			return exit.Configf("--credential-file (PIKO_CREDENTIAL_FILE) must not be empty")
		}
	case "k8s-secret":
		if c.CredentialSecretName == "" {
			return exit.Configf("--credential-store=k8s-secret needs --credential-secret-name (PIKO_CREDENTIAL_SECRET_NAME)")
		}
	default:
		return exit.Configf("--credential-store (PIKO_CREDENTIAL_STORE): must be file or k8s-secret")
	}
	if c.EnrollmentTokenFile != "" && !c.EnrollmentTokenEnv.Empty() {
		return exit.Configf("enrollment token given twice: --enrollment-token-file / PIKO_ENROLLMENT_TOKEN_FILE and PIKO_ENROLLMENT_TOKEN; set only one")
	}
	if c.AgentUUID != "" && !IsCanonicalUUIDv4(c.AgentUUID) {
		return exit.Configf("--agent-uuid (PIKO_AGENT_UUID): not a canonical lowercase version 4 UUID")
	}
	if c.MTLS {
		if c.MTLSDir == "" {
			return exit.Configf("--mtls=true needs --mtls-dir (PIKO_MTLS_DIR)")
		}
		warn, err := tlsreload.Check(c.MTLSDir)
		if err != nil {
			return exit.Configf("--mtls-dir (PIKO_MTLS_DIR): %v", err)
		}
		c.Warnings = append(c.Warnings, warn...)
	} else if c.MTLSDir != "" {
		c.Warnings = append(c.Warnings, "--mtls-dir is ignored because --mtls=false")
	}
	if strings.TrimSpace(c.ProxyAuthFile) != "" && c.Proxy == nil {
		c.Warnings = append(c.Warnings, "--proxy-auth-file is ignored because --proxy is not set")
	}
	return nil
}
