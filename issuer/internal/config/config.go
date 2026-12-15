// Package config reads the issuer configuration from the environment.
//
// Every setting comes from NAME; a secret or file-backed value may instead come from NAME_FILE (the file's
// content, trimmed). Settings that are themselves file paths (OPENBAO_TOKEN_FILE ...) are plain paths.
// Load never reads the clock or the network. Errors are returned as one clear line; main exits 78 (EX_CONFIG).
package config

import (
	"errors"
	"fmt"
	"net"
	"net/url"
	"os"
	"sort"
	"strconv"
	"strings"
	"time"
)

// Hard limits of the token profile (design decision D-4).
const (
	TokenTTLDefault = 600 * time.Second
	TokenTTLMax     = 900 * time.Second
)

// Cluster is one Piko cluster served by the issuer.
type Cluster struct {
	Name     string
	Audience string
}

// Config is the validated configuration.
type Config struct {
	EdgeAddr     string
	ServiceAddr  string
	JWKSAddr     string
	OpsAddr      string
	BreakGlass   string // empty: disabled
	ServiceAuth  string // mesh | mtls
	MeshTrustAck bool

	ServiceTLSCertFile  string
	ServiceTLSKeyFile   string
	ServiceClientCAFile string
	ServiceClientsFile  string

	IssuerURL string
	Clusters  []Cluster // ordered by name

	TokenTTL    time.Duration
	TokenTTLMin time.Duration // test-only floor (production: 1s is never used, default 60s)

	DatabaseURL          string
	DatabasePasswordFile string
	EventsDatabaseURL    string
	SchemaWait           time.Duration

	CertBinding        string // require | audit | off
	CertTenantSource   string // registry | subject_ou | san_uri_prefix:<prefix>
	EnrollmentModes    []string
	EnrollmentKeyMax   int
	EnrollmentTokenTTL time.Duration
	EnrollmentTokenMax time.Duration

	OpenBaoAddr            string
	OpenBaoCACertFile      string
	OpenBaoAuth            string // token-file | kubernetes
	OpenBaoK8sRole         string
	OpenBaoK8sJWTFile      string
	OpenBaoTokenFile       string
	OpenBaoRotateTokenFile string
	TransitMount           string
	TransitKey             string
	AutoCreateKey          bool
	RotationPeriod         time.Duration
	JWKSCacheTTL           time.Duration

	CredentialGrace time.Duration
	AuditFailMode   string // closed | open

	RateLimitMaxFailures int
	RateLimitWindow      time.Duration

	PreStopDelay time.Duration
	LogLevel     string
	DevMode      bool
}

// ExitCode is the process exit status for configuration errors (sysexits EX_CONFIG).
const ExitCode = 78

// Getenv abstracts the environment for tests.
type Getenv func(string) (string, bool)

// OSEnv reads the process environment.
func OSEnv(k string) (string, bool) { return os.LookupEnv(k) }

// MapEnv builds a Getenv from a map.
func MapEnv(m map[string]string) Getenv {
	return func(k string) (string, bool) { v, ok := m[k]; return v, ok }
}

type loader struct {
	env  Getenv
	errs []string
}

func (l *loader) fail(format string, a ...any) { l.errs = append(l.errs, fmt.Sprintf(format, a...)) }

// str returns NAME, or the trimmed content of NAME_FILE when NAME is unset.
func (l *loader) str(name, def string) string {
	if v, ok := l.env(name); ok && v != "" {
		return v
	}
	if f, ok := l.env(name + "_FILE"); ok && f != "" {
		b, err := os.ReadFile(f)
		if err != nil {
			l.fail("%s_FILE: %v", name, err)
			return def
		}
		return strings.TrimSpace(string(b))
	}
	return def
}

// path returns a plain value (no _FILE indirection); used for settings that are themselves file paths.
func (l *loader) path(name string) string {
	v, _ := l.env(name)
	return v
}

func (l *loader) dur(name string, def time.Duration) time.Duration {
	v := l.str(name, "")
	if v == "" {
		return def
	}
	d, err := time.ParseDuration(v)
	if err != nil {
		l.fail("%s: %q is not a duration", name, v)
		return def
	}
	return d
}

func (l *loader) integer(name string, def int) int {
	v := l.str(name, "")
	if v == "" {
		return def
	}
	n, err := strconv.Atoi(v)
	if err != nil {
		l.fail("%s: %q is not an integer", name, v)
		return def
	}
	return n
}

func (l *loader) boolean(name string, def bool) bool {
	v := l.str(name, "")
	if v == "" {
		return def
	}
	b, err := strconv.ParseBool(v)
	if err != nil {
		l.fail("%s: %q is not a boolean", name, v)
		return def
	}
	return b
}

// Load reads and validates the configuration. The error text is one line per problem joined with "; ".
func Load(env Getenv) (*Config, error) {
	l := &loader{env: env}
	c := &Config{
		EdgeAddr:               l.str("EDGE_ADDR", ":8080"),
		ServiceAddr:            l.str("SERVICE_ADDR", ":8443"),
		JWKSAddr:               l.str("JWKS_ADDR", ":8081"),
		OpsAddr:                l.str("OPS_ADDR", ":9090"),
		BreakGlass:             l.str("BREAKGLASS_ADDR", ""),
		ServiceAuth:            l.str("SERVICE_AUTH", "mesh"),
		MeshTrustAck:           l.boolean("MESH_TRUST_ACK", false),
		ServiceTLSCertFile:     l.path("SERVICE_TLS_CERT_FILE"),
		ServiceTLSKeyFile:      l.path("SERVICE_TLS_KEY_FILE"),
		ServiceClientCAFile:    l.path("SERVICE_CLIENT_CA_FILE"),
		ServiceClientsFile:     l.path("SERVICE_CLIENTS_FILE"),
		IssuerURL:              l.str("ISSUER_URL", ""),
		TokenTTL:               l.dur("TOKEN_TTL", TokenTTLDefault),
		TokenTTLMin:            l.dur("TOKEN_TTL_MIN", 60*time.Second),
		DatabaseURL:            l.str("DATABASE_URL", ""),
		DatabasePasswordFile:   l.path("DATABASE_PASSWORD_FILE"),
		EventsDatabaseURL:      l.str("EVENTS_DATABASE_URL", ""),
		SchemaWait:             l.dur("SCHEMA_WAIT", 2*time.Minute),
		CertBinding:            l.str("CERT_BINDING", "require"),
		CertTenantSource:       l.str("CERT_TENANT_SOURCE", "registry"),
		EnrollmentKeyMax:       l.integer("ENROLLMENT_KEY_MAX_USES", 500),
		EnrollmentTokenTTL:     l.dur("ENROLLMENT_TOKEN_TTL", 15*time.Minute),
		EnrollmentTokenMax:     l.dur("ENROLLMENT_TOKEN_MAX_TTL", 48*time.Hour),
		OpenBaoAddr:            l.str("OPENBAO_ADDR", ""),
		OpenBaoCACertFile:      l.path("OPENBAO_CACERT_FILE"),
		OpenBaoAuth:            l.str("OPENBAO_AUTH", "token-file"),
		OpenBaoK8sRole:         l.str("OPENBAO_K8S_ROLE", ""),
		OpenBaoK8sJWTFile:      l.str("OPENBAO_K8S_JWT_FILE", "/var/run/secrets/openbao/token"),
		OpenBaoTokenFile:       l.path("OPENBAO_TOKEN_FILE"),
		OpenBaoRotateTokenFile: l.path("OPENBAO_ROTATE_TOKEN_FILE"),
		TransitMount:           l.str("TRANSIT_MOUNT", "transit"),
		TransitKey:             l.str("TRANSIT_KEY", "piko-jwt"),
		AutoCreateKey:          l.boolean("AUTO_CREATE_KEY", false),
		RotationPeriod:         l.dur("ROTATION_PERIOD", 90*24*time.Hour),
		JWKSCacheTTL:           l.dur("JWKS_CACHE_TTL", 10*time.Minute),
		CredentialGrace:        l.dur("CREDENTIAL_GRACE", 10*time.Minute),
		AuditFailMode:          l.str("AUDIT_FAIL_MODE", "closed"),
		RateLimitMaxFailures:   l.integer("RATE_LIMIT_MAX_FAILURES", 10),
		RateLimitWindow:        l.dur("RATE_LIMIT_WINDOW", time.Minute),
		PreStopDelay:           l.dur("PRESTOP_DELAY", 5*time.Second),
		LogLevel:               l.str("LOG_LEVEL", "info"),
		DevMode:                l.boolean("DEV_MODE", false),
	}

	// Clusters.
	cs := l.str("CLUSTERS", "")
	if cs == "" {
		l.fail("CLUSTERS: required (name=audience,name=audience)")
	} else {
		seen := map[string]bool{}
		for _, part := range strings.Split(cs, ",") {
			name, aud, ok := strings.Cut(strings.TrimSpace(part), "=")
			name, aud = strings.TrimSpace(name), strings.TrimSpace(aud)
			switch {
			case !ok || name == "" || aud == "":
				l.fail("CLUSTERS: %q is not name=audience", part)
			case !validName(name):
				l.fail("CLUSTERS: cluster name %q must be lowercase letters, digits, - or _", name)
			case seen[name]:
				l.fail("CLUSTERS: duplicate cluster %q", name)
			case strings.HasPrefix(strings.ToLower(aud), "piko-proxy:"):
				l.fail("CLUSTERS: audience %q is a proxy audience; the issuer issues upstream tokens only (D-14)", aud)
			default:
				seen[name] = true
				c.Clusters = append(c.Clusters, Cluster{Name: name, Audience: aud})
			}
		}
		sort.Slice(c.Clusters, func(i, j int) bool { return c.Clusters[i].Name < c.Clusters[j].Name })
		auds := map[string]string{}
		for _, cl := range c.Clusters {
			if other, dup := auds[cl.Audience]; dup {
				l.fail("CLUSTERS: clusters %q and %q share the audience %q; a token must be valid for one cluster only", other, cl.Name, cl.Audience)
			}
			auds[cl.Audience] = cl.Name
		}
	}

	// Enrollment modes.
	modes := l.str("ENROLLMENT_MODES", "single")
	for _, m := range strings.Split(modes, ",") {
		m = strings.TrimSpace(m)
		switch m {
		case "single", "tenant":
			c.EnrollmentModes = append(c.EnrollmentModes, m)
		default:
			l.fail("ENROLLMENT_MODES: unknown mode %q (single, tenant)", m)
		}
	}

	// Issuer URL.
	if c.IssuerURL == "" {
		l.fail("ISSUER_URL: required")
	} else if u, err := url.Parse(c.IssuerURL); err != nil || u.Scheme == "" || u.Host == "" {
		l.fail("ISSUER_URL: %q is not an absolute URL", c.IssuerURL)
	}

	// Token lifetime: hard maximum 900 s, test-only floor TOKEN_TTL_MIN.
	if c.TokenTTL > TokenTTLMax {
		l.fail("TOKEN_TTL: %s exceeds the hard maximum of %s", c.TokenTTL, TokenTTLMax)
	}
	if c.TokenTTLMin < time.Second {
		l.fail("TOKEN_TTL_MIN: must be at least 1s")
	}
	if c.TokenTTL < c.TokenTTLMin {
		l.fail("TOKEN_TTL: %s is below the minimum %s (TOKEN_TTL_MIN is a test setting)", c.TokenTTL, c.TokenTTLMin)
	}

	// Enrollment token lifetime.
	if c.EnrollmentTokenTTL < time.Minute {
		l.fail("ENROLLMENT_TOKEN_TTL: must be at least 1m")
	}
	if c.EnrollmentTokenMax < time.Minute {
		l.fail("ENROLLMENT_TOKEN_MAX_TTL: must be at least 1m")
	}
	if c.EnrollmentTokenTTL > c.EnrollmentTokenMax {
		l.fail("ENROLLMENT_TOKEN_TTL: %s exceeds ENROLLMENT_TOKEN_MAX_TTL %s", c.EnrollmentTokenTTL, c.EnrollmentTokenMax)
	}
	if c.EnrollmentKeyMax < 1 {
		l.fail("ENROLLMENT_KEY_MAX_USES: must be at least 1")
	}

	// Break-glass: off by default; when on it must listen on a loopback address (operators use kubectl port-forward).
	if c.BreakGlass != "" {
		host, _, err := net.SplitHostPort(c.BreakGlass)
		if ip := net.ParseIP(host); err != nil || (host != "localhost" && (ip == nil || !ip.IsLoopback())) {
			l.fail("BREAKGLASS_ADDR: %q is not a loopback address with a port (for example 127.0.0.1:8082)", c.BreakGlass)
		}
	}

	// Service authentication.
	switch c.ServiceAuth {
	case "mesh":
	case "mtls":
		if c.ServiceTLSCertFile == "" || c.ServiceTLSKeyFile == "" || c.ServiceClientCAFile == "" || c.ServiceClientsFile == "" {
			l.fail("SERVICE_AUTH=mtls requires SERVICE_TLS_CERT_FILE, SERVICE_TLS_KEY_FILE, SERVICE_CLIENT_CA_FILE and SERVICE_CLIENTS_FILE")
		}
	default:
		l.fail("SERVICE_AUTH: %q is not mesh or mtls", c.ServiceAuth)
	}

	// Certificate binding and tenant source.
	switch c.CertBinding {
	case "require", "audit":
	case "off":
		if !c.DevMode {
			l.fail("CERT_BINDING=off requires DEV_MODE=true")
		}
	default:
		l.fail("CERT_BINDING: %q is not require, audit or off", c.CertBinding)
	}
	switch {
	case c.CertTenantSource == "registry":
	case c.CertTenantSource == "subject_ou" || strings.HasPrefix(c.CertTenantSource, "san_uri_prefix:"):
		if !c.DevMode {
			l.fail("CERT_TENANT_SOURCE=%s requires DEV_MODE=true", c.CertTenantSource)
		}
	default:
		l.fail("CERT_TENANT_SOURCE: %q is not registry, subject_ou or san_uri_prefix:<prefix>", c.CertTenantSource)
	}

	// Database.
	if c.DatabaseURL == "" {
		l.fail("DATABASE_URL: required")
	}

	// OpenBao.
	if c.OpenBaoAddr == "" {
		l.fail("OPENBAO_ADDR: required")
	} else if u, err := url.Parse(c.OpenBaoAddr); err != nil || (u.Scheme != "http" && u.Scheme != "https") || u.Host == "" {
		l.fail("OPENBAO_ADDR: %q is not an http(s) URL", c.OpenBaoAddr)
	}
	switch c.OpenBaoAuth {
	case "token-file":
		if c.OpenBaoTokenFile == "" {
			l.fail("OPENBAO_AUTH=token-file requires OPENBAO_TOKEN_FILE")
		}
	case "kubernetes":
		if c.OpenBaoK8sRole == "" {
			l.fail("OPENBAO_AUTH=kubernetes requires OPENBAO_K8S_ROLE")
		}
	default:
		l.fail("OPENBAO_AUTH: %q is not token-file or kubernetes", c.OpenBaoAuth)
	}
	if c.TransitMount == "" || c.TransitKey == "" {
		l.fail("TRANSIT_MOUNT and TRANSIT_KEY must not be empty")
	}
	if c.JWKSCacheTTL < time.Second {
		l.fail("JWKS_CACHE_TTL: must be at least 1s")
	}
	if c.RotationPeriod <= 0 {
		l.fail("ROTATION_PERIOD: must be positive")
	}
	if c.CredentialGrace < 0 {
		l.fail("CREDENTIAL_GRACE: must not be negative")
	}

	switch c.AuditFailMode {
	case "closed", "open":
	default:
		l.fail("AUDIT_FAIL_MODE: %q is not closed or open", c.AuditFailMode)
	}
	switch c.LogLevel {
	case "debug", "info", "warn", "error":
	default:
		l.fail("LOG_LEVEL: %q is not debug, info, warn or error", c.LogLevel)
	}

	if len(l.errs) > 0 {
		return nil, errors.New(strings.Join(l.errs, "; "))
	}
	return c, nil
}

// ClusterAudience returns the audience of a cluster.
func (c *Config) ClusterAudience(name string) (string, bool) {
	for _, cl := range c.Clusters {
		if cl.Name == name {
			return cl.Audience, true
		}
	}
	return "", false
}

// ModeEnabled reports whether an enrollment mode is enabled.
func (c *Config) ModeEnabled(mode string) bool {
	for _, m := range c.EnrollmentModes {
		if m == mode {
			return true
		}
	}
	return false
}

// PublishDelay is how long a "next" key must be published before it may become active.
func (c *Config) PublishDelay() time.Duration { return c.JWKSCacheTTL + 120*time.Second }

// RetireKeep is how long a retired key stays in the JWKS (the longest token life plus cache time plus margin).
func (c *Config) RetireKeep() time.Duration { return TokenTTLMax + c.JWKSCacheTTL + 120*time.Second }

func validName(s string) bool {
	for _, r := range s {
		if !(r >= 'a' && r <= 'z' || r >= '0' && r <= '9' || r == '-' || r == '_') {
			return false
		}
	}
	return s != ""
}
