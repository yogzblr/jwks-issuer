// Package config parses flags and PIKO_* environment variables, applies the precedence rule
// (flag beats variable beats default) and validates the result. Every error that stops the
// start-up is an exit-78 error with a one-line message naming the flag or variable.
package config

import (
	"errors"
	"flag"
	"fmt"
	"io"
	"net/url"
	"os"
	"sort"
	"strconv"
	"strings"
	"time"

	"golang.org/x/net/http/httpproxy"

	"github.com/yogzblr/jwks-issuer/agent/internal/exit"
	"github.com/yogzblr/jwks-issuer/agent/internal/redact"
)

// Config is the validated agent configuration. Secrets are redact.Secret values.
type Config struct {
	EndpointID, EndpointURL string
	PikoURL, TokenURL       string // normalized: no trailing slash
	TenantID                string

	Proxy         *url.URL // explicit --proxy (without credentials)
	ProxyAuthFile string
	proxyEnv      func(*url.URL) (*url.URL, error)
	ProxySource   string // "flag", "HTTPS_PROXY", or "" (none)

	MTLS    bool
	MTLSDir string
	CAFile  string
	TLSName string

	CredentialStore           string
	CredentialFile            string
	CredentialSecretName      string
	CredentialSecretNamespace string
	CredentialSecretKey       string

	EnrollmentTokenFile string
	EnrollmentTokenEnv  redact.Secret // read once from PIKO_ENROLLMENT_TOKEN, then unset
	AgentUUID           string        // PIKO_AGENT_UUID, canonical or empty

	AuthMode  string
	TokenFile string

	RefreshFrac    float64
	DrainTimeout   time.Duration
	BackendCAFile  string
	MetricsAddr    string
	LogLevel       string
	EnrollTimeout  time.Duration
	EnrollOnly     bool
	AllowInsecure  bool
	PreserveHost   bool
	MaxConnections int
	RequestTimeout time.Duration

	Warnings []string // non-fatal findings, logged after the logger exists
}

// Result of Parse when the process should print and exit 0 (help or version).
var ErrHelp = errors.New("help requested")

// flagDef describes one flag. The environment variable is PIKO_<NAME in upper snake case>.
type flagDef struct {
	name, def, usage string
	boolean          bool
}

var defs = []flagDef{
	{"endpoint-id", "", "Piko endpoint ID to register (required)", false},
	{"endpoint-url", "", "local service to forward to, http(s)://host:port (required)", false},
	{"piko-url", "", "base URL through the edge including the cluster path, e.g. https://piko.example.com/proxy/k8 (required; env PIKO_PIKO_URL or PIKO_URL)", false},
	{"token-url", "", "base URL for /v1/token and /v1/enroll (default: --piko-url)", false},
	{"tenant-id", "", "Piko tenant selector sent as x-piko-tenant-id (not the customer tenant) (required)", false},
	{"proxy", "", "forward proxy for all outbound traffic, http://host:port or socks5://host:port, no credentials", false},
	{"proxy-auth-file", "", "file with user:password for --proxy", false},
	{"mtls", "false", "present a client certificate", true},
	{"mtls-dir", "", "folder with tls.crt, tls.key and optional ca.crt (required with --mtls=true)", false},
	{"credential-store", "file", "file or k8s-secret", false},
	{"credential-file", "/var/lib/piko-tunnel/credential", "path of the pkc_ credential file (file store)", false},
	{"credential-secret-name", "", "Kubernetes Secret that holds the credential (k8s-secret store)", false},
	{"credential-secret-namespace", "", "namespace of that Secret (default: the pod's namespace)", false},
	{"credential-secret-key", "credential", "key inside the Secret", false},
	{"enrollment-token-file", "", "file with a one-time pke_ token, used only if no credential exists yet", false},
	{"agent-uuid", "", "fixed agent UUID (canonical lowercase v4); otherwise generated once and stored", false},
	{"auth-mode", "jwt", "jwt or static (static: migration only)", false},
	{"token-file", "", "static token file (static mode)", false},
	{"refresh-fraction", "0.6", "renew at this fraction of the token lifetime", false},
	{"drain-timeout", "30s", "time the old listener has to finish in-flight requests", false},
	{"backend-ca-file", "", "CA bundle for an https endpoint URL", false},
	{"metrics-addr", ":9100", "address of /healthz, /readyz and /metrics", false},
	{"log-level", "info", "debug, info, warn or error", false},
	{"ca-file", "", "CA bundle to verify the Piko and token servers (overrides ca.crt in the mTLS folder)", false},
	{"tls-server-name", "", "TLS server name used to verify the edge", false},
	{"enroll-timeout", "5m", "how long to retry enrollment, and to wait for a sibling's credential after a 409", false},
	{"enroll-only", "false", "enroll if needed, save the UUID and credential, then exit 0 without opening a tunnel", true},
	{"allow-insecure-piko", "false", "allow an http Piko or token URL (tests only)", true},
	{"preserve-host", "false", "forward the original Host header to the backend", true},
	{"max-connections", "1024", "cap on concurrent forwarded connections", false},
	{"request-timeout", "60s", "backend response header timeout", false},
	{"version", "false", "print the version and exit", true},
}

// EnvName returns the environment variable for a flag name.
func EnvName(flagName string) string {
	return "PIKO_" + strings.ToUpper(strings.ReplaceAll(flagName, "-", "_"))
}

// extra variables read directly (not flags).
var extraEnv = map[string]bool{
	"PIKO_URL": true, "PIKO_ENROLLMENT_TOKEN": true, "POD_NAMESPACE": true,
}

// Getenv abstracts os.Getenv for tests.
type Getenv func(string) string

// Parse reads args (without the program name) and the environment. It returns ErrHelp after
// printing usage to out when --help was given. Version printing is left to the caller: the
// returned Config has Version true through the second return value.
func Parse(args []string, getenv Getenv, lookupEnv func() []string, out io.Writer) (cfg *Config, version bool, err error) {
	fs := flag.NewFlagSet("piko-tunnel", flag.ContinueOnError)
	var errbuf strings.Builder
	fs.SetOutput(&errbuf)
	vals := map[string]*string{}
	for _, d := range defs {
		v := new(string)
		*v = d.def
		vals[d.name] = v
		fs.Func(d.name, d.usage, func(s string) error { *v = s; return nil })
		if d.boolean {
			// allow the bare form --mtls (no value)
			fs.Lookup(d.name).Value = &boolFlag{v}
		}
	}
	fs.Usage = func() {}
	if perr := fs.Parse(args); perr != nil {
		if errors.Is(perr, flag.ErrHelp) {
			Usage(out)
			return nil, false, ErrHelp
		}
		msg := perr.Error()
		if strings.HasPrefix(msg, "flag provided but not defined: ") {
			name := strings.TrimLeft(strings.TrimPrefix(msg, "flag provided but not defined: "), "-")
			if i := strings.IndexByte(name, '='); i >= 0 {
				name = name[:i]
			}
			return nil, false, exit.Configf("unknown flag --%s (see --help)", name)
		}
		return nil, false, exit.Configf("%s", firstLine(msg))
	}
	if fs.NArg() > 0 {
		return nil, false, exit.Configf("unexpected argument %q (see --help)", fs.Arg(0))
	}
	set := map[string]bool{}
	fs.Visit(func(f *flag.Flag) { set[f.Name] = true })

	// Flag beats variable beats default.
	var warnings []string
	for _, d := range defs {
		if set[d.name] {
			continue
		}
		env := EnvName(d.name)
		v := getenv(env)
		if d.name == "piko-url" && v == "" {
			v = getenv("PIKO_URL")
			if v != "" {
				env = "PIKO_URL"
			}
		}
		if v != "" {
			*vals[d.name] = v
			set[d.name] = true
			_ = env
		}
	}
	// Unknown PIKO_* names warn (typos such as PIKO_CREDENTIAL_FIL), never fail.
	known := map[string]bool{"PIKO_PROXY_AUTH_FILE": true}
	for _, d := range defs {
		known[EnvName(d.name)] = true
	}
	for k := range extraEnv {
		known[k] = true
	}
	var unknown []string
	for _, kv := range lookupEnv() {
		k := kv
		if i := strings.IndexByte(kv, '='); i >= 0 {
			k = kv[:i]
		}
		if strings.HasPrefix(k, "PIKO_") && !known[k] {
			unknown = append(unknown, k)
		}
	}
	sort.Strings(unknown)
	for _, k := range unknown {
		warnings = append(warnings, "unknown environment variable "+k+" is ignored")
	}

	c := &Config{}
	if err := c.fill(vals, set, getenv); err != nil {
		return nil, false, err
	}
	c.Warnings = append(c.Warnings, warnings...)
	if *vals["version"] == "true" {
		return c, true, nil
	}
	if err := c.validate(set); err != nil {
		return nil, false, err
	}
	return c, false, nil
}

type boolFlag struct{ v *string }

func (b *boolFlag) String() string   { return *b.v }
func (b *boolFlag) IsBoolFlag() bool { return true }
func (b *boolFlag) Set(s string) error {
	if s != "true" && s != "false" {
		return errors.New("must be true or false")
	}
	*b.v = s
	return nil
}

func firstLine(s string) string {
	if i := strings.IndexByte(s, '\n'); i >= 0 {
		s = s[:i]
	}
	return s
}

// Usage prints the flag table. It never prints a secret (there is no secret flag).
func Usage(w io.Writer) {
	fmt.Fprintln(w, "usage: piko-tunnel [flags]\n\nEvery flag has an environment variable PIKO_<FLAG_IN_UPPER_SNAKE_CASE>; a flag overrides it.")
	fmt.Fprintln(w, "Secrets are never flag values: the credential and static token are files; a one-time")
	fmt.Fprintln(w, "enrollment token comes from --enrollment-token-file or the environment (see docs/README.md).")
	fmt.Fprintln(w)
	for _, d := range defs {
		def := ""
		if d.def != "" && d.name != "version" {
			def = " (default " + d.def + ")"
		}
		fmt.Fprintf(w, "  --%-28s %s%s\n", d.name, d.usage, def)
	}
}

func (c *Config) fill(v map[string]*string, set map[string]bool, getenv Getenv) error {
	str := func(n string) string { return *v[n] }
	where := func(n string) string {
		if set[n] {
			return "--" + n + " / " + EnvName(n)
		}
		return "--" + n
	}
	boolean := func(n string) (bool, error) {
		switch *v[n] {
		case "true":
			return true, nil
		case "false", "":
			return false, nil
		}
		return false, exit.Configf("%s: must be true or false", where(n))
	}
	dur := func(n string) (time.Duration, error) {
		d, err := time.ParseDuration(*v[n])
		if err != nil || d <= 0 {
			return 0, exit.Configf("%s: not a positive duration", where(n))
		}
		return d, nil
	}
	var err error
	c.EndpointID, c.EndpointURL = str("endpoint-id"), str("endpoint-url")
	c.PikoURL, c.TokenURL = strings.TrimRight(str("piko-url"), "/"), strings.TrimRight(str("token-url"), "/")
	c.TenantID = str("tenant-id")
	c.ProxyAuthFile = str("proxy-auth-file")
	if p := str("proxy"); p != "" {
		u, perr := url.Parse(p)
		if perr != nil || u.Host == "" {
			return exit.Configf("%s: not a valid proxy URL", where("proxy"))
		}
		if u.Scheme != "http" && u.Scheme != "socks5" {
			return exit.Configf("%s: unsupported proxy scheme %q (use http or socks5)", where("proxy"), u.Scheme)
		}
		if u.User != nil {
			return exit.Configf("%s: credentials in the proxy URL are not accepted; use --proxy-auth-file / PIKO_PROXY_AUTH_FILE", where("proxy"))
		}
		c.Proxy, c.ProxySource = u, "flag"
	}
	either := func(a, b string) string {
		if v := getenv(a); v != "" {
			return v
		}
		return getenv(b)
	}
	hp := httpproxy.Config{HTTPProxy: either("HTTP_PROXY", "http_proxy"), HTTPSProxy: either("HTTPS_PROXY", "https_proxy"), NoProxy: either("NO_PROXY", "no_proxy")}
	if c.Proxy == nil { // the environment is only used when --proxy is unset
		for name, val := range map[string]string{"HTTPS_PROXY": hp.HTTPSProxy, "HTTP_PROXY": hp.HTTPProxy} {
			if envProxyHasCredentials(val) {
				return exit.Configf("%s: credentials in the proxy URL are not accepted; use --proxy-auth-file / PIKO_PROXY_AUTH_FILE", name)
			}
		}
	}
	f := hp.ProxyFunc()
	c.proxyEnv = func(u *url.URL) (*url.URL, error) { return f(u) }
	if c.MTLS, err = boolean("mtls"); err != nil {
		return err
	}
	c.MTLSDir, c.CAFile, c.TLSName = str("mtls-dir"), str("ca-file"), str("tls-server-name")
	c.CredentialStore, c.CredentialFile = str("credential-store"), str("credential-file")
	c.CredentialSecretName, c.CredentialSecretKey = str("credential-secret-name"), str("credential-secret-key")
	c.CredentialSecretNamespace = str("credential-secret-namespace")
	if c.CredentialSecretNamespace == "" {
		c.CredentialSecretNamespace = getenv("POD_NAMESPACE")
	}
	c.EnrollmentTokenFile = str("enrollment-token-file")
	c.EnrollmentTokenEnv = redact.Secret(getenv("PIKO_ENROLLMENT_TOKEN"))
	c.AgentUUID = str("agent-uuid")
	c.AuthMode, c.TokenFile = str("auth-mode"), str("token-file")
	fr, ferr := strconv.ParseFloat(str("refresh-fraction"), 64)
	if ferr != nil || fr < 0.1 || fr > 0.9 {
		return exit.Configf("%s: must be a number from 0.1 to 0.9", where("refresh-fraction"))
	}
	c.RefreshFrac = fr
	if c.DrainTimeout, err = dur("drain-timeout"); err != nil {
		return err
	}
	if c.EnrollTimeout, err = dur("enroll-timeout"); err != nil {
		return err
	}
	if c.RequestTimeout, err = dur("request-timeout"); err != nil {
		return err
	}
	c.BackendCAFile, c.MetricsAddr, c.LogLevel = str("backend-ca-file"), str("metrics-addr"), str("log-level")
	if c.EnrollOnly, err = boolean("enroll-only"); err != nil {
		return err
	}
	if c.AllowInsecure, err = boolean("allow-insecure-piko"); err != nil {
		return err
	}
	if c.PreserveHost, err = boolean("preserve-host"); err != nil {
		return err
	}
	if c.MaxConnections, err = strconv.Atoi(str("max-connections")); err != nil || c.MaxConnections < 1 {
		return exit.Configf("%s: must be a positive integer", where("max-connections"))
	}
	return nil
}

// envProxyHasCredentials reports whether an HTTP_PROXY / HTTPS_PROXY value carries user:password. A value
// without a scheme ("corp:3128") is read like net/http does, as http://. The value is never put in a message.
func envProxyHasCredentials(v string) bool {
	if v == "" {
		return false
	}
	if !strings.Contains(v, "://") {
		v = "http://" + v
	}
	u, err := url.Parse(v)
	if err != nil {
		return strings.Contains(v, "@") // unparsable but looks like userinfo: refuse rather than guess
	}
	return u.User != nil
}

// ProxyFor returns the proxy to use for a request to u: the explicit --proxy for everything,
// otherwise HTTPS_PROXY / NO_PROXY (only when --proxy is unset), otherwise none.
func (c *Config) ProxyFor(u *url.URL) (*url.URL, error) {
	if c.Proxy != nil {
		return c.withProxyAuth(c.Proxy)
	}
	p, err := c.proxyEnv(u)
	if err != nil || p == nil {
		return nil, err
	}
	return p, nil
}

func (c *Config) withProxyAuth(p *url.URL) (*url.URL, error) {
	if c.ProxyAuthFile == "" {
		return p, nil
	}
	b, err := os.ReadFile(c.ProxyAuthFile)
	if err != nil {
		return nil, fmt.Errorf("read proxy auth file: %w", errors.Unwrap(err))
	}
	user, pass, ok := strings.Cut(strings.TrimSpace(string(b)), ":")
	if !ok || user == "" {
		return nil, errors.New("proxy auth file must contain user:password")
	}
	cp := *p
	cp.User = url.UserPassword(user, pass)
	return &cp, nil
}

// NoteEnvProxy records, once, that HTTPS_PROXY (not --proxy) is in effect for u.
func (c *Config) NoteEnvProxy(u *url.URL) {
	if c.Proxy == nil {
		if p, _ := c.proxyEnv(u); p != nil {
			c.ProxySource = "HTTPS_PROXY"
		}
	}
}

// LogAttrs returns the effective settings for the start-up log line. No secret, no file content.
func (c *Config) LogAttrs() []any {
	return []any{
		"endpoint_id", c.EndpointID, "endpoint_url", c.EndpointURL, "piko_url", c.PikoURL, "token_url", c.TokenURL,
		"piko_tenant_selector", c.TenantID, "proxy_source", c.ProxySource, "mtls", c.MTLS, "mtls_dir", c.MTLSDir,
		"credential_store", c.CredentialStore, "credential_file", c.CredentialFile, "auth_mode", c.AuthMode,
		"refresh_fraction", c.RefreshFrac, "drain_timeout", c.DrainTimeout.String(), "metrics_addr", c.MetricsAddr,
		"enroll_only", c.EnrollOnly, "enroll_timeout", c.EnrollTimeout.String(), "max_connections", c.MaxConnections,
		"request_timeout", c.RequestTimeout.String(), "preserve_host", c.PreserveHost,
		"enrollment_token_file_set", c.EnrollmentTokenFile != "", "enrollment_token_env_set", !c.EnrollmentTokenEnv.Empty(),
	}
}
