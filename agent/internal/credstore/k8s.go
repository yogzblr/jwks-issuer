package credstore

import (
	"bytes"
	"context"
	"crypto/tls"
	"crypto/x509"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net"
	"net/http"
	"net/url"
	"os"
	"strings"
	"time"

	"github.com/yogzblr/jwks-issuer/agent/internal/redact"
)

const (
	saDir       = "/var/run/secrets/kubernetes.io/serviceaccount"
	uuidDataKey = "agent_uuid"
)

// K8sConfig configures the Kubernetes Secret store. Zero values read the in-cluster defaults.
type K8sConfig struct {
	Host, Port string // KUBERNETES_SERVICE_HOST / _PORT
	BaseURL    string // test override, e.g. https://127.0.0.1:1234
	TokenFile  string // default <saDir>/token, re-read on every request
	CAFile     string // default <saDir>/ca.crt
	NSFile     string // default <saDir>/namespace
	Namespace  string // flag/env value; else the namespace file
	Name, Key  string // Secret name and credential key (default "credential")
	Logger     *slog.Logger
}

// K8s stores the credential in one pre-created Secret, talking to the API with net/http.
// It makes no regular calls: Load at start and on a 401, Probe and Save around enrollment.
type K8s struct {
	cfg  K8sConfig
	base string
	ns   string
	http *http.Client
	log  *slog.Logger
}

// NewK8s builds the store. Outside a cluster (no host, no token file) it returns ErrNotInCluster.
func NewK8s(cfg K8sConfig) (*K8s, error) {
	if cfg.Key == "" {
		cfg.Key = "credential"
	}
	if cfg.TokenFile == "" {
		cfg.TokenFile = saDir + "/token"
	}
	if cfg.CAFile == "" {
		cfg.CAFile = saDir + "/ca.crt"
	}
	if cfg.NSFile == "" {
		cfg.NSFile = saDir + "/namespace"
	}
	base := cfg.BaseURL
	if base == "" {
		if cfg.Host == "" {
			return nil, ErrNotInCluster
		}
		base = "https://" + net.JoinHostPort(cfg.Host, orDefault(cfg.Port, "443"))
	}
	if _, err := os.Stat(cfg.TokenFile); err != nil {
		return nil, ErrNotInCluster
	}
	ns := cfg.Namespace
	if ns == "" {
		b, err := os.ReadFile(cfg.NSFile)
		if err != nil {
			return nil, errors.New("cannot determine the namespace: set --credential-secret-namespace or POD_NAMESPACE")
		}
		ns = strings.TrimSpace(string(b))
	}
	pem, err := os.ReadFile(cfg.CAFile)
	if err != nil {
		return nil, fmt.Errorf("cannot read the cluster CA file %s", cfg.CAFile)
	}
	pool := x509.NewCertPool()
	if !pool.AppendCertsFromPEM(pem) {
		return nil, errors.New("the cluster CA file has no certificate")
	}
	log := cfg.Logger
	if log == nil {
		log = slog.New(slog.NewJSONHandler(io.Discard, nil))
	}
	return &K8s{cfg: cfg, base: base, ns: ns, log: log, http: &http.Client{
		Timeout: 5 * time.Second,
		Transport: &http.Transport{
			TLSClientConfig:   &tls.Config{RootCAs: pool, MinVersion: tls.VersionTLS12},
			DisableKeepAlives: true, // no response caching, no stale connections
		},
	}}, nil
}

func orDefault(v, d string) string {
	if v == "" {
		return d
	}
	return v
}

func (k *K8s) Shared() bool          { return true }
func (k *K8s) CacheCredential() bool { return true }
func (k *K8s) Name() string          { return "k8s-secret" }

func (k *K8s) secretURL() string {
	return k.base + "/api/v1/namespaces/" + url.PathEscape(k.ns) + "/secrets/" + url.PathEscape(k.cfg.Name)
}

// do sends one request with the projected token re-read from disk; one retry on 5xx and
// network errors. The body is never logged.
func (k *K8s) do(ctx context.Context, method, rawURL, contentType string, body []byte) (int, []byte, error) {
	var lastErr error
	for attempt := 0; attempt < 2; attempt++ {
		tok, err := os.ReadFile(k.cfg.TokenFile)
		if err != nil {
			return 0, nil, errors.New("cannot read the service account token")
		}
		req, err := http.NewRequestWithContext(ctx, method, rawURL, bytes.NewReader(body))
		if err != nil {
			return 0, nil, err
		}
		req.Header.Set("Authorization", "Bearer "+strings.TrimSpace(string(tok)))
		req.Header.Set("Accept", "application/json")
		req.Header.Set("Cache-Control", "no-store")
		if contentType != "" {
			req.Header.Set("Content-Type", contentType)
		}
		resp, err := k.http.Do(req)
		if err != nil {
			lastErr = errors.New("kubernetes API request failed")
			if ctx.Err() != nil {
				return 0, nil, ctx.Err()
			}
			continue
		}
		b, rerr := io.ReadAll(io.LimitReader(resp.Body, 1<<20))
		resp.Body.Close()
		if rerr != nil {
			lastErr = errors.New("kubernetes API response unreadable")
			continue
		}
		if resp.StatusCode >= 500 {
			lastErr = fmt.Errorf("kubernetes API answered %d", resp.StatusCode)
			continue
		}
		return resp.StatusCode, b, nil
	}
	return 0, nil, lastErr
}

type secretObj = map[string]any

func (k *K8s) get(ctx context.Context) (secretObj, error) {
	code, b, err := k.do(ctx, http.MethodGet, k.secretURL(), "", nil)
	if err != nil {
		return nil, err
	}
	switch code {
	case http.StatusOK:
	case http.StatusNotFound:
		return nil, fmt.Errorf("%w: %s/%s (the agent never creates it)", ErrSecretMissing, k.ns, k.cfg.Name)
	case http.StatusForbidden, http.StatusUnauthorized:
		return nil, fmt.Errorf("%w: needs get on secrets/%s", ErrNoPermission, k.cfg.Name)
	default:
		return nil, fmt.Errorf("kubernetes API answered %d", code)
	}
	var o secretObj
	if err := json.Unmarshal(b, &o); err != nil {
		return nil, errors.New("kubernetes API answered with an unreadable Secret")
	}
	return o, nil
}

func dataOf(o secretObj) map[string]any {
	d, _ := o["data"].(map[string]any)
	return d
}

func decode(o secretObj, key string) string {
	s, _ := dataOf(o)[key].(string)
	if s == "" {
		return ""
	}
	b, err := base64.StdEncoding.DecodeString(s)
	if err != nil {
		return ""
	}
	return strings.TrimSpace(string(b))
}

func (k *K8s) Load(ctx context.Context) (Record, error) {
	o, err := k.get(ctx)
	if err != nil {
		return Record{}, err
	}
	return Record{AgentUUID: decode(o, uuidDataKey), Credential: redact.Secret(decode(o, k.cfg.Key))}, nil
}

// Probe is a dry-run merge patch on the same Secret: success means a real write is allowed.
func (k *K8s) Probe(ctx context.Context) error {
	body := []byte(`{"data":{"` + k.cfg.Key + `":""}}`)
	code, _, err := k.do(ctx, http.MethodPatch, k.secretURL()+"?dryRun=All", "application/merge-patch+json", body)
	if err != nil {
		return err
	}
	switch code {
	case http.StatusOK:
		return nil
	case http.StatusForbidden, http.StatusUnauthorized:
		return fmt.Errorf("%w: the Role needs patch and update on secrets/%s (resourceNames)", ErrNoPermission, k.cfg.Name)
	case http.StatusNotFound:
		return fmt.Errorf("%w: %s/%s", ErrSecretMissing, k.ns, k.cfg.Name)
	}
	return fmt.Errorf("kubernetes API answered %d to the dry-run patch", code)
}

// save sets data[key] with optimistic locking. If the key is already filled the stored value is
// returned with ours=false. Up to 3 attempts on a resourceVersion conflict.
func (k *K8s) save(ctx context.Context, key, value string) (stored string, ours bool, err error) {
	for attempt := 0; attempt < 3; attempt++ {
		o, err := k.get(ctx)
		if err != nil {
			return "", false, err
		}
		if cur := decode(o, key); cur != "" {
			return cur, false, nil
		}
		d := dataOf(o)
		if d == nil {
			d = map[string]any{}
			o["data"] = d
		}
		d[key] = base64.StdEncoding.EncodeToString([]byte(value))
		body, _ := json.Marshal(o) // keeps metadata.resourceVersion from the GET
		code, _, err := k.do(ctx, http.MethodPut, k.secretURL(), "application/json", body)
		if err != nil {
			return "", false, err
		}
		switch code {
		case http.StatusOK, http.StatusCreated:
			return value, true, nil
		case http.StatusConflict:
			continue // re-GET: someone else may have filled the key
		case http.StatusForbidden, http.StatusUnauthorized:
			return "", false, fmt.Errorf("%w: needs update on secrets/%s", ErrNoPermission, k.cfg.Name)
		default:
			return "", false, fmt.Errorf("kubernetes API answered %d to the update", code)
		}
	}
	return "", false, errors.New("could not update the Secret after 3 conflicts")
}

func (k *K8s) SaveUUID(ctx context.Context, uuid string) (string, error) {
	v, _, err := k.save(ctx, uuidDataKey, uuid)
	return v, err
}

func (k *K8s) SaveCredential(ctx context.Context, cred redact.Secret) (redact.Secret, bool, error) {
	v, ours, err := k.save(ctx, k.cfg.Key, cred.Reveal())
	if err == nil && !ours {
		k.log.Warn("a concurrent enrollment already stored a credential; using it, the one just issued is unused and an agent record was created in vain", "component", "credstore")
	}
	return redact.Secret(v), ours, err
}
