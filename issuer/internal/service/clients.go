package service

import (
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"os"
	"sync"
	"time"
)

// Scopes of service principals.
const (
	ScopeEnrollAdmin  = "enroll-admin"
	ScopeAdmin        = "admin"
	ScopeCertRegistry = "cert-registry"
)

var knownScopes = map[string]bool{ScopeEnrollAdmin: true, ScopeAdmin: true, ScopeCertRegistry: true}

// Principal is an authenticated service caller.
type Principal struct {
	Name   string
	Scopes map[string]bool
}

// Has reports whether the principal holds any of the scopes.
func (p Principal) Has(scopes ...string) bool {
	for _, s := range scopes {
		if p.Scopes[s] {
			return true
		}
	}
	return false
}

type clientEntry struct {
	Name   string   `json:"name"`
	CN     string   `json:"cn"`
	SANDNS string   `json:"san_dns"`
	SANURI string   `json:"san_uri"`
	Scopes []string `json:"scopes"`
}

// ParseClients validates the SERVICE_CLIENTS_FILE content.
func ParseClients(data []byte) ([]clientEntry, error) {
	var f struct {
		Clients []clientEntry `json:"clients"`
	}
	if err := jsonStrict(data, &f); err != nil {
		return nil, fmt.Errorf("clients file: %w", err)
	}
	names := map[string]bool{}
	for i, c := range f.Clients {
		if c.Name == "" || names[c.Name] {
			return nil, fmt.Errorf("clients file: entry %d needs a unique name", i)
		}
		names[c.Name] = true
		if c.CN == "" && c.SANDNS == "" && c.SANURI == "" {
			return nil, fmt.Errorf("clients file: %q needs cn, san_dns or san_uri", c.Name)
		}
		if len(c.Scopes) == 0 {
			return nil, fmt.Errorf("clients file: %q has no scopes", c.Name)
		}
		for _, s := range c.Scopes {
			if !knownScopes[s] {
				return nil, fmt.Errorf("clients file: %q has unknown scope %q", c.Name, s)
			}
		}
	}
	return f.Clients, nil
}

func jsonStrict(data []byte, v any) error {
	dec := json.NewDecoder(bytesReader(data))
	dec.DisallowUnknownFields()
	return dec.Decode(v)
}

func matchClient(clients []clientEntry, cert *x509.Certificate) (Principal, bool) {
	for _, c := range clients {
		if c.CN != "" && cert.Subject.CommonName != c.CN {
			continue
		}
		if c.SANDNS != "" && !contains(cert.DNSNames, c.SANDNS) {
			continue
		}
		if c.SANURI != "" {
			ok := false
			for _, u := range cert.URIs {
				if u.String() == c.SANURI {
					ok = true
				}
			}
			if !ok {
				continue
			}
		}
		p := Principal{Name: c.Name, Scopes: map[string]bool{}}
		for _, s := range c.Scopes {
			p.Scopes[s] = true
		}
		return p, true
	}
	return Principal{}, false
}

func contains(l []string, s string) bool {
	for _, x := range l {
		if x == s {
			return true
		}
	}
	return false
}

// reloadable caches a value loaded from a file and reloads it when the file changes (checked at most once a second).
// A failed reload keeps the last good value and is logged.
type reloadable[T any] struct {
	path string
	load func([]byte) (T, error)
	log  *slog.Logger
	name string

	mu      sync.Mutex
	val     T
	have    bool
	mtime   time.Time
	size    int64
	checked time.Time
}

func (r *reloadable[T]) get() (T, error) {
	r.mu.Lock()
	defer r.mu.Unlock()
	if r.have && time.Since(r.checked) < time.Second {
		return r.val, nil
	}
	r.checked = time.Now()
	st, err := os.Stat(r.path)
	if err != nil {
		if r.have {
			r.warn(err)
			return r.val, nil
		}
		return r.val, fmt.Errorf("%s: %w", r.name, errors.Unwrap(err))
	}
	if r.have && st.ModTime().Equal(r.mtime) && st.Size() == r.size {
		return r.val, nil
	}
	b, err := os.ReadFile(r.path)
	if err == nil {
		var v T
		if v, err = r.load(b); err == nil {
			r.val, r.have, r.mtime, r.size = v, true, st.ModTime(), st.Size()
			if r.log != nil {
				r.log.Info("reloaded", "component", "service", "file", r.name)
			}
			return r.val, nil
		}
	}
	if r.have {
		r.warn(err)
		r.mtime, r.size = st.ModTime(), st.Size() // do not retry the same bad content every second
		return r.val, nil
	}
	return r.val, fmt.Errorf("%s: %v", r.name, err)
}

func (r *reloadable[T]) warn(err error) {
	if r.log != nil {
		r.log.Warn("reload failed; keeping the previous content", "component", "service", "file", r.name, "error", err.Error())
	}
}

// mtlsAuth authenticates callers by client certificate and maps them to scopes.
type mtlsAuth struct {
	clients *reloadable[[]clientEntry]
	ca      *reloadable[*x509.CertPool]
	cert    *reloadable[*tls.Certificate]
}

func newMTLSAuth(certFile, keyFile, caFile, clientsFile string, log *slog.Logger) (*mtlsAuth, error) {
	a := &mtlsAuth{
		clients: &reloadable[[]clientEntry]{path: clientsFile, name: "SERVICE_CLIENTS_FILE", log: log, load: ParseClients},
		ca: &reloadable[*x509.CertPool]{path: caFile, name: "SERVICE_CLIENT_CA_FILE", log: log, load: func(b []byte) (*x509.CertPool, error) {
			p := x509.NewCertPool()
			if !p.AppendCertsFromPEM(b) {
				return nil, errors.New("no certificate in file")
			}
			return p, nil
		}},
		cert: &reloadable[*tls.Certificate]{path: certFile, name: "SERVICE_TLS_CERT_FILE", log: log, load: func(b []byte) (*tls.Certificate, error) {
			k, err := os.ReadFile(keyFile)
			if err != nil {
				return nil, err
			}
			c, err := tls.X509KeyPair(b, k)
			return &c, err
		}},
	}
	// Fail at start when any of the files is unusable.
	if _, err := a.clients.get(); err != nil {
		return nil, err
	}
	if _, err := a.ca.get(); err != nil {
		return nil, err
	}
	if _, err := a.cert.get(); err != nil {
		return nil, err
	}
	return a, nil
}

// tlsConfig requires and verifies a client certificate against the current CA file; CA, clients and server
// certificate changes are picked up without a restart.
func (a *mtlsAuth) tlsConfig() *tls.Config {
	return &tls.Config{
		MinVersion:     tls.VersionTLS12,
		ClientAuth:     tls.RequireAndVerifyClientCert,
		GetCertificate: func(*tls.ClientHelloInfo) (*tls.Certificate, error) { return a.cert.get() },
		GetConfigForClient: func(*tls.ClientHelloInfo) (*tls.Config, error) {
			pool, err := a.ca.get()
			if err != nil {
				return nil, err
			}
			return &tls.Config{
				MinVersion:     tls.VersionTLS12,
				ClientAuth:     tls.RequireAndVerifyClientCert,
				ClientCAs:      pool,
				GetCertificate: func(*tls.ClientHelloInfo) (*tls.Certificate, error) { return a.cert.get() },
			}, nil
		},
	}
}

// principal maps the verified peer certificate to its principal.
func (a *mtlsAuth) principal(state *tls.ConnectionState) (Principal, bool) {
	if state == nil || len(state.PeerCertificates) == 0 || len(state.VerifiedChains) == 0 {
		return Principal{}, false
	}
	cl, err := a.clients.get()
	if err != nil {
		return Principal{}, false
	}
	return matchClient(cl, state.PeerCertificates[0])
}
