// Package tlsreload reads the client certificate pair from a folder that another service
// manages, reloads it when the files change, and builds the shared *tls.Config.
// The agent never writes into the folder.
package tlsreload

import (
	"crypto/tls"
	"crypto/x509"
	"errors"
	"fmt"
	"log/slog"
	"os"
	"path/filepath"
	"sync"
	"time"
)

// CheckInterval is how often the files are examined at most.
const CheckInterval = 5 * time.Second

type sig struct {
	crtPath, keyPath string
	crtMod, keyMod   time.Time
	crtSize, keySize int64
}

// CertSource caches the parsed pair and hands it to every TLS handshake.
type CertSource struct {
	dir string
	log *slog.Logger
	now func() time.Time

	mu         sync.Mutex
	pair       *tls.Certificate
	leaf       *x509.Certificate
	loaded     sig
	lastCheck  time.Time
	warnedSig  sig // the signature for which a failed reload was already logged
	reloads    int
	lastSerial string
}

// Option customizes a CertSource (tests).
type Option func(*CertSource)

// WithClock sets the clock used for the check interval.
func WithClock(now func() time.Time) Option { return func(c *CertSource) { c.now = now } }

// New loads the pair and fails when it cannot be used.
func New(dir string, log *slog.Logger, opts ...Option) (*CertSource, error) {
	c := &CertSource{dir: dir, log: log, now: time.Now}
	for _, o := range opts {
		o(c)
	}
	s, err := c.stat()
	if err != nil {
		return nil, err
	}
	pair, leaf, err := load(s, c.now())
	if err != nil {
		return nil, err
	}
	c.pair, c.leaf, c.loaded, c.lastCheck = pair, leaf, s, c.now()
	c.lastSerial = leaf.SerialNumber.Text(16)
	return c, nil
}

// Check validates the folder for the start-up checks: files present, parsable, matching, not
// expired. It returns warnings (for example a key readable by group or others).
func Check(dir string) (warnings []string, err error) {
	c := &CertSource{dir: dir, now: time.Now}
	s, err := c.stat()
	if err != nil {
		return nil, err
	}
	if _, _, err := load(s, c.now()); err != nil {
		return nil, err
	}
	if fi, err := os.Stat(s.keyPath); err == nil && fi.Mode().Perm()&0o077 != 0 {
		warnings = append(warnings, "tls.key is readable by group or others")
	}
	return warnings, nil
}

func (c *CertSource) stat() (sig, error) {
	var s sig
	var err error
	if fi, e := os.Stat(c.dir); e != nil || !fi.IsDir() {
		return s, fmt.Errorf("folder %q does not exist or is not a directory", c.dir)
	}
	for _, f := range []struct {
		name string
		path *string
		mod  *time.Time
		size *int64
	}{{"tls.crt", &s.crtPath, &s.crtMod, &s.crtSize}, {"tls.key", &s.keyPath, &s.keyMod, &s.keySize}} {
		p, e := filepath.EvalSymlinks(filepath.Join(c.dir, f.name))
		if e != nil {
			return s, fmt.Errorf("%s is missing or unreadable", f.name)
		}
		fi, e := os.Stat(p)
		if e != nil {
			return s, fmt.Errorf("%s is missing or unreadable", f.name)
		}
		*f.path, *f.mod, *f.size = p, fi.ModTime(), fi.Size()
	}
	return s, err
}

func load(s sig, now time.Time) (*tls.Certificate, *x509.Certificate, error) {
	crt, err := os.ReadFile(s.crtPath)
	if err != nil {
		return nil, nil, errors.New("tls.crt is unreadable")
	}
	key, err := os.ReadFile(s.keyPath)
	if err != nil {
		return nil, nil, errors.New("tls.key is unreadable")
	}
	pair, err := tls.X509KeyPair(crt, key)
	if err != nil {
		return nil, nil, errors.New("tls.crt and tls.key cannot be parsed or do not match")
	}
	leaf, err := x509.ParseCertificate(pair.Certificate[0])
	if err != nil {
		return nil, nil, errors.New("tls.crt cannot be parsed")
	}
	pair.Leaf = leaf
	if now.After(leaf.NotAfter) {
		return nil, nil, fmt.Errorf("the certificate expired at %s", leaf.NotAfter.UTC().Format(time.RFC3339))
	}
	return &pair, leaf, nil
}

// GetClientCertificate is used for every handshake (token calls and Piko). It checks the
// files at most once per CheckInterval; a new invalid or half-written pair keeps the old one.
func (c *CertSource) GetClientCertificate(*tls.CertificateRequestInfo) (*tls.Certificate, error) {
	c.mu.Lock()
	defer c.mu.Unlock()
	if now := c.now(); now.Sub(c.lastCheck) >= CheckInterval {
		c.lastCheck = now
		c.refreshLocked(now)
	}
	return c.pair, nil
}

// Reload forces an immediate check (used after an edge certificate rejection).
func (c *CertSource) Reload() {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.lastCheck = c.now()
	c.refreshLocked(c.lastCheck)
}

func (c *CertSource) refreshLocked(now time.Time) {
	s, err := c.stat()
	if err == nil && s == c.loaded {
		return
	}
	if err == nil {
		var pair *tls.Certificate
		var leaf *x509.Certificate
		if pair, leaf, err = load(s, now); err == nil {
			c.pair, c.leaf, c.loaded = pair, leaf, s
			c.reloads++
			c.lastSerial = leaf.SerialNumber.Text(16)
			c.warnedSig = sig{}
			if c.log != nil {
				c.log.Info("client certificate reloaded", "component", "tlsreload", "serial", c.lastSerial, "not_after", leaf.NotAfter.UTC().Format(time.RFC3339))
			}
			return
		}
	}
	// Invalid or half written: keep the previous pair, warn once per change.
	if s != c.warnedSig {
		c.warnedSig = s
		if c.log != nil {
			c.log.Warn("client certificate files changed but are not usable; keeping the previous pair", "component", "tlsreload", "reason", err.Error())
		}
	}
}

// Reloads returns how many times a new pair was loaded after start.
func (c *CertSource) Reloads() int { c.mu.Lock(); defer c.mu.Unlock(); return c.reloads }

// NotAfter returns the expiry of the pair in use.
func (c *CertSource) NotAfter() time.Time { c.mu.Lock(); defer c.mu.Unlock(); return c.leaf.NotAfter }

// SecondsToExpiry returns the seconds until the certificate expires.
func (c *CertSource) SecondsToExpiry() float64 {
	return c.NotAfter().Sub(c.now()).Seconds()
}

// ExpiryLevel returns "error" within 3 days, "warn" within 14 days, else "".
func (c *CertSource) ExpiryLevel() string {
	left := c.NotAfter().Sub(c.now())
	switch {
	case left < 3*24*time.Hour:
		return "error"
	case left < 14*24*time.Hour:
		return "warn"
	}
	return ""
}

// TLSConfig builds the shared client configuration: TLS 1.2 minimum; roots from caFile, else
// ca.crt in the mTLS folder when mTLS is on, else the system roots. src may be nil (mTLS off).
func TLSConfig(src *CertSource, mtlsDir, caFile, serverName string) (*tls.Config, error) {
	cfg := &tls.Config{MinVersion: tls.VersionTLS12, ServerName: serverName}
	if caFile == "" && src != nil {
		if p := filepath.Join(mtlsDir, "ca.crt"); fileExists(p) {
			caFile = p
		}
	}
	if caFile != "" {
		pem, err := os.ReadFile(caFile)
		if err != nil {
			return nil, fmt.Errorf("cannot read CA file %q", caFile)
		}
		pool := x509.NewCertPool()
		if !pool.AppendCertsFromPEM(pem) {
			return nil, fmt.Errorf("CA file %q has no certificate", caFile)
		}
		cfg.RootCAs = pool
	}
	if src != nil {
		cfg.GetClientCertificate = src.GetClientCertificate
	}
	return cfg, nil
}

func fileExists(p string) bool { fi, err := os.Stat(p); return err == nil && !fi.IsDir() }
