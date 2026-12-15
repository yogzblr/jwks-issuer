package tlsreload

import (
	"bytes"
	"crypto/tls"
	"io"
	"log/slog"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/yogzblr/jwks-issuer/agent/test/fakebackend"
	"github.com/yogzblr/jwks-issuer/agent/test/pki"
)

type clock struct {
	mu sync.Mutex
	t  time.Time
}

func (c *clock) now() time.Time { c.mu.Lock(); defer c.mu.Unlock(); return c.t }
func (c *clock) advance(d time.Duration) {
	c.mu.Lock()
	c.t = c.t.Add(d)
	c.mu.Unlock()
}

func post(t *testing.T, cfg *tls.Config, url string) {
	t.Helper()
	cl := &http.Client{Transport: &http.Transport{TLSClientConfig: cfg, DisableKeepAlives: true}, Timeout: 5 * time.Second}
	resp, err := cl.Post(url+"/x/v1/token", "application/json", nil)
	if err != nil {
		t.Fatal(err)
	}
	io.Copy(io.Discard, resp.Body)
	resp.Body.Close()
}

func lastSerial(f *fakebackend.Fake) string {
	r := f.Requests()
	return r[len(r)-1].ClientSerial
}

// P-02: mTLS off, no client certificate is offered.
func TestMTLSOffOffersNothing(t *testing.T) {
	ca := pki.NewCA(t, "ca")
	srv := ca.Server(t)
	f := fakebackend.NewTLS(t, srv.CertPEM, srv.KeyPEM, ca.PEM)
	cfg, err := TLSConfig(nil, "", writeCA(t, ca), "")
	if err != nil {
		t.Fatal(err)
	}
	post(t, cfg, f.URL)
	if s := lastSerial(f); s != "" {
		t.Fatalf("a certificate was offered: %s", s)
	}
}

func writeCA(t *testing.T, ca *pki.CA) string {
	p := filepath.Join(t.TempDir(), "ca.pem")
	if err := os.WriteFile(p, ca.PEM, 0o644); err != nil {
		t.Fatal(err)
	}
	return p
}

// P-02/P-03: mTLS on, the server sees the pair from the folder; ca.crt in the folder is used for roots.
func TestMTLSOnOffersFolderPair(t *testing.T) {
	ca := pki.NewCA(t, "ca")
	srv := ca.Server(t)
	f := fakebackend.NewTLS(t, srv.CertPEM, srv.KeyPEM, ca.PEM)
	dir := t.TempDir()
	cl := ca.Client(t, "agent-a")
	pki.WriteDir(t, dir, cl, ca.PEM)
	src, err := New(dir, nil)
	if err != nil {
		t.Fatal(err)
	}
	cfg, err := TLSConfig(src, dir, "", "")
	if err != nil {
		t.Fatal(err)
	}
	post(t, cfg, f.URL)
	if got, want := lastSerial(f), big(cl.Serial); got != want {
		t.Fatalf("serial %s, want %s", got, want)
	}
	if cfg.MinVersion != tls.VersionTLS12 {
		t.Fatal("TLS 1.2 minimum not set")
	}
}

func big(n int64) string { return strings.ToLower(strings.TrimLeft(strings.ToUpper(bigHex(n)), "0")) }
func bigHex(n int64) string {
	const d = "0123456789abcdef"
	if n == 0 {
		return "0"
	}
	s := ""
	for n > 0 {
		s = string(d[n%16]) + s
		n /= 16
	}
	return s
}

// P-03: wrong key, expired certificate, missing tls.key and missing folder are rejected at start.
func TestStartupRejections(t *testing.T) {
	ca := pki.NewCA(t, "ca")
	good := ca.Client(t, "a")
	other := ca.Client(t, "b")

	dir := t.TempDir()
	pki.WriteDir(t, dir, pki.Pair{CertPEM: good.CertPEM, KeyPEM: other.KeyPEM}, nil)
	if _, err := New(dir, nil); err == nil || !strings.Contains(err.Error(), "do not match") {
		t.Fatalf("mismatched key: %v", err)
	}

	dir = t.TempDir()
	exp := ca.ClientValid(t, "old", time.Now().Add(-48*time.Hour), time.Now().Add(-time.Hour))
	pki.WriteDir(t, dir, exp, nil)
	if _, err := New(dir, nil); err == nil || !strings.Contains(err.Error(), "expired") {
		t.Fatalf("expired: %v", err)
	}

	dir = t.TempDir()
	pki.WriteDir(t, dir, good, nil)
	os.Remove(filepath.Join(dir, "tls.key"))
	if _, err := New(dir, nil); err == nil || !strings.Contains(err.Error(), "tls.key") {
		t.Fatalf("missing key: %v", err)
	}
	if _, err := New(filepath.Join(dir, "nope"), nil); err == nil {
		t.Fatal("missing folder accepted")
	}

	dir = t.TempDir()
	pki.WriteDir(t, dir, good, nil)
	os.Chmod(filepath.Join(dir, "tls.key"), 0o640)
	w, err := Check(dir)
	if err != nil || len(w) != 1 || !strings.Contains(w[0], "group or others") {
		t.Fatalf("permission warning: %v %v", w, err)
	}
}

// P-04: reload by direct write and by a Kubernetes-style symlink swap; a half-written pair keeps
// the old one; the check interval is respected.
func TestReload(t *testing.T) {
	ca := pki.NewCA(t, "ca")
	srv := ca.Server(t)
	f := fakebackend.NewTLS(t, srv.CertPEM, srv.KeyPEM, ca.PEM)

	dir := t.TempDir()
	one := ca.Client(t, "one")
	pki.WriteDir(t, dir, one, ca.PEM)
	var logs bytes.Buffer
	clk := &clock{t: time.Now()}
	src, err := New(dir, slog.New(slog.NewJSONHandler(&logs, nil)), WithClock(clk.now))
	if err != nil {
		t.Fatal(err)
	}
	cfg, _ := TLSConfig(src, dir, "", "")
	post(t, cfg, f.URL)
	if lastSerial(f) != big(one.Serial) {
		t.Fatalf("first serial %s", lastSerial(f))
	}

	// Direct write, but inside the 5 s window: not noticed yet.
	two := ca.Client(t, "two")
	pki.WriteDir(t, dir, two, ca.PEM)
	clk.advance(time.Second)
	post(t, cfg, f.URL)
	if lastSerial(f) != big(one.Serial) {
		t.Fatalf("checked more often than every %s", CheckInterval)
	}
	clk.advance(CheckInterval)
	post(t, cfg, f.URL)
	if lastSerial(f) != big(two.Serial) {
		t.Fatalf("direct write not picked up: %s", lastSerial(f))
	}

	// Half-written pair (new cert, old key): the previous pair stays, one warning per change.
	three := ca.Client(t, "three")
	os.WriteFile(filepath.Join(dir, "tls.crt"), three.CertPEM, 0o644)
	for i := 0; i < 3; i++ {
		clk.advance(CheckInterval + time.Second)
		post(t, cfg, f.URL)
		if lastSerial(f) != big(two.Serial) {
			t.Fatalf("half-written pair replaced the good one: %s", lastSerial(f))
		}
	}
	if n := strings.Count(logs.String(), "not usable"); n != 1 {
		t.Fatalf("expected exactly one warning for the bad change, got %d:\n%s", n, logs.String())
	}
	os.WriteFile(filepath.Join(dir, "tls.key"), three.KeyPEM, 0o600) // now complete
	clk.advance(CheckInterval + time.Second)
	post(t, cfg, f.URL)
	if lastSerial(f) != big(three.Serial) {
		t.Fatalf("completed pair not loaded: %s", lastSerial(f))
	}

	// Kubernetes style: tls.crt and tls.key are symlinks into ..data -> ..ts1; swap ..data to ..ts2.
	k := t.TempDir()
	ts1, ts2 := filepath.Join(k, "..ts1"), filepath.Join(k, "..ts2")
	four, five := ca.Client(t, "four"), ca.Client(t, "five")
	pki.WriteDir(t, ts1, four, nil)
	pki.WriteDir(t, ts2, five, nil)
	must(t, os.Symlink("..ts1", filepath.Join(k, "..data")))
	must(t, os.Symlink(filepath.Join("..data", "tls.crt"), filepath.Join(k, "tls.crt")))
	must(t, os.Symlink(filepath.Join("..data", "tls.key"), filepath.Join(k, "tls.key")))
	src2, err := New(k, nil, WithClock(clk.now))
	if err != nil {
		t.Fatal(err)
	}
	cfg2, _ := TLSConfig(src2, k, writeCA(t, ca), "")
	post(t, cfg2, f.URL)
	if lastSerial(f) != big(four.Serial) {
		t.Fatalf("symlinked pair: %s", lastSerial(f))
	}
	must(t, os.Symlink("..ts2", filepath.Join(k, "..data.new")))
	must(t, os.Rename(filepath.Join(k, "..data.new"), filepath.Join(k, "..data")))
	clk.advance(CheckInterval + time.Second)
	post(t, cfg2, f.URL)
	if lastSerial(f) != big(five.Serial) {
		t.Fatalf("symlink swap not picked up: %s", lastSerial(f))
	}
	if src2.Reloads() != 1 {
		t.Fatalf("reloads=%d", src2.Reloads())
	}
}

func must(t *testing.T, err error) {
	t.Helper()
	if err != nil {
		t.Fatal(err)
	}
}

func TestExpiryLevels(t *testing.T) {
	ca := pki.NewCA(t, "ca")
	for _, tc := range []struct {
		left time.Duration
		want string
	}{{30 * 24 * time.Hour, ""}, {10 * 24 * time.Hour, "warn"}, {2 * 24 * time.Hour, "error"}} {
		dir := t.TempDir()
		pki.WriteDir(t, dir, ca.ClientValid(t, "c", time.Now().Add(-time.Hour), time.Now().Add(tc.left)), nil)
		src, err := New(dir, nil)
		if err != nil {
			t.Fatal(err)
		}
		if got := src.ExpiryLevel(); got != tc.want {
			t.Errorf("left %s: level %q, want %q", tc.left, got, tc.want)
		}
		if s := src.SecondsToExpiry(); s < tc.left.Seconds()-5 || s > tc.left.Seconds()+5 {
			t.Errorf("seconds to expiry %f", s)
		}
	}
}
