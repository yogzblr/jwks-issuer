package openbao_test

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/yogzblr/jwks-issuer/issuer/internal/openbao"
	"github.com/yogzblr/jwks-issuer/issuer/internal/testutil"
)

func newClient(t *testing.T, f *testutil.FakeBao, mod func(*openbao.Options)) *openbao.Client {
	t.Helper()
	o := openbao.Options{Addr: f.URL(), Key: "piko-jwt", Token: openbao.StaticToken(f.Token), RotateToken: openbao.StaticToken(f.Rotate)}
	if mod != nil {
		mod(&o)
	}
	c, err := openbao.New(o)
	if err != nil {
		t.Fatal(err)
	}
	return c
}

func TestSignAndVerify(t *testing.T) {
	f := testutil.NewFakeBao(true)
	defer f.Close()
	c := newClient(t, f, nil)
	in := []byte("header.claims")
	sig, err := c.Sign(context.Background(), 1, in)
	if err != nil {
		t.Fatal(err)
	}
	if len(sig) != 64 || !f.Verify(1, in, sig) {
		t.Fatal("signature must be 64 raw bytes and verify")
	}
}

func TestSignRejectsUnexpectedVersion(t *testing.T) {
	f := testutil.NewFakeBao(true)
	defer f.Close()
	f.Rotated() // version 2
	c := newClient(t, f, nil)
	if _, err := c.Sign(context.Background(), 3, []byte("x")); err == nil {
		t.Fatal("unknown version must fail")
	}
}

func TestParseJWSSignature(t *testing.T) {
	bad := []string{"", "x", "vault:v1:", "vault:v1:!!!", "vault:v2:AAAA", "other:v1:AAAA", "vault:1:AAAA"}
	for _, s := range bad {
		if _, err := openbao.ParseJWSSignature(s, 1); err == nil {
			t.Errorf("accepted %q", s)
		}
	}
}

func TestReadKey(t *testing.T) {
	f := testutil.NewFakeBao(true)
	defer f.Close()
	f.Rotated()
	c := newClient(t, f, nil)
	ki, err := c.ReadKey(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	if ki.Type != "ecdsa-p256" || ki.LatestVersion != 2 || len(ki.Versions) != 2 || ki.Exportable || ki.AllowPlaintextBackup {
		t.Fatalf("%+v", ki)
	}
	if ki.Versions[0].Version != 1 || ki.Versions[1].Version != 2 || ki.Versions[0].Key == nil {
		t.Fatalf("%+v", ki.Versions)
	}
}

func TestReadKeyMissingIsNotFound(t *testing.T) {
	f := testutil.NewFakeBao(false)
	defer f.Close()
	c := newClient(t, f, nil)
	if _, err := c.ReadKey(context.Background()); !errors.Is(err, openbao.ErrNotFound) {
		t.Fatalf("got %v", err)
	}
	if err := c.CreateKey(context.Background()); err != nil {
		t.Fatal(err)
	}
	if _, err := c.ReadKey(context.Background()); err != nil {
		t.Fatal(err)
	}
}

func TestRotateNeedsRotationToken(t *testing.T) {
	f := testutil.NewFakeBao(true)
	defer f.Close()
	c := newClient(t, f, func(o *openbao.Options) { o.RotateToken = nil })
	if err := c.RotateKey(context.Background()); err == nil {
		t.Fatal("rotation without a rotation token must fail")
	}
	c = newClient(t, f, nil)
	if err := c.RotateKey(context.Background()); err != nil {
		t.Fatal(err)
	}
	ki, _ := c.ReadKey(context.Background())
	if ki.LatestVersion != 2 {
		t.Fatal("rotate did not add a version")
	}
}

func TestSignTokenCannotRotate(t *testing.T) {
	f := testutil.NewFakeBao(true)
	defer f.Close()
	// The signing token used as the rotation token must be refused (separate policies).
	c := newClient(t, f, func(o *openbao.Options) { o.RotateToken = openbao.StaticToken(f.Token) })
	if err := c.RotateKey(context.Background()); !errors.Is(err, openbao.ErrDenied) {
		t.Fatalf("got %v", err)
	}
}

func TestUnavailableMapsToErrUnavailable(t *testing.T) {
	f := testutil.NewFakeBao(true)
	defer f.Close()
	c := newClient(t, f, nil)
	f.SetDown(true)
	if _, err := c.Sign(context.Background(), 1, []byte("x")); !errors.Is(err, openbao.ErrUnavailable) {
		t.Fatalf("got %v", err)
	}
	if err := c.Health(context.Background()); !errors.Is(err, openbao.ErrUnavailable) {
		t.Fatalf("health: %v", err)
	}
	f.SetDown(false)
	if err := c.Health(context.Background()); err != nil {
		t.Fatal(err)
	}
}

func TestTimeout(t *testing.T) {
	f := testutil.NewFakeBao(true)
	defer f.Close()
	c := newClient(t, f, func(o *openbao.Options) { o.TotalTimeout = 150 * time.Millisecond })
	f.SetDelay(600 * time.Millisecond)
	start := time.Now()
	_, err := c.Sign(context.Background(), 1, []byte("x"))
	if !errors.Is(err, openbao.ErrUnavailable) || time.Since(start) > 2*time.Second {
		t.Fatalf("err=%v after %s", err, time.Since(start))
	}
}

func TestCircuitBreakerFailsFastAndRecovers(t *testing.T) {
	f := testutil.NewFakeBao(true)
	defer f.Close()
	now := time.Now()
	var clk atomic.Pointer[time.Time]
	clk.Store(&now)
	c := newClient(t, f, func(o *openbao.Options) {
		o.BreakerFailures = 3
		o.BreakerOpenFor = 10 * time.Second
		o.Now = func() time.Time { return *clk.Load() }
	})
	f.SetDown(true)
	for i := 0; i < 3; i++ {
		_, _ = c.Sign(context.Background(), 1, []byte("x"))
	}
	callsBefore := f.SignCalls.Load()
	_, err := c.Sign(context.Background(), 1, []byte("x"))
	if err == nil || !strings.Contains(err.Error(), "circuit open") {
		t.Fatalf("expected fast failure, got %v", err)
	}
	if f.SignCalls.Load() != callsBefore {
		t.Fatal("open circuit must not reach the server")
	}
	f.SetDown(false)
	later := now.Add(11 * time.Second)
	clk.Store(&later)
	if _, err := c.Sign(context.Background(), 1, []byte("x")); err != nil {
		t.Fatalf("half-open trial should succeed: %v", err)
	}
	if _, err := c.Sign(context.Background(), 1, []byte("x")); err != nil {
		t.Fatalf("circuit should be closed again: %v", err)
	}
}

func TestTokenFileReloadAfterRotation(t *testing.T) {
	f := testutil.NewFakeBao(true)
	defer f.Close()
	dir := t.TempDir()
	tf := filepath.Join(dir, "token")
	if err := os.WriteFile(tf, []byte(f.Token+"\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	c := newClient(t, f, func(o *openbao.Options) { o.Token = &openbao.FileToken{Path: tf} })
	if _, err := c.Sign(context.Background(), 1, []byte("x")); err != nil {
		t.Fatal(err)
	}
	// The server now only accepts a new token; the file is replaced (as a rotated Secret would be).
	f.SetToken("new-token")
	if _, err := c.Sign(context.Background(), 1, []byte("x")); !errors.Is(err, openbao.ErrDenied) {
		t.Fatalf("old token must be denied: %v", err)
	}
	if err := os.WriteFile(tf, []byte("new-token\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := c.Sign(context.Background(), 1, []byte("x")); err != nil {
		t.Fatalf("rotated token file must be picked up without restart: %v", err)
	}
}

func TestTokenFileErrorsNeverLeakContent(t *testing.T) {
	ft := &openbao.FileToken{Path: filepath.Join(t.TempDir(), "missing")}
	if _, err := ft.Token(context.Background()); err == nil || strings.Contains(err.Error(), ft.Path) {
		t.Fatalf("got %v", err)
	}
	p := filepath.Join(t.TempDir(), "empty")
	_ = os.WriteFile(p, []byte("  \n"), 0o600)
	if _, err := (&openbao.FileToken{Path: p}).Token(context.Background()); err == nil {
		t.Fatal("empty token file must be an error")
	}
}

func TestRenewer(t *testing.T) {
	f := testutil.NewFakeBao(true)
	defer f.Close()
	c := newClient(t, f, nil)
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	done := make(chan struct{})
	go func() { c.RunRenewer(ctx, nil); close(done) }()
	deadline := time.Now().Add(5 * time.Second)
	for f.RenewCalls.Load() < 2 && time.Now().Before(deadline) { // signing token + rotation token
		time.Sleep(20 * time.Millisecond)
	}
	if f.RenewCalls.Load() < 2 {
		t.Fatal("renewer did not renew both tokens")
	}
	cancel()
	<-done
}

type recorder struct {
	ups   atomic.Int64
	downs atomic.Int64
	calls atomic.Int64
}

func (r *recorder) Request(string, int, time.Duration) { r.calls.Add(1) }
func (r *recorder) Up(up bool) {
	if up {
		r.ups.Add(1)
	} else {
		r.downs.Add(1)
	}
}

func TestObserver(t *testing.T) {
	f := testutil.NewFakeBao(true)
	defer f.Close()
	rec := &recorder{}
	c := newClient(t, f, func(o *openbao.Options) { o.Observer = rec })
	_, _ = c.Sign(context.Background(), 1, []byte("x"))
	f.SetDown(true)
	_, _ = c.Sign(context.Background(), 1, []byte("x"))
	if rec.calls.Load() != 2 || rec.ups.Load() != 1 || rec.downs.Load() != 1 {
		t.Fatalf("calls=%d ups=%d downs=%d", rec.calls.Load(), rec.ups.Load(), rec.downs.Load())
	}
}

func TestNewValidates(t *testing.T) {
	if _, err := openbao.New(openbao.Options{}); err == nil {
		t.Fatal("empty options")
	}
	if _, err := openbao.New(openbao.Options{Addr: "ftp://x", Key: "k", Token: openbao.StaticToken("t")}); err == nil {
		t.Fatal("bad scheme")
	}
}
