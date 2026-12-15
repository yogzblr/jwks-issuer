package openbao

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"os"
	"strings"
	"sync"
	"time"
)

// TokenSource supplies the OpenBao token for requests.
type TokenSource interface {
	// Token returns the current token.
	Token(ctx context.Context) (string, error)
	// Invalidate forces the next Token call to reload (after a 403).
	Invalidate()
}

// FileToken reads the token from a file and re-reads it when the file changes (size or mtime), when
// Invalidate is called, or at least every MaxAge. A rotated token file is therefore picked up without restart.
type FileToken struct {
	Path   string
	MaxAge time.Duration // default 30 s

	mu      sync.Mutex
	token   string
	mtime   time.Time
	size    int64
	loaded  time.Time
	invalid bool
}

// Token implements TokenSource.
func (f *FileToken) Token(context.Context) (string, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	maxAge := f.MaxAge
	if maxAge == 0 {
		maxAge = 30 * time.Second
	}
	st, err := os.Stat(f.Path)
	if err != nil {
		return "", fmt.Errorf("token file: %w", pathErr(err))
	}
	if f.token == "" || f.invalid || !st.ModTime().Equal(f.mtime) || st.Size() != f.size || time.Since(f.loaded) > maxAge {
		b, err := os.ReadFile(f.Path)
		if err != nil {
			return "", fmt.Errorf("token file: %w", pathErr(err))
		}
		t := strings.TrimSpace(string(b))
		if t == "" {
			return "", errors.New("token file is empty")
		}
		f.token, f.mtime, f.size, f.loaded, f.invalid = t, st.ModTime(), st.Size(), time.Now(), false
	}
	return f.token, nil
}

// Invalidate implements TokenSource.
func (f *FileToken) Invalidate() { f.mu.Lock(); f.invalid = true; f.mu.Unlock() }

func pathErr(err error) error {
	var pe *os.PathError
	if errors.As(err, &pe) {
		return pe.Err
	}
	return err
}

// K8sLogin logs in with the kubernetes auth method using a projected service-account token read from a file.
type K8sLogin struct {
	Addr    string
	Role    string
	JWTFile string
	Mount   string // default "kubernetes"
	Client  *http.Client

	mu      sync.Mutex
	token   string
	expires time.Time
	invalid bool
}

// Token implements TokenSource. The login is renewed at two thirds of the lease.
func (k *K8sLogin) Token(ctx context.Context) (string, error) {
	k.mu.Lock()
	defer k.mu.Unlock()
	if k.token != "" && !k.invalid && time.Now().Before(k.expires) {
		return k.token, nil
	}
	jwt, err := os.ReadFile(k.JWTFile)
	if err != nil {
		return "", fmt.Errorf("service account token: %w", pathErr(err))
	}
	mount := k.Mount
	if mount == "" {
		mount = "kubernetes"
	}
	body, _ := json.Marshal(map[string]string{"role": k.Role, "jwt": strings.TrimSpace(string(jwt))})
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, strings.TrimRight(k.Addr, "/")+"/v1/auth/"+mount+"/login", bytes.NewReader(body))
	if err != nil {
		return "", err
	}
	req.Header.Set("Content-Type", "application/json")
	c := k.Client
	if c == nil {
		c = &http.Client{Timeout: 5 * time.Second}
	}
	resp, err := c.Do(req)
	if err != nil {
		return "", scrub(err)
	}
	defer resp.Body.Close()
	data, _ := io.ReadAll(io.LimitReader(resp.Body, 1<<20))
	if resp.StatusCode != http.StatusOK {
		return "", fmt.Errorf("kubernetes login: status %d: %s", resp.StatusCode, apiError(data))
	}
	var out struct {
		Auth struct {
			ClientToken   string `json:"client_token"`
			LeaseDuration int64  `json:"lease_duration"`
		} `json:"auth"`
	}
	if err := json.Unmarshal(data, &out); err != nil || out.Auth.ClientToken == "" {
		return "", errors.New("kubernetes login: no token in response")
	}
	k.token = out.Auth.ClientToken
	k.invalid = false
	lease := time.Duration(out.Auth.LeaseDuration) * time.Second
	if lease <= 0 {
		lease = time.Minute
	}
	k.expires = time.Now().Add(lease * 2 / 3)
	return k.token, nil
}

// Invalidate implements TokenSource.
func (k *K8sLogin) Invalidate() { k.mu.Lock(); k.invalid = true; k.mu.Unlock() }

// StaticToken is a fixed token (tests).
type StaticToken string

// Token implements TokenSource.
func (s StaticToken) Token(context.Context) (string, error) { return string(s), nil }

// Invalidate implements TokenSource.
func (StaticToken) Invalidate() {}
