// Package testutil holds test doubles and the independent strict verifier. It is imported by tests only.
package testutil

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"crypto/x509"
	"encoding/base64"
	"encoding/json"
	"encoding/pem"
	"fmt"
	"io"
	"math/big"
	"net/http"
	"net/http/httptest"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"
)

// FakeBao is an in-memory OpenBao Transit server for unit tests. It mimics the verified behavior of
// OpenBao 2.7.3: ecdsa-p256 key versions, JWS marshaled signatures "vault:v<N>:<b64url r||s>", PEM public keys.
type FakeBao struct {
	Server *httptest.Server

	mu       sync.Mutex
	keys     map[int]*ecdsa.PrivateKey
	created  map[int]time.Time
	exists   bool
	Token    string // accepted X-Vault-Token for sign and read
	Rotate   string // accepted token for create and rotate
	down     bool
	failNext int
	delay    time.Duration

	SignCalls   atomic.Int64
	ReadCalls   atomic.Int64
	HealthCalls atomic.Int64
	RenewCalls  atomic.Int64
	// BadSignature, when set, makes sign return a signature from a different key (tests local verification).
	BadSignature atomic.Bool
	// Exportable makes the key report exportable=true and KeyType overrides the reported type (policy tests).
	Exportable atomic.Bool
	KeyType    atomic.Value // string
}

// NewFakeBao starts a fake with one key version when withKey is true.
func NewFakeBao(withKey bool) *FakeBao {
	f := &FakeBao{keys: map[int]*ecdsa.PrivateKey{}, created: map[int]time.Time{}, Token: "sign-token", Rotate: "rotate-token"}
	if withKey {
		f.addKey()
	}
	f.Server = httptest.NewServer(http.HandlerFunc(f.handle))
	return f
}

// Close stops the server.
func (f *FakeBao) Close() { f.Server.Close() }

// URL is the server address.
func (f *FakeBao) URL() string { return f.Server.URL }

func (f *FakeBao) addKey() int {
	k, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		panic(err)
	}
	v := len(f.keys) + 1
	f.keys[v] = k
	f.created[v] = time.Now().UTC()
	f.exists = true
	return v
}

// Rotated adds a key version directly (as an operator would) and returns its version.
func (f *FakeBao) Rotated() int { f.mu.Lock(); defer f.mu.Unlock(); return f.addKey() }

// PublicKey returns the public key of a version.
func (f *FakeBao) PublicKey(v int) *ecdsa.PublicKey {
	f.mu.Lock()
	defer f.mu.Unlock()
	if k := f.keys[v]; k != nil {
		return &k.PublicKey
	}
	return nil
}

// SetDown makes every request fail with 503 (sealed or down).
func (f *FakeBao) SetDown(d bool) { f.mu.Lock(); f.down = d; f.mu.Unlock() }

// FailNext makes the next n key calls fail with 503.
func (f *FakeBao) FailNext(n int) { f.mu.Lock(); f.failNext = n; f.mu.Unlock() }

// SetDelay delays every response.
func (f *FakeBao) SetDelay(d time.Duration) { f.mu.Lock(); f.delay = d; f.mu.Unlock() }

// SetToken changes the accepted signing token (simulates a rotated token).
func (f *FakeBao) SetToken(t string) { f.mu.Lock(); f.Token = t; f.mu.Unlock() }

func reply(w http.ResponseWriter, code int, v any) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(code)
	_ = json.NewEncoder(w).Encode(v)
}

func errBody(w http.ResponseWriter, code int, msg string) {
	reply(w, code, map[string]any{"errors": []string{msg}})
}

func (f *FakeBao) handle(w http.ResponseWriter, r *http.Request) {
	f.mu.Lock()
	down, delay := f.down, f.delay
	fail := false
	if f.failNext > 0 && strings.Contains(r.URL.Path, "/transit/") {
		f.failNext--
		fail = true
	}
	tok, rot := f.Token, f.Rotate
	f.mu.Unlock()
	if delay > 0 {
		time.Sleep(delay)
	}
	path := strings.TrimPrefix(r.URL.Path, "/v1/")
	if path == "sys/health" {
		f.HealthCalls.Add(1)
		if down {
			errBody(w, 503, "sealed")
			return
		}
		reply(w, 200, map[string]any{"initialized": true, "sealed": false})
		return
	}
	if down || fail {
		errBody(w, 503, "service unavailable")
		return
	}
	got := r.Header.Get("X-Vault-Token")
	switch {
	case path == "auth/token/lookup-self":
		if got != tok && got != rot {
			errBody(w, 403, "permission denied")
			return
		}
		reply(w, 200, map[string]any{"data": map[string]any{"ttl": 2592000}})
	case path == "auth/token/renew-self":
		if got != tok && got != rot {
			errBody(w, 403, "permission denied")
			return
		}
		f.RenewCalls.Add(1)
		reply(w, 200, map[string]any{"auth": map[string]any{"lease_duration": 2592000}})
	case strings.HasPrefix(path, "transit/sign/"):
		if got != tok {
			errBody(w, 403, "permission denied")
			return
		}
		f.sign(w, r)
	case strings.HasPrefix(path, "transit/keys/") && strings.HasSuffix(path, "/rotate"):
		if got != rot {
			errBody(w, 403, "permission denied")
			return
		}
		f.mu.Lock()
		f.addKey()
		f.mu.Unlock()
		reply(w, 200, map[string]any{"data": map[string]any{}})
	case strings.HasPrefix(path, "transit/keys/"):
		switch r.Method {
		case http.MethodGet:
			if got != tok && got != rot {
				errBody(w, 403, "permission denied")
				return
			}
			f.readKey(w)
		case http.MethodPost:
			if got != rot {
				errBody(w, 403, "permission denied")
				return
			}
			f.mu.Lock()
			if !f.exists {
				f.addKey()
			}
			f.mu.Unlock()
			reply(w, 204, nil)
		default:
			errBody(w, 405, "method")
		}
	default:
		errBody(w, 404, "unsupported path")
	}
}

func (f *FakeBao) readKey(w http.ResponseWriter) {
	f.ReadCalls.Add(1)
	f.mu.Lock()
	defer f.mu.Unlock()
	if !f.exists {
		errBody(w, 404, "no existing key")
		return
	}
	keys := map[string]any{}
	for v, k := range f.keys {
		der, _ := x509.MarshalPKIXPublicKey(&k.PublicKey)
		keys[strconv.Itoa(v)] = map[string]any{
			"name":          "P-256",
			"public_key":    string(pem.EncodeToMemory(&pem.Block{Type: "PUBLIC KEY", Bytes: der})),
			"creation_time": f.created[v].Format(time.RFC3339Nano),
		}
	}
	typ := "ecdsa-p256"
	if v, ok := f.KeyType.Load().(string); ok && v != "" {
		typ = v
	}
	reply(w, 200, map[string]any{"data": map[string]any{
		"type": typ, "latest_version": len(f.keys), "min_available_version": 0,
		"exportable": f.Exportable.Load(), "allow_plaintext_backup": false, "keys": keys,
	}})
}

func (f *FakeBao) sign(w http.ResponseWriter, r *http.Request) {
	f.SignCalls.Add(1)
	body, _ := io.ReadAll(r.Body)
	var req struct {
		Input     string `json:"input"`
		Version   int    `json:"key_version"`
		Hash      string `json:"hash_algorithm"`
		Marshaler string `json:"marshaling_algorithm"`
	}
	if err := json.Unmarshal(body, &req); err != nil || req.Hash != "sha2-256" || req.Marshaler != "jws" {
		errBody(w, 400, "bad request")
		return
	}
	input, err := base64.StdEncoding.DecodeString(req.Input)
	if err != nil {
		errBody(w, 400, "input not base64")
		return
	}
	f.mu.Lock()
	key := f.keys[req.Version]
	if f.BadSignature.Load() {
		key, _ = ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	}
	f.mu.Unlock()
	if key == nil {
		errBody(w, 400, "invalid key version")
		return
	}
	h := sha256.Sum256(input)
	rr, ss, err := ecdsa.Sign(rand.Reader, key, h[:])
	if err != nil {
		errBody(w, 500, err.Error())
		return
	}
	raw := make([]byte, 64)
	rr.FillBytes(raw[:32])
	ss.FillBytes(raw[32:])
	reply(w, 200, map[string]any{"data": map[string]any{
		"signature":   fmt.Sprintf("vault:v%d:%s", req.Version, base64.RawURLEncoding.EncodeToString(raw)),
		"key_version": req.Version,
	}})
}

// Verify checks a raw r||s signature over input with a key version (test helper).
func (f *FakeBao) Verify(v int, input, sig []byte) bool {
	pk := f.PublicKey(v)
	if pk == nil || len(sig) != 64 {
		return false
	}
	h := sha256.Sum256(input)
	return ecdsa.Verify(pk, h[:], new(big.Int).SetBytes(sig[:32]), new(big.Int).SetBytes(sig[32:]))
}

// PublicPEM returns the PKIX PEM of a public key.
func PublicPEM(pub *ecdsa.PublicKey) string {
	der, _ := x509.MarshalPKIXPublicKey(pub)
	return string(pem.EncodeToMemory(&pem.Block{Type: "PUBLIC KEY", Bytes: der}))
}
