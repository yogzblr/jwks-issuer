// Package keyring tracks the Transit signing key versions, their lifecycle state, and the JWKS built from them.
//
// The Transit key is the source of public key material; PostgreSQL (table key_state) holds the lifecycle state
// shared by all replicas. Every replica computes the same effective state from the stored rows and the clock.
// Session 1 covers loading, bootstrap and the JWKS; rotation and the pre-staged next key come in session 4.
package keyring

import (
	"context"
	"crypto/ecdsa"
	"crypto/sha256"
	"crypto/x509"
	"encoding/base64"
	"encoding/json"
	"encoding/pem"
	"errors"
	"fmt"
	"sort"
	"sync"
	"sync/atomic"
	"time"

	"github.com/yogzblr/jwks-issuer/issuer/internal/clock"
	"github.com/yogzblr/jwks-issuer/issuer/internal/openbao"
)

// State is the lifecycle state of a key version.
type State string

// Lifecycle states. Only next, active and retired keys are published.
const (
	Next    State = "next"
	Active  State = "active"
	Retired State = "retired"
	Removed State = "removed"
)

// Errors.
var (
	ErrNoActiveKey = errors.New("keyring: no active key")
	ErrNotLoaded   = errors.New("keyring: not loaded")
)

// Row is the persisted record of one key version.
type Row struct {
	Kid         string
	Version     int
	State       State
	PublicPEM   string
	CreatedAt   time.Time
	PublishedAt time.Time
	ActivatedAt *time.Time
	RetiredAt   *time.Time
}

// Store persists key_state rows.
type Store interface {
	ListKeys(ctx context.Context) ([]Row, error)
	// InsertKey adds a row; an existing kid is left untouched (several replicas may race).
	InsertKey(ctx context.Context, r Row) error
}

// Key is a loaded key version.
type Key struct {
	Kid     string
	Version int
	State   State
	Public  *ecdsa.PublicKey
	// Times as stored.
	PublishedAt time.Time
	ActivatedAt *time.Time
	RetiredAt   *time.Time
}

// Transit is the part of the OpenBao client the ring needs.
type Transit interface {
	ReadKey(ctx context.Context) (*openbao.KeyInfo, error)
	CreateKey(ctx context.Context) error
}

// Observer receives gauges for metrics.
type Observer interface {
	Keys(counts map[State]int, jwksKeys int)
}

// Options configure a Ring.
type Options struct {
	Transit       Transit
	Store         Store
	Clock         clock.Clock
	AutoCreateKey bool
	RetireKeep    time.Duration // retired keys stay published this long after retirement
	Observer      Observer
}

// Ring holds the effective key set.
type Ring struct {
	o    Options
	mu   sync.Mutex // serialises Reconcile
	snap atomic.Pointer[snapshot]
}

type snapshot struct {
	keys   []Key // published keys: active first, then next, then retired (newest first)
	jwks   []byte
	loaded time.Time
}

// New creates an empty ring; call Reconcile to load it.
func New(o Options) *Ring {
	if o.Clock == nil {
		o.Clock = clock.Real{}
	}
	return &Ring{o: o}
}

// Reconcile reads Transit and the stored state, bootstraps missing rows, and swaps in a new snapshot.
// On any error the previous snapshot stays in place (the JWKS keeps serving the last good set).
func (r *Ring) Reconcile(ctx context.Context) error {
	r.mu.Lock()
	defer r.mu.Unlock()
	now := r.o.Clock.Now()

	info, err := r.o.Transit.ReadKey(ctx)
	if errors.Is(err, openbao.ErrNotFound) && r.o.AutoCreateKey {
		if err = r.o.Transit.CreateKey(ctx); err == nil {
			info, err = r.o.Transit.ReadKey(ctx)
		}
	}
	if err != nil {
		return fmt.Errorf("read transit key: %w", err)
	}
	if info.Type != "ecdsa-p256" {
		return fmt.Errorf("transit key type is %q, want ecdsa-p256", info.Type)
	}
	if info.Exportable || info.AllowPlaintextBackup {
		return errors.New("transit key must be non-exportable with allow_plaintext_backup=false")
	}
	if len(info.Versions) == 0 {
		return errors.New("transit key has no versions")
	}

	rows, err := r.o.Store.ListKeys(ctx)
	if err != nil {
		return fmt.Errorf("list key_state: %w", err)
	}
	byKid := map[string]Row{}
	hasActive := false
	for _, row := range rows {
		byKid[row.Kid] = row
		if row.State == Active {
			hasActive = true
		}
	}

	// Bootstrap rows for key versions that have none. Deterministic, so racing replicas agree:
	// with no active key the lowest new version becomes active, every other new version is "next".
	for _, pv := range info.Versions {
		kid, err := Thumbprint(pv.Key)
		if err != nil {
			return err
		}
		if _, ok := byKid[kid]; ok {
			continue
		}
		pemStr, err := marshalPEM(pv.Key)
		if err != nil {
			return err
		}
		row := Row{Kid: kid, Version: pv.Version, State: Next, PublicPEM: pemStr, CreatedAt: now, PublishedAt: now}
		if !hasActive {
			row.State = Active
			t := now
			row.ActivatedAt = &t
			hasActive = true
		}
		if err := r.o.Store.InsertKey(ctx, row); err != nil {
			return fmt.Errorf("insert key_state: %w", err)
		}
	}
	if rows, err = r.o.Store.ListKeys(ctx); err != nil {
		return fmt.Errorf("list key_state: %w", err)
	}

	transitKid := map[int]string{}
	for _, pv := range info.Versions {
		kid, _ := Thumbprint(pv.Key)
		transitKid[pv.Version] = kid
	}

	snap, counts, err := r.build(rows, transitKid, now)
	if err != nil {
		return err
	}
	r.snap.Store(snap)
	if r.o.Observer != nil {
		r.o.Observer.Keys(counts, len(snap.keys))
	}
	return nil
}

func (r *Ring) build(rows []Row, transitKid map[int]string, now time.Time) (*snapshot, map[State]int, error) {
	counts := map[State]int{Next: 0, Active: 0, Retired: 0, Removed: 0}
	var keys []Key
	for _, row := range rows {
		eff := effective(row, now, r.o.RetireKeep)
		counts[eff]++
		if eff == Removed {
			continue
		}
		pub, err := parsePEM(row.PublicPEM)
		if err != nil {
			return nil, nil, fmt.Errorf("key %s: %w", row.Kid, err)
		}
		kid, err := Thumbprint(pub)
		if err != nil || kid != row.Kid {
			return nil, nil, fmt.Errorf("key_state row %s does not match its public key (thumbprint %s)", row.Kid, kid)
		}
		if tk, ok := transitKid[row.Version]; ok && tk != row.Kid {
			return nil, nil, fmt.Errorf("transit key version %d has thumbprint %s but key_state says %s", row.Version, tk, row.Kid)
		}
		keys = append(keys, Key{Kid: row.Kid, Version: row.Version, State: eff, Public: pub,
			PublishedAt: row.PublishedAt, ActivatedAt: row.ActivatedAt, RetiredAt: row.RetiredAt})
	}
	order := map[State]int{Active: 0, Next: 1, Retired: 2}
	sort.Slice(keys, func(i, j int) bool {
		if order[keys[i].State] != order[keys[j].State] {
			return order[keys[i].State] < order[keys[j].State]
		}
		return keys[i].Version > keys[j].Version
	})
	if counts[Active] == 0 {
		return nil, nil, ErrNoActiveKey
	}
	if counts[Active] > 1 {
		return nil, nil, fmt.Errorf("key_state has %d active keys", counts[Active])
	}
	b, err := MarshalJWKS(keys)
	if err != nil {
		return nil, nil, err
	}
	return &snapshot{keys: keys, jwks: b, loaded: now}, counts, nil
}

// effective maps stored state and the clock to the state this replica acts on.
func effective(row Row, now time.Time, retireKeep time.Duration) State {
	if row.State == Retired && row.RetiredAt != nil && retireKeep > 0 && now.After(row.RetiredAt.Add(retireKeep)) {
		return Removed
	}
	return row.State
}

// Run reconciles every interval until ctx ends. Errors go to onError (may be nil).
func (r *Ring) Run(ctx context.Context, interval time.Duration, onError func(error)) {
	t := time.NewTicker(interval)
	defer t.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-t.C:
			if err := r.Reconcile(ctx); err != nil && onError != nil && ctx.Err() == nil {
				onError(err)
			}
		}
	}
}

// Loaded reports whether a snapshot exists and when it was built.
func (r *Ring) Loaded() (time.Time, bool) {
	s := r.snap.Load()
	if s == nil {
		return time.Time{}, false
	}
	return s.loaded, true
}

// Active returns the key to sign with.
func (r *Ring) Active() (Key, error) {
	s := r.snap.Load()
	if s == nil {
		return Key{}, ErrNotLoaded
	}
	for _, k := range s.keys {
		if k.State == Active {
			return k, nil
		}
	}
	return Key{}, ErrNoActiveKey
}

// Keys returns the published keys (active first).
func (r *Ring) Keys() []Key {
	s := r.snap.Load()
	if s == nil {
		return nil
	}
	return append([]Key(nil), s.keys...)
}

// ByKid returns a published key by id.
func (r *Ring) ByKid(kid string) (Key, bool) {
	for _, k := range r.Keys() {
		if k.Kid == kid {
			return k, true
		}
	}
	return Key{}, false
}

// JWKS returns the serialized key set; ErrNotLoaded before the first successful Reconcile.
func (r *Ring) JWKS() ([]byte, error) {
	s := r.snap.Load()
	if s == nil || len(s.keys) == 0 {
		return nil, ErrNotLoaded
	}
	return s.jwks, nil
}

// JWK is the public JSON Web Key we publish: EC P-256, ES256, for signatures, nothing else.
type JWK struct {
	Kty string `json:"kty"`
	Crv string `json:"crv"`
	X   string `json:"x"`
	Y   string `json:"y"`
	Kid string `json:"kid"`
	Alg string `json:"alg"`
	Use string `json:"use"`
}

// MarshalJWKS serialises keys as {"keys":[...]}.
func MarshalJWKS(keys []Key) ([]byte, error) {
	set := struct {
		Keys []JWK `json:"keys"`
	}{Keys: make([]JWK, 0, len(keys))}
	for _, k := range keys {
		x, y, err := coords(k.Public)
		if err != nil {
			return nil, err
		}
		set.Keys = append(set.Keys, JWK{Kty: "EC", Crv: "P-256", X: x, Y: y, Kid: k.Kid, Alg: "ES256", Use: "sig"})
	}
	return json.Marshal(set)
}

func coords(pub *ecdsa.PublicKey) (x, y string, err error) {
	if pub == nil || pub.Curve.Params().Name != "P-256" {
		return "", "", errors.New("not a P-256 key")
	}
	xb := make([]byte, 32)
	yb := make([]byte, 32)
	pub.X.FillBytes(xb)
	pub.Y.FillBytes(yb)
	return base64.RawURLEncoding.EncodeToString(xb), base64.RawURLEncoding.EncodeToString(yb), nil
}

// Thumbprint is the RFC 7638 JWK thumbprint (SHA-256, base64url without padding) of an EC P-256 key.
// The required members are written in lexicographic order with no whitespace.
func Thumbprint(pub *ecdsa.PublicKey) (string, error) {
	x, y, err := coords(pub)
	if err != nil {
		return "", err
	}
	canon := `{"crv":"P-256","kty":"EC","x":"` + x + `","y":"` + y + `"}`
	sum := sha256.Sum256([]byte(canon))
	return base64.RawURLEncoding.EncodeToString(sum[:]), nil
}

func marshalPEM(pub *ecdsa.PublicKey) (string, error) {
	der, err := x509.MarshalPKIXPublicKey(pub)
	if err != nil {
		return "", err
	}
	return string(pem.EncodeToMemory(&pem.Block{Type: "PUBLIC KEY", Bytes: der})), nil
}

func parsePEM(s string) (*ecdsa.PublicKey, error) { return openbao.ParseECPublicKeyPEM(s) }

// MemStore is an in-memory Store for unit tests.
type MemStore struct {
	mu   sync.Mutex
	rows []Row
}

// ListKeys implements Store.
func (m *MemStore) ListKeys(context.Context) ([]Row, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	return append([]Row(nil), m.rows...), nil
}

// InsertKey implements Store.
func (m *MemStore) InsertKey(_ context.Context, r Row) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	for _, x := range m.rows {
		if x.Kid == r.Kid {
			return nil
		}
	}
	m.rows = append(m.rows, r)
	return nil
}

// Update changes a row in place (test helper for lifecycle tests).
func (m *MemStore) Update(kid string, f func(*Row)) {
	m.mu.Lock()
	defer m.mu.Unlock()
	for i := range m.rows {
		if m.rows[i].Kid == kid {
			f(&m.rows[i])
		}
	}
}
