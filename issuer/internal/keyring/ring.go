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

// Tx is a set of key_state operations inside one critical section: Transact serialises all replicas (an advisory
// lock in PostgreSQL), so reading the rows, creating a Transit key version and writing the state form one step.
type Tx interface {
	ListKeys(ctx context.Context) ([]Row, error)
	// InsertKey adds a row; an existing kid is left untouched.
	InsertKey(ctx context.Context, r Row) error
	// SetState moves a row from one state to another and sets the matching timestamp; it fails if the row is not in from.
	SetState(ctx context.Context, kid string, from, to State, now time.Time) error
	// Audit writes an audit row in the same transaction as the state change.
	Audit(ctx context.Context, action, actor string, details map[string]any, now time.Time) error
}

// Store persists key_state rows.
type Store interface {
	ListKeys(ctx context.Context) ([]Row, error)
	// Transact runs fn in one critical section shared by all replicas. fn's error rolls back its writes.
	Transact(ctx context.Context, fn func(Tx) error) error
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
	RotateKey(ctx context.Context) error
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
	// PublishDelay is how long a next key must have been published before it may become active
	// (JWKS_CACHE_TTL + 120 s). RotationPeriod is the age of the active key after which Maintain promotes next.
	// RotateNext lets Maintain create the next key in Transit (needs the rotation token); without it no next key
	// is ever created and the issuer only reports "no next key".
	PublishDelay   time.Duration
	RotationPeriod time.Duration
	RotateNext     bool
	Observer       Observer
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
	return r.run(ctx, func(ctx context.Context, tx Tx, now time.Time) error { return nil })
}

// run executes step inside the shared critical section, after syncing the rows with Transit, then makes sure the
// stored state is consistent and publishes the resulting snapshot (only after the transaction committed).
func (r *Ring) run(ctx context.Context, step func(ctx context.Context, tx Tx, now time.Time) error) error {
	r.mu.Lock()
	defer r.mu.Unlock()
	var snap *snapshot
	var counts map[State]int
	err := r.o.Store.Transact(ctx, func(tx Tx) error {
		now := r.o.Clock.Now()
		if err := r.sync(ctx, tx, now); err != nil {
			return err
		}
		if err := step(ctx, tx, now); err != nil {
			return err
		}
		rows, err := tx.ListKeys(ctx)
		if err != nil {
			return fmt.Errorf("list key_state: %w", err)
		}
		snap, counts, err = r.build(rows, now)
		return err
	})
	if err != nil {
		return err
	}
	r.snap.Store(snap)
	if r.o.Observer != nil {
		r.o.Observer.Keys(counts, len(snap.keys))
	}
	return nil
}

// sync makes sure every Transit key version has a row. Deterministic, so racing replicas agree: with no active key
// the lowest new version becomes active, every other new version is "next". It also checks the key's properties
// and that stored thumbprints still match Transit.
func (r *Ring) sync(ctx context.Context, tx Tx, now time.Time) error {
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
	rows, err := tx.ListKeys(ctx)
	if err != nil {
		return fmt.Errorf("list key_state: %w", err)
	}
	byKid := map[string]Row{}
	byVersion := map[int]Row{}
	hasActive := false
	for _, row := range rows {
		byKid[row.Kid] = row
		byVersion[row.Version] = row
		if row.State == Active {
			hasActive = true
		}
	}
	for _, pv := range info.Versions {
		kid, err := Thumbprint(pv.Key)
		if err != nil {
			return err
		}
		if row, ok := byVersion[pv.Version]; ok && row.Kid != kid {
			return fmt.Errorf("transit key version %d has thumbprint %s but key_state says %s", pv.Version, kid, row.Kid)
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
		if err := tx.InsertKey(ctx, row); err != nil {
			return fmt.Errorf("insert key_state: %w", err)
		}
	}
	return nil
}

func (r *Ring) build(rows []Row, now time.Time) (*snapshot, map[State]int, error) {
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

// Run maintains the key set (Maintain) every interval until ctx ends. Errors go to onError (may be nil).
func (r *Ring) Run(ctx context.Context, interval time.Duration, onError func(error)) {
	t := time.NewTicker(interval)
	defer t.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-t.C:
			if err := r.Maintain(ctx); err != nil && onError != nil && ctx.Err() == nil {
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
	raw, err := pub.Bytes() // uncompressed point: 0x04 || X || Y, 32 bytes each
	if err != nil || len(raw) != 65 {
		return "", "", errors.New("not a valid P-256 key")
	}
	return base64.RawURLEncoding.EncodeToString(raw[1:33]), base64.RawURLEncoding.EncodeToString(raw[33:]), nil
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

// MemStore is an in-memory Store for unit tests. Transact is one critical section, like the advisory lock.
type MemStore struct {
	mu     sync.Mutex
	rows   []Row
	Audits []MemAudit
}

// MemAudit is an audit row recorded by MemStore.
type MemAudit struct {
	Action, Actor string
	Details       map[string]any
}

type memTx struct{ m *MemStore }

// ListKeys implements Store.
func (m *MemStore) ListKeys(context.Context) ([]Row, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	return append([]Row(nil), m.rows...), nil
}

// Transact implements Store.
func (m *MemStore) Transact(ctx context.Context, fn func(Tx) error) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	saveRows := append([]Row(nil), m.rows...)
	saveAudits := append([]MemAudit(nil), m.Audits...)
	if err := fn(memTx{m}); err != nil {
		m.rows, m.Audits = saveRows, saveAudits // roll back
		return err
	}
	return nil
}

// ListKeys implements Tx (the lock is already held).
func (t memTx) ListKeys(context.Context) ([]Row, error) { return append([]Row(nil), t.m.rows...), nil }

// InsertKey implements Tx.
func (t memTx) InsertKey(_ context.Context, r Row) error {
	for _, x := range t.m.rows {
		if x.Kid == r.Kid {
			return nil
		}
		if x.State == Active && r.State == Active {
			return errors.New("memstore: a second active key")
		}
	}
	t.m.rows = append(t.m.rows, r)
	return nil
}

// SetState implements Tx.
func (t memTx) SetState(_ context.Context, kid string, from, to State, now time.Time) error {
	for i := range t.m.rows {
		if t.m.rows[i].Kid == kid {
			if t.m.rows[i].State != from {
				return fmt.Errorf("memstore: key %s is %s, not %s", kid, t.m.rows[i].State, from)
			}
			t.m.rows[i].State = to
			n := now
			switch to {
			case Active:
				t.m.rows[i].ActivatedAt = &n
			case Retired:
				t.m.rows[i].RetiredAt = &n
			}
			return nil
		}
	}
	return ErrUnknownKey
}

// Audit implements Tx.
func (t memTx) Audit(_ context.Context, action, actor string, details map[string]any, _ time.Time) error {
	t.m.Audits = append(t.m.Audits, MemAudit{action, actor, details})
	return nil
}

// Update changes a row in place (test helper).
func (m *MemStore) Update(kid string, f func(*Row)) {
	m.mu.Lock()
	defer m.mu.Unlock()
	for i := range m.rows {
		if m.rows[i].Kid == kid {
			f(&m.rows[i])
		}
	}
}

// InsertKey adds a row directly (test helper).
func (m *MemStore) InsertKey(ctx context.Context, r Row) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	return memTx{m}.InsertKey(ctx, r)
}
