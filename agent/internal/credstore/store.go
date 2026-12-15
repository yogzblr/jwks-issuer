// Package credstore keeps the agent's long-lived credential and its UUID. Everything that
// reads or writes them goes through the Store interface; no other code touches files or the
// Kubernetes API.
package credstore

import (
	"context"
	"errors"

	"github.com/yogzblr/jwks-issuer/agent/internal/redact"
)

// Record is what the store holds. Either field may be empty.
type Record struct {
	AgentUUID  string
	Credential redact.Secret
}

// HasCredential reports whether a credential is stored.
func (r Record) HasCredential() bool { return !r.Credential.Empty() }

// ErrUnusable: the store location cannot be read (a configuration problem, not a transient one).
var ErrUnusable = errors.New("the credential store location is unusable")

// ErrNotInCluster is returned by the Kubernetes store outside a cluster.
var ErrNotInCluster = errors.New("not running in a Kubernetes cluster (no service account)")

// ErrSecretMissing: the Kubernetes Secret itself does not exist (the agent never creates it).
var ErrSecretMissing = errors.New("the credential Secret does not exist")

// ErrNoPermission: the service account may not write the Secret.
var ErrNoPermission = errors.New("the service account may not update the credential Secret")

// Store is the credential store.
type Store interface {
	// Load returns what is stored; the zero Record when nothing is.
	Load(ctx context.Context) (Record, error)
	// SaveUUID stores the agent UUID unless one is already stored, and returns the UUID now in the
	// store (a sibling's when it won the race).
	SaveUUID(ctx context.Context, uuid string) (stored string, err error)
	// SaveCredential stores the credential. ours is false when the store already held a
	// credential written by someone else, which is then returned and left untouched.
	SaveCredential(ctx context.Context, cred redact.Secret) (stored redact.Secret, ours bool, err error)
	// Probe reports whether a real write would be allowed, without writing anything durable.
	Probe(ctx context.Context) error
	// Shared reports whether sibling replicas may share this store (so a 409 can be waited out).
	Shared() bool
	// CacheCredential reports whether the credential may be cached between renewals: false for a
	// file (re-read on every renewal), true for the Kubernetes store (read again only on a 401).
	CacheCredential() bool
	// Name is a short label for logs ("file", "k8s-secret").
	Name() string
}
