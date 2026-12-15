package tokenclient

import (
	"context"
	"sync"

	"github.com/yogzblr/jwks-issuer/agent/internal/credstore"
	"github.com/yogzblr/jwks-issuer/agent/internal/exit"
	"github.com/yogzblr/jwks-issuer/agent/internal/redact"
)

// StoreCredentials adapts a credstore.Store. With a store that does not cache (a file) every Get
// re-reads it; with a caching store (Kubernetes) the value is read once and again on refresh.
type StoreCredentials struct {
	Store credstore.Store
	mu    sync.Mutex
	val   redact.Secret
}

func (s *StoreCredentials) Get(ctx context.Context, refresh bool) (redact.Secret, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if !refresh && s.Store.CacheCredential() && !s.val.Empty() {
		return s.val, nil
	}
	rec, err := s.Store.Load(ctx)
	if err != nil {
		return "", err
	}
	if !rec.HasCredential() {
		return "", exit.Configf("the credential is missing from the %s store", s.Store.Name())
	}
	s.val = rec.Credential
	return s.val, nil
}

// StaticCredentials returns one fixed value (tests).
type StaticCredentials struct{ Value redact.Secret }

func (s StaticCredentials) Get(context.Context, bool) (redact.Secret, error) { return s.Value, nil }
