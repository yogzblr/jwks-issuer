package credstore

import (
	"context"
	"sync"

	"github.com/yogzblr/jwks-issuer/agent/internal/redact"
)

// Memory is an in-process store for tests. shared controls Shared().
type Memory struct {
	mu                sync.Mutex
	rec               Record
	shared            bool
	ProbeErr          error
	SaveCredentialErr error
	Loads, Saves      int
}

func NewMemory(shared bool) *Memory { return &Memory{shared: shared} }

func (m *Memory) Set(r Record) { m.mu.Lock(); m.rec = r; m.mu.Unlock() }

func (m *Memory) Load(context.Context) (Record, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.Loads++
	return m.rec, nil
}
func (m *Memory) SaveUUID(_ context.Context, u string) (string, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	if m.rec.AgentUUID == "" {
		m.rec.AgentUUID = u
		m.Saves++
	}
	return m.rec.AgentUUID, nil
}
func (m *Memory) SaveCredential(_ context.Context, c redact.Secret) (redact.Secret, bool, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	if m.SaveCredentialErr != nil {
		return "", false, m.SaveCredentialErr
	}
	m.rec.Credential = c
	m.Saves++
	return c, true, nil
}
func (m *Memory) Probe(context.Context) error { return m.ProbeErr }
func (m *Memory) Shared() bool                { return m.shared }
func (m *Memory) CacheCredential() bool       { return false }
func (m *Memory) Name() string                { return "memory" }
