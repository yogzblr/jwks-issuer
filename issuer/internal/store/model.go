package store

import "time"

// Tenant is a customer or team. Default endpoints are the policy used when a registry row names none.
type Tenant struct {
	ID               string    `json:"id"`
	Name             string    `json:"name"`
	Status           string    `json:"status"` // active | disabled | revoked
	DefaultEndpoints []string  `json:"default_endpoints"`
	CreatedAt        time.Time `json:"created_at"`
	UpdatedAt        time.Time `json:"updated_at"`
}

// Endpoint is a Piko endpoint id owned by one tenant in one cluster.
type Endpoint struct {
	ID        string    `json:"id"`
	TenantID  string    `json:"tenant_id"`
	Cluster   string    `json:"cluster"`
	Status    string    `json:"status"` // active | revoked
	Shared    bool      `json:"shared"`
	CreatedAt time.Time `json:"created_at"`
	UpdatedAt time.Time `json:"updated_at"`
}

// Agent is an enrolled agent. The credential hash never leaves the store package.
type Agent struct {
	ID             string     `json:"id"`
	TenantID       string     `json:"tenant_id"`
	Status         string     `json:"status"` // active | disabled
	AgentKind      string     `json:"agent_kind"`
	HasCredential  bool       `json:"has_credential"`
	PrevValidUntil *time.Time `json:"previous_credential_valid_until,omitempty"`
	Endpoints      []string   `json:"endpoints"`
	CertIssuerID   string     `json:"cert_issuer_id,omitempty"`
	CertSerial     string     `json:"cert_serial,omitempty"`
	CreatedAt      time.Time  `json:"created_at"`
	UpdatedAt      time.Time  `json:"updated_at"`
}

// EnrollKey is the metadata of an enrollment key. The key itself exists only at creation.
type EnrollKey struct {
	ID          string     `json:"id"`
	Kind        string     `json:"kind"` // single | tenant
	TenantID    string     `json:"tenant_id"`
	AgentID     string     `json:"agent_id,omitempty"`
	Cluster     string     `json:"cluster"`
	Endpoints   []string   `json:"endpoints"`
	MaxUses     int        `json:"max_uses"`
	UsedCount   int        `json:"used_count"`
	SourceCIDRs []string   `json:"source_cidrs"`
	Status      string     `json:"status"` // active | used | revoked
	ExpiresAt   time.Time  `json:"expires_at"`
	UsedAt      *time.Time `json:"used_at,omitempty"`
	CreatedBy   string     `json:"created_by"`
	CreatedAt   time.Time  `json:"created_at"`

	Hash []byte `json:"-"`
}

// ClientCert is a certificate registry row.
type ClientCert struct {
	IssuerID  string    `json:"issuer_id"`
	Serial    string    `json:"serial"`
	TenantID  string    `json:"tenant_id"`
	AgentKind string    `json:"agent_kind"`
	Endpoints []string  `json:"endpoints"` // null: the tenant's default policy
	Status    string    `json:"status"`    // active | disabled | revoked
	NotAfter  time.Time `json:"not_after"`
	CreatedBy string    `json:"created_by"`
	CreatedAt time.Time `json:"created_at"`
	UpdatedAt time.Time `json:"updated_at"`
}

// AuditRow is one audit record. Details never hold a secret.
type AuditRow struct {
	ID         int64          `json:"id"`
	At         time.Time      `json:"at"`
	RequestID  string         `json:"request_id"`
	Actor      string         `json:"actor"`
	Action     string         `json:"action"`
	Result     string         `json:"result"`
	ReasonCode string         `json:"reason_code"`
	TenantID   string         `json:"tenant_id"`
	AgentID    string         `json:"agent_id"`
	SourceIP   string         `json:"source_ip"`
	Details    map[string]any `json:"details"`
}
