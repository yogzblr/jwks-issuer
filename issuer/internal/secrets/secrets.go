// Package secrets creates and checks the random credentials of the issuer.
//
// Credentials (pkc_) and enrollment keys (pke_) are 256-bit random values. They are stored only as SHA-256 hashes
// (no salt or slow hash is needed for 256 bits of entropy) and compared in constant time.
package secrets

import (
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/base64"
	"strings"
)

// Prefixes.
const (
	CredentialPrefix = "pkc_"
	EnrollKeyPrefix  = "pke_"
	tokenBytes       = 32
)

func generate(prefix string) string {
	b := make([]byte, tokenBytes)
	if _, err := rand.Read(b); err != nil {
		panic("secrets: no randomness: " + err.Error())
	}
	return prefix + base64.RawURLEncoding.EncodeToString(b)
}

// NewCredential returns a new agent credential.
func NewCredential() string { return generate(CredentialPrefix) }

// NewEnrollmentKey returns a new enrollment key.
func NewEnrollmentKey() string { return generate(EnrollKeyPrefix) }

// Hash returns the SHA-256 of a secret.
func Hash(s string) []byte { h := sha256.Sum256([]byte(s)); return h[:] }

// Equal compares two hashes in constant time.
func Equal(a, b []byte) bool { return len(a) == len(b) && subtle.ConstantTimeCompare(a, b) == 1 }

// WellFormed reports whether s has the exact shape of a generated secret with the given prefix
// (prefix plus 43 base64url characters). Malformed values are rejected without a database lookup.
func WellFormed(s, prefix string) bool {
	if !strings.HasPrefix(s, prefix) || len(s) != len(prefix)+43 {
		return false
	}
	for _, c := range s[len(prefix):] {
		if !(c >= 'A' && c <= 'Z' || c >= 'a' && c <= 'z' || c >= '0' && c <= '9' || c == '-' || c == '_') {
			return false
		}
	}
	return true
}
