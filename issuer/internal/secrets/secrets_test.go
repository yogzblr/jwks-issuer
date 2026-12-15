package secrets

import (
	"strings"
	"testing"
)

func TestShapeAndUniqueness(t *testing.T) {
	c, k := NewCredential(), NewEnrollmentKey()
	if !strings.HasPrefix(c, "pkc_") || !strings.HasPrefix(k, "pke_") || len(c) != 47 || len(k) != 47 {
		t.Fatalf("%q %q", c, k)
	}
	if !WellFormed(c, CredentialPrefix) || !WellFormed(k, EnrollKeyPrefix) || WellFormed(c, EnrollKeyPrefix) {
		t.Fatal("WellFormed")
	}
	if NewCredential() == c {
		t.Fatal("collision")
	}
	for _, bad := range []string{"", "pkc_", "pkc_short", c + "x", "pkc_" + strings.Repeat("!", 43), " " + c} {
		if WellFormed(bad, CredentialPrefix) {
			t.Errorf("accepted %q", bad)
		}
	}
}

func TestHashAndEqual(t *testing.T) {
	a, b := Hash("x"), Hash("x")
	if len(a) != 32 || !Equal(a, b) || Equal(a, Hash("y")) || Equal(a, a[:31]) {
		t.Fatal("hash compare")
	}
}
