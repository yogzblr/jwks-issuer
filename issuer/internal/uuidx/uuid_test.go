package uuidx

import (
	"testing"
	"time"
)

func TestGeneratedValidate(t *testing.T) {
	for i := 0; i < 100; i++ {
		if err := Validate(New4()); err != nil {
			t.Fatal(err)
		}
		if err := Validate(New7(time.Now())); err != nil {
			t.Fatal(err)
		}
	}
	a, b := New4(), New4()
	if a == b {
		t.Fatal("collision")
	}
}

func TestValidateRejects(t *testing.T) {
	bad := []string{
		"", "00000000-0000-0000-0000-000000000000", // nil
		"6ba7b810-9dad-11d1-80b4-00c04fd430c8",  // version 1
		"6BA7B810-9DAD-41D1-80B4-00C04FD430C8",  // uppercase
		"6ba7b810-9dad-41d1-80b4-00c04fd430c",   // truncated
		"6ba7b810-9dad-41d1-80b4-00c04fd430c8x", // too long
		"6ba7b8109dad41d180b400c04fd430c8",      // no dashes
		"6ba7b810-9dad-41d1-c0b4-00c04fd430c8",  // wrong variant
		"6ba7b810-9dad-41d1-80b4-00c04fd430cg",  // non-hex
		"not-a-uuid",
	}
	for _, s := range bad {
		if Validate(s) == nil {
			t.Errorf("accepted %q", s)
		}
	}
	if err := Validate("6ba7b810-9dad-41d1-80b4-00c04fd430c8"); err != nil {
		t.Fatal(err)
	}
}
