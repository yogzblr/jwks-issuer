// Package redact keeps secrets out of logs, errors and dumps.
package redact

import (
	"fmt"
	"log/slog"
)

const Placeholder = "[redacted]"

// Secret is a string that prints as a placeholder in every common formatting path.
// Use Reveal only where the value is sent to its intended recipient.
type Secret string

func (Secret) String() string               { return Placeholder }
func (Secret) GoString() string             { return Placeholder }
func (Secret) LogValue() slog.Value         { return slog.StringValue(Placeholder) }
func (Secret) MarshalText() ([]byte, error) { return []byte(Placeholder), nil }
func (Secret) MarshalJSON() ([]byte, error) { return []byte(`"` + Placeholder + `"`), nil }
func (Secret) Format(f fmt.State, _ rune)   { _, _ = f.Write([]byte(Placeholder)) }

// Reveal returns the secret value.
func (s Secret) Reveal() string { return string(s) }

// Empty reports whether the secret is unset.
func (s Secret) Empty() bool { return s == "" }
