package redact

import (
	"bytes"
	"encoding/json"
	"fmt"
	"log/slog"
	"strings"
	"testing"
)

// P-14/P-26: a Secret never prints its value through any common formatting path.
func TestSecretNeverPrints(t *testing.T) {
	s := Secret("pkc_TOPSECRET")
	var buf bytes.Buffer
	slog.New(slog.NewJSONHandler(&buf, nil)).Info("x", "k", s, "g", slog.AnyValue(s))
	j, _ := json.Marshal(map[string]any{"s": s})
	out := strings.Join([]string{
		fmt.Sprint(s), fmt.Sprintf("%v %+v %#v %s %q %x", s, s, s, s, s, s), buf.String(), string(j),
		fmt.Sprint(struct{ S Secret }{s}), fmt.Sprintf("%+v", struct{ S Secret }{s}),
	}, "\n")
	if strings.Contains(out, "TOPSECRET") {
		t.Fatalf("leak: %s", out)
	}
	if s.Reveal() != "pkc_TOPSECRET" || s.Empty() || !Secret("").Empty() {
		t.Fatal("Reveal/Empty")
	}
}
