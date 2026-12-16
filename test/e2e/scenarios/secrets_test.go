package scenarios

import (
	"strings"
	"testing"
)

func TestScan(t *testing.T) {
	var s Secrets
	s.Add("password", "hunter2hunter2")
	s.Add("short", "abc")
	text := strings.Join([]string{
		"nothing abc here, pkc_x is too short",
		"dsn=hunter2hunter2",
		"got pkc_" + strings.Repeat("A", 43),
		"eyJhbGciOiJFUzI1NiJ9.eyJzdWIiOiJ4In0.c2ln",
		"-----BEGIN EC PRIVATE KEY-----",
	}, "\n")
	got := s.Scan("c", text)
	if len(got) != 4 || got[0].Line != 2 || got[3].Line != 5 {
		t.Fatal(got)
	}
	for _, f := range got {
		if strings.Contains(f.String(), "hunter2") || strings.Contains(f.String(), "AAAA") {
			t.Fatal("a finding shows the match")
		}
	}
}
