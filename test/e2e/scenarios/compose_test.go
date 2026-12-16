package scenarios

import (
	"strings"
	"testing"
)

func TestComposeArgs(t *testing.T) {
	got := strings.Join(Compose{Profiles: []string{"ha"}}.Args("up", "-d"), " ")
	want := "compose --env-file .env.example --env-file .generated/secrets.env --profile ha up -d"
	if got != want {
		t.Fatal(got)
	}
}
