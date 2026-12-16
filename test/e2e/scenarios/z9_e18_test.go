//go:build e2e

package scenarios

import (
	"fmt"
	"slices"
	"strings"
	"testing"
)

// E-18: Secrets scan, run last. Expected: no enrollment key, credential, JWT, OpenBao token, PostgreSQL password or
// private key appears in any container log or in the issuer audit rows (the events rows are scanned too). The test
// knows the real values of this run and also uses patterns. A failure names the source and line, never the match.
// Run alone (-run TestE18) it knows only the stack's own secrets, so it then relies on the patterns.
// Supersedes agent-smoke.sh "token not in the agent log".
func TestE18SecretsScan(t *testing.T) {
	s := newScenario(t, "E-18")
	sources := map[string]string{}
	all := Compose{Dir: composeDir, Profiles: []string{"*"}}
	ids, err := all.Run("ps", "-a", "-q")
	if err != nil {
		t.Fatal(err)
	}
	for _, id := range strings.Fields(ids) {
		name, err := Docker("inspect", "-f", "{{.Name}}", id)
		if err != nil {
			t.Fatal(err)
		}
		out, err := Logs(id)
		if err != nil {
			t.Fatalf("logs of %s: %v", strings.TrimSpace(name), err)
		}
		sources[strings.TrimPrefix(strings.TrimSpace(name), "/")] = out
	}
	live := len(sources)
	logMu.Lock()
	for n, l := range logArchive {
		sources["removed "+n] = l
	}
	logMu.Unlock()
	sources["audit rows"] = psql(t, "SELECT row_to_json(a) FROM audit a ORDER BY id")
	sources["event rows"] = psql(t, "SELECT row_to_json(e) FROM events e ORDER BY id")
	var names []string
	lines := 0
	for n := range sources {
		names = append(names, n)
		lines += strings.Count(sources[n], "\n")
	}
	slices.Sort(names)
	var findings []Finding
	for _, n := range names {
		findings = append(findings, secrets.Scan(n, sources[n])...)
	}
	var known []string
	for k, n := range secrets.Count() {
		known = append(known, fmt.Sprintf("%s %d", k, n))
	}
	slices.Sort(known)
	for _, kind := range []string{"PostgreSQL password (RUNTIME_PASSWORD)", "OpenBao issuer.token", "OpenBao root.token"} {
		if secrets.Count()[kind] == 0 {
			t.Errorf("the stack secret %q could not be read, so it was not searched for", kind)
		}
	}
	for i, f := range findings {
		if i == 40 {
			t.Errorf("... %d more", len(findings)-40)
			break
		}
		t.Error(f.String())
	}
	s.res.Measure("%d container logs, %d removed containers, audit and event rows: %d lines, %d findings", live, len(sources)-live-2, lines, len(findings))
	s.res.Note("known values searched: %s", strings.Join(known, ", "))
}
