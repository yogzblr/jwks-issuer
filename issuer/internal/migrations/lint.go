// Package migrations lints the Flyway files: migrations must be backward compatible (expand, then contract),
// so replicas of the previous release keep working during a rollout.
package migrations

import (
	"fmt"
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"strconv"
	"strings"
)

// ContractMarker allows a destructive statement in a file that is a deliberate "contract" step,
// shipped in a release after the code stopped using what is removed.
const ContractMarker = "-- contract"

var destructive = []struct {
	name string
	re   *regexp.Regexp
}{
	{"DROP", regexp.MustCompile(`(?i)\bDROP\s+(TABLE|COLUMN|INDEX|CONSTRAINT|SCHEMA|TYPE|VIEW|TRIGGER|DATABASE|SEQUENCE)\b`)},
	{"RENAME", regexp.MustCompile(`(?i)\bRENAME\b`)},
	{"ALTER TYPE", regexp.MustCompile(`(?i)\bALTER\s+(COLUMN\s+)?\S+\s+(SET\s+DATA\s+)?TYPE\b|\bALTER\s+COLUMN\b[^;]*\bTYPE\b`)},
	{"TRUNCATE", regexp.MustCompile(`(?i)\bTRUNCATE\b`)},
	{"SET NOT NULL on existing column", regexp.MustCompile(`(?i)\bALTER\s+COLUMN\s+\S+\s+SET\s+NOT\s+NULL\b`)},
	{"DELETE without WHERE", regexp.MustCompile(`(?is)\bDELETE\s+FROM\s+\S+\s*;`)},
}

// Lint returns the problems found in one file's content ("" marker-aware).
func Lint(sql string) []string {
	if strings.Contains(sql, ContractMarker) {
		return nil
	}
	// Strip -- comments so a comment mentioning DROP does not trip the lint.
	var b strings.Builder
	for _, line := range strings.Split(sql, "\n") {
		if i := strings.Index(line, "--"); i >= 0 {
			line = line[:i]
		}
		b.WriteString(line)
		b.WriteByte('\n')
	}
	var out []string
	for _, d := range destructive {
		if d.re.MatchString(b.String()) {
			out = append(out, d.name)
		}
	}
	return out
}

var nameRe = regexp.MustCompile(`^V(\d+)__[a-z0-9_]+\.sql$`)

// LintDir lints every V*.sql in dir and checks the naming and numbering. It returns problems and the highest version.
func LintDir(dir string) (problems []string, highest int, err error) {
	files, err := filepath.Glob(filepath.Join(dir, "*.sql"))
	if err != nil {
		return nil, 0, err
	}
	sort.Strings(files)
	seen := map[int]string{}
	for _, f := range files {
		base := filepath.Base(f)
		m := nameRe.FindStringSubmatch(base)
		if m == nil {
			problems = append(problems, fmt.Sprintf("%s: name must be V<number>__<lower_snake_description>.sql", base))
			continue
		}
		v, _ := strconv.Atoi(m[1])
		if prev, dup := seen[v]; dup {
			problems = append(problems, fmt.Sprintf("%s: duplicate version %d (also %s)", base, v, prev))
		}
		seen[v] = base
		if v > highest {
			highest = v
		}
		b, err := os.ReadFile(f)
		if err != nil {
			return nil, 0, err
		}
		for _, p := range Lint(string(b)) {
			problems = append(problems, fmt.Sprintf("%s: %s without the %q marker", base, p, ContractMarker))
		}
	}
	return problems, highest, nil
}
