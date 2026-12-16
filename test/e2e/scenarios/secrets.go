package scenarios

import (
	"fmt"
	"regexp"
	"strings"
	"sync"
)

// Secrets remembers every secret value the run saw and finds them, and anything shaped like one, in text.
type Secrets struct {
	mu     sync.Mutex
	values map[string]string // value -> kind
}

// Add records a secret value. Short or empty values are ignored: they would match anything.
func (s *Secrets) Add(kind, value string) {
	if len(value) < 8 {
		return
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.values == nil {
		s.values = map[string]string{}
	}
	s.values[value] = kind
}

// Count returns the number of known values per kind.
func (s *Secrets) Count() map[string]int {
	s.mu.Lock()
	defer s.mu.Unlock()
	m := map[string]int{}
	for _, k := range s.values {
		m[k]++
	}
	return m
}

var secretPatterns = []struct {
	kind string
	re   *regexp.Regexp
}{
	{"enrollment key", regexp.MustCompile(`pke_[A-Za-z0-9_-]{20,}`)},
	{"credential", regexp.MustCompile(`pkc_[A-Za-z0-9_-]{20,}`)},
	{"JWT", regexp.MustCompile(`eyJ[A-Za-z0-9_-]+\.eyJ[A-Za-z0-9_-]+\.[A-Za-z0-9_-]+`)},
	{"private key", regexp.MustCompile(`-----BEGIN [A-Z ]*PRIVATE KEY-----`)},
}

// Finding says where something was found. It never carries the match.
type Finding struct {
	Source string
	Line   int
	Kind   string
}

func (f Finding) String() string { return fmt.Sprintf("%s line %d: %s", f.Source, f.Line, f.Kind) }

// Scan reports every line of text that holds a known value or matches a secret pattern.
func (s *Secrets) Scan(source, text string) []Finding {
	s.mu.Lock()
	defer s.mu.Unlock()
	var out []Finding
	for i, line := range strings.Split(text, "\n") {
		seen := map[string]bool{}
		for v, kind := range s.values {
			if strings.Contains(line, v) && !seen[kind] {
				seen[kind] = true
				out = append(out, Finding{source, i + 1, "known " + kind})
			}
		}
		for _, p := range secretPatterns {
			if p.re.MatchString(line) && !seen[p.kind] {
				out = append(out, Finding{source, i + 1, p.kind + " pattern"})
			}
		}
	}
	return out
}
