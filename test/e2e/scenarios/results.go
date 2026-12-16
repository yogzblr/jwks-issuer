package scenarios

import (
	"fmt"
	"sort"
	"strings"
	"sync"
)

// Result is one row of the results table.
type Result struct {
	ID, Result string
	Measures   []string
	Notes      []string
}

// Results collects the rows of a run.
type Results struct {
	mu   sync.Mutex
	rows map[string]*Result
}

// Row returns the row of a scenario, creating it.
func (r *Results) Row(id string) *Result {
	r.mu.Lock()
	defer r.mu.Unlock()
	if r.rows == nil {
		r.rows = map[string]*Result{}
	}
	if r.rows[id] == nil {
		r.rows[id] = &Result{ID: id}
	}
	return r.rows[id]
}

// Measure adds a measured number to the row.
func (x *Result) Measure(format string, a ...any) {
	x.Measures = append(x.Measures, fmt.Sprintf(format, a...))
}

// Note adds a remark to the row.
func (x *Result) Note(format string, a ...any) { x.Notes = append(x.Notes, fmt.Sprintf(format, a...)) }

// Markdown renders the table ordered by scenario id.
func (r *Results) Markdown() string {
	r.mu.Lock()
	defer r.mu.Unlock()
	ids := make([]string, 0, len(r.rows))
	for id := range r.rows {
		ids = append(ids, id)
	}
	sort.Strings(ids)
	cell := func(s []string) string { return strings.ReplaceAll(strings.Join(s, "; "), "|", "\\|") }
	var b strings.Builder
	b.WriteString("| Scenario | Result | Measured | Notes |\n|---|---|---|---|\n")
	for _, id := range ids {
		x := r.rows[id]
		fmt.Fprintf(&b, "| %s | %s | %s | %s |\n", x.ID, x.Result, cell(x.Measures), cell(x.Notes))
	}
	return b.String()
}
