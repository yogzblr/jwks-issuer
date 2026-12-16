package scenarios

import (
	"strings"
	"testing"
)

func TestMarkdown(t *testing.T) {
	var r Results
	b := r.Row("E-02")
	b.Result = "PASS"
	b.Measure("requests=%d", 3)
	r.Row("E-01").Note("a|b")
	got := r.Markdown()
	if strings.Index(got, "E-01") > strings.Index(got, "E-02") || !strings.Contains(got, `a\|b`) || !strings.Contains(got, "requests=3") {
		t.Fatal(got)
	}
}
