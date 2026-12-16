package scenarios

import (
	"context"
	"testing"
	"time"
)

func TestClassify(t *testing.T) {
	for _, c := range []struct {
		status int
		body   string
		want   string
	}{
		{200, "x", "ok"}, {0, "", "transport"}, {502, `{"error":"upstream unreachable"}`, "upstream_unreachable"},
		{502, `{"error":"no available upstreams"}`, "no_upstream"}, {502, "<html>", "status_502"}, {403, "", "status_403"},
	} {
		if got := Classify(c.status, c.body); got != c.want {
			t.Errorf("Classify(%d,%q) = %q, want %q", c.status, c.body, got, c.want)
		}
	}
}

func TestSummarizeAndBounds(t *testing.T) {
	t0 := time.Unix(1000, 0)
	at := func(ms int, status int, class string) Sample {
		s := t0.Add(time.Duration(ms) * time.Millisecond)
		return Sample{Start: s, End: s, Status: status, Class: class}
	}
	st := Summarize(t0, t0.Add(10*time.Second), []Sample{
		at(100, 200, "ok"), at(200, 502, "upstream_unreachable"), at(3200, 200, "ok"), at(9900, 200, "ok"),
	})
	if st.Requests != 4 || len(st.Failures) != 1 || st.LongestGap != 6700*time.Millisecond {
		t.Fatalf("stats %+v", st)
	}
	b := HandoffBounds{MaxGap: 7 * time.Second, PerRenewal: 1, MinDistance: time.Second}
	if v := st.Check(1, b); len(v) != 0 {
		t.Fatalf("violations %v", v)
	}
	if v := st.Check(0, b); len(v) != 1 {
		t.Fatalf("want the count bound, got %v", v)
	}
	bad := Summarize(t0, t0.Add(time.Second), []Sample{at(1, 502, "upstream_unreachable"), at(2, 502, "no_upstream")})
	if v := bad.Check(5, b); len(v) != 2 { // wrong class, and two failures close together
		t.Fatalf("violations %v", v)
	}
}

func TestStartLoad(t *testing.T) {
	l := StartLoad(5*time.Millisecond, func(context.Context) (int, string) { return 200, "" })
	time.Sleep(60 * time.Millisecond)
	st := l.Stop()
	if st.Requests < 3 || len(st.Failures) != 0 {
		t.Fatalf("stats %+v", st)
	}
}
