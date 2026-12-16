package scenarios

import (
	"context"
	"fmt"
	"sort"
	"strings"
	"sync"
	"time"
)

// Sample is the outcome of one request of a steady load.
type Sample struct {
	Start, End time.Time
	Status     int    // 0: no HTTP response
	Class      string // "ok", "upstream_unreachable", "no_upstream", "status_NNN" or "transport"
}

// OK reports a 2xx answer.
func (s Sample) OK() bool { return s.Status >= 200 && s.Status < 300 }

// Classify names a response without keeping its body.
func Classify(status int, body string) string {
	switch {
	case status >= 200 && status < 300:
		return "ok"
	case status == 0:
		return "transport"
	case status == 502 && strings.Contains(body, `"upstream unreachable"`):
		return "upstream_unreachable"
	case status == 502 && strings.Contains(body, `"no available upstreams"`):
		return "no_upstream"
	}
	return fmt.Sprintf("status_%d", status)
}

// Load is a running steady-rate request generator. It never retries: every request is one sample.
type Load struct {
	mu      sync.Mutex
	samples []Sample
	started time.Time
	stopped time.Time
	cancel  context.CancelFunc
	done    chan struct{}
}

// StartLoad fires do every interval until Stop. A slow request does not delay the next one.
func StartLoad(interval time.Duration, do func(ctx context.Context) (status int, body string)) *Load {
	ctx, cancel := context.WithCancel(context.Background())
	l := &Load{cancel: cancel, done: make(chan struct{}), started: time.Now()}
	go func() {
		defer close(l.done)
		var wg sync.WaitGroup
		tick := time.NewTicker(interval)
		defer tick.Stop()
		for {
			select {
			case <-ctx.Done():
				wg.Wait()
				return
			case <-tick.C:
				wg.Add(1)
				go func() {
					defer wg.Done()
					s := Sample{Start: time.Now()}
					status, body := do(context.WithoutCancel(ctx))
					s.End, s.Status, s.Class = time.Now(), status, Classify(status, body)
					l.mu.Lock()
					l.samples = append(l.samples, s)
					l.mu.Unlock()
				}()
			}
		}
	}()
	return l
}

// Stop ends the load, waits for requests in flight and returns the statistics.
func (l *Load) Stop() Stats {
	l.cancel()
	<-l.done
	l.mu.Lock()
	defer l.mu.Unlock()
	if l.stopped.IsZero() {
		l.stopped = time.Now()
	}
	return Summarize(l.started, l.stopped, l.samples)
}

// Samples returns a copy of the samples so far, ordered by start time.
func (l *Load) Samples() []Sample {
	l.mu.Lock()
	defer l.mu.Unlock()
	out := append([]Sample(nil), l.samples...)
	sort.Slice(out, func(i, j int) bool { return out[i].Start.Before(out[j].Start) })
	return out
}

// Stats summarises a load.
type Stats struct {
	Requests   int
	Failures   []Sample // ordered by start time
	Started    time.Time
	LongestGap time.Duration // longest time without a successful answer, including the start and the end of the run
	Duration   time.Duration
}

// Summarize computes the statistics of samples taken between start and end.
func Summarize(start, end time.Time, samples []Sample) Stats {
	st := Stats{Requests: len(samples), Started: start, Duration: end.Sub(start)}
	var oks []time.Time
	for _, s := range samples {
		if s.OK() {
			oks = append(oks, s.End)
		} else {
			st.Failures = append(st.Failures, s)
		}
	}
	sort.Slice(st.Failures, func(i, j int) bool { return st.Failures[i].Start.Before(st.Failures[j].Start) })
	sort.Slice(oks, func(i, j int) bool { return oks[i].Before(oks[j]) })
	prev := start
	for _, t := range append(oks, end) {
		if g := t.Sub(prev); g > st.LongestGap {
			st.LongestGap = g
		}
		prev = t
	}
	return st
}

// FailureSummary lists the failures as offsets and classes (never bodies).
func (s Stats) FailureSummary() string {
	if len(s.Failures) == 0 {
		return "none"
	}
	var b []string
	for i, f := range s.Failures {
		if i == 10 {
			b = append(b, fmt.Sprintf("... %d more", len(s.Failures)-10))
			break
		}
		b = append(b, fmt.Sprintf("+%.1fs %s", f.Start.Sub(s.Started).Seconds(), f.Class))
	}
	return strings.Join(b, ", ")
}

// HandoffBounds are the explicit limits for continuity across token renewals (K-5).
type HandoffBounds struct {
	MaxGap      time.Duration
	PerRenewal  int           // failed requests allowed per renewal
	MinDistance time.Duration // two failures closer than this belong to the same renewal
}

// Check returns every bound that the statistics break.
func (s Stats) Check(renewals int, b HandoffBounds) []string {
	var v []string
	if s.LongestGap > b.MaxGap {
		v = append(v, fmt.Sprintf("longest gap %s exceeds %s", s.LongestGap.Round(time.Millisecond), b.MaxGap))
	}
	if len(s.Failures) > b.PerRenewal*renewals {
		v = append(v, fmt.Sprintf("%d failed requests for %d renewals (at most %d per renewal)", len(s.Failures), renewals, b.PerRenewal))
	}
	for i, f := range s.Failures {
		if f.Class != "upstream_unreachable" {
			v = append(v, fmt.Sprintf("failure at +%.1fs is %q, only 502 upstream unreachable is accepted", f.Start.Sub(s.Started).Seconds(), f.Class))
		}
		if i >= b.PerRenewal && f.Start.Sub(s.Failures[i-b.PerRenewal].Start) < b.MinDistance {
			v = append(v, fmt.Sprintf("more than %d failure(s) within %s at +%.1fs", b.PerRenewal, b.MinDistance, f.Start.Sub(s.Started).Seconds()))
		}
	}
	return v
}
