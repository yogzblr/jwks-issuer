package edge

import (
	"sync"
	"time"
)

// limiter throttles FAILURES only. It never gates a request before it is evaluated: a request that succeeds is
// never affected by what other requests from the same source did. Once a key has accumulated max failures inside
// the window, further failing requests are answered 429 (with Retry-After) instead of 401 or 403.
// State is in memory per replica (documented): replicas do not share counters.
type limiter struct {
	mu     sync.Mutex
	max    int
	window time.Duration
	now    func() time.Time
	m      map[string]*bucket
	last   time.Time
}

type bucket struct {
	count int
	start time.Time
}

const maxLimiterKeys = 100000

func newLimiter(max int, window time.Duration, now func() time.Time) *limiter {
	return &limiter{max: max, window: window, now: now, m: map[string]*bucket{}}
}

// failure records one failure for every key and returns whether any key is now over the limit and the
// time until its window ends.
func (l *limiter) failure(keys ...string) (limited bool, retry time.Duration) {
	if l == nil || l.max <= 0 {
		return false, 0
	}
	l.mu.Lock()
	defer l.mu.Unlock()
	now := l.now()
	l.sweep(now)
	for _, k := range keys {
		if k == "" {
			continue
		}
		b := l.m[k]
		if b == nil || now.Sub(b.start) >= l.window {
			b = &bucket{start: now}
			l.m[k] = b
		}
		b.count++
		if b.count > l.max {
			limited = true
			if r := l.window - now.Sub(b.start); r > retry {
				retry = r
			}
		}
	}
	return limited, retry
}

// sweep drops expired buckets at most once per window, and resets the table if it grows without bound.
func (l *limiter) sweep(now time.Time) {
	if now.Sub(l.last) < l.window && len(l.m) < maxLimiterKeys {
		return
	}
	l.last = now
	for k, b := range l.m {
		if now.Sub(b.start) >= l.window {
			delete(l.m, k)
		}
	}
	if len(l.m) >= maxLimiterKeys {
		l.m = map[string]*bucket{}
	}
}
