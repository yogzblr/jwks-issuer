package tunnel

import (
	"io"
	"net"
	"net/http"
	"testing"
	"time"
)

// K-5 regression guards (no real Piko): how the old session is treated at and after a handoff.

// slowRequest starts a request on l that the handler holds until release is closed.
func slowRequest(t *testing.T, l *fakeListener) (done chan struct{}) {
	t.Helper()
	c1, c2 := net.Pipe()
	l.conns <- c1
	done = make(chan struct{})
	go func() {
		defer close(done)
		defer c2.Close()
		_, _ = io.WriteString(c2, "GET /slow HTTP/1.1\r\nHost: x\r\nConnection: close\r\n\r\n")
		resp, err := http.ReadResponse(bufioReader(c2), nil)
		if err == nil {
			_, _ = io.Copy(io.Discard, resp.Body)
		}
	}()
	return done
}

func holdingHandler(release chan struct{}) func(*Config) {
	return func(c *Config) {
		c.DrainTimeout = 10 * time.Second
		c.Handler = http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			if r.URL.Path == "/slow" {
				<-release
			}
			_, _ = io.WriteString(w, "ok")
		})
	}
}

// A retired session is never GoAway'd by us at its token's deadline: Piko still routes to it until
// it ends it itself at exp, and a GoAway turns the next routed request into a 502. (Before the fix
// the expiry timer of every session called Close() at the deadline, retired or not.)
func TestRetiredSessionNotGoAwayedAtDeadline(t *testing.T) {
	release := make(chan struct{})
	r := newRig(t, 300*time.Millisecond, holdingHandler(release))
	waitFor(t, "first", time.Second, func() bool { return r.dial.count() >= 1 && r.mgr.State() == Ready })
	old := r.dial.at(0)
	done := slowRequest(t, old) // keeps the old session busy
	waitFor(t, "second listener", 2*time.Second, func() bool { return r.dial.count() >= 2 })
	// Wait well past the old token's deadline (300 ms after its mint).
	time.Sleep(500 * time.Millisecond)
	if old.goAway.Load() {
		t.Fatal("a retired session was GoAway'd at its token's deadline")
	}
	if old.isShut() {
		t.Fatal("a busy retired session was closed")
	}
	close(release)
	<-done
	waitFor(t, "closed once idle", 3*time.Second, func() bool { return old.isShut() })
}

// The idle old session is not closed while Piko's round robin would route the next request to it
// (the most recent stream went to the other session and traffic is flowing). It stays serving, and
// is closed right after it has served the stream that moved the pointer past it.
func TestRetiredSessionClosedOnlyWhenRoundRobinPastIt(t *testing.T) {
	release := make(chan struct{})
	close(release)
	r := newRig(t, 2*time.Second, holdingHandler(release))
	waitFor(t, "first", time.Second, func() bool { return r.dial.count() >= 1 && r.mgr.State() == Ready })
	old := r.dial.at(0)
	waitFor(t, "second listener", 5*time.Second, func() bool { return r.dial.count() >= 2 })
	cur := r.dial.at(1)
	// Traffic keeps arriving on the new session only: the next one would go to the old one.
	stop := time.After(900 * time.Millisecond) // longer than quietAfterReady
	for loop := true; loop; {
		select {
		case <-stop:
			loop = false
		default:
			<-slowRequestFast(t, cur)
			time.Sleep(30 * time.Millisecond)
			if old.isShut() {
				t.Fatal("the idle old session was closed while the round robin pointed at it")
			}
		}
	}
	// A stream served by the old session moves the pointer past it; it is closed right after.
	<-slowRequestFast(t, old)
	waitFor(t, "closed after serving a stream", time.Second, func() bool { return old.isShut() })
	if old.goAway.Load() {
		t.Fatal("GoAway at handoff")
	}
}

// slowRequestFast sends a request the handler answers at once.
func slowRequestFast(t *testing.T, l *fakeListener) chan struct{} {
	t.Helper()
	c1, c2 := net.Pipe()
	l.conns <- c1
	done := make(chan struct{})
	go func() {
		defer close(done)
		defer c2.Close()
		_, _ = io.WriteString(c2, "GET /fast HTTP/1.1\r\nHost: x\r\nConnection: close\r\n\r\n")
		if resp, err := http.ReadResponse(bufioReader(c2), nil); err == nil {
			_, _ = io.Copy(io.Discard, resp.Body)
		}
	}()
	return done
}

// Graceful stop still closes every session, including a retired one that is busy.
func TestStopClosesRetiredSessions(t *testing.T) {
	release := make(chan struct{})
	r := newRig(t, 300*time.Millisecond, holdingHandler(release))
	waitFor(t, "first", time.Second, func() bool { return r.dial.count() >= 1 && r.mgr.State() == Ready })
	old := r.dial.at(0)
	done := slowRequest(t, old)
	waitFor(t, "second listener", 2*time.Second, func() bool { return r.dial.count() >= 2 })
	r.cancel()
	time.Sleep(50 * time.Millisecond)
	close(release) // let the request finish so the drain completes
	<-done
	select {
	case <-r.done:
	case <-time.After(5 * time.Second):
		t.Fatal("Run did not return")
	}
	for i := 0; i < r.dial.count(); i++ {
		if !r.dial.at(i).isShut() {
			t.Fatalf("listener %d was not closed on stop", i)
		}
	}
}
