//go:build stress

package tunnel

// Handoff stress harness (K-5). Not part of `make test`: run it with
//
//	GOMAXPROCS=2 PIKO_BIN=... go test -race -tags stress -count=1 -run TestRealPikoHandoffStress -v ./internal/tunnel
//
// It uses a 3 s token lifetime (the minimum that leaves a usable lifetime after the 1 s skew guard and the second-resolution expires_at), renewal fraction 0.5, 8 clients
// sending as fast as they can and a CPU load, for PIKO_STRESS_DURATION (default 60 s). On every
// failed request it prints the facts needed to tell the hypotheses apart.

import (
	"fmt"
	"io"
	"net"
	"net/http"
	"os"
	"sort"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/andydunstall/piko/client"
)

type lnEvent struct {
	at   time.Time
	gen  int
	kind string // ready, accept, goaway (Close), shutdown
}

type stressLog struct {
	mu sync.Mutex
	ev []lnEvent
}

func (l *stressLog) add(e lnEvent) { l.mu.Lock(); l.ev = append(l.ev, e); l.mu.Unlock() }

type wrapLn struct {
	client.Listener
	gen int
	log *stressLog
}

func (w *wrapLn) Accept() (net.Conn, error) {
	c, err := w.Listener.Accept()
	if err == nil {
		w.log.add(lnEvent{time.Now(), w.gen, "accept"})
	}
	return c, err
}
func (w *wrapLn) Close() error {
	w.log.add(lnEvent{time.Now(), w.gen, "goaway"})
	return w.Listener.Close()
}
func (w *wrapLn) Shutdown() error {
	w.log.add(lnEvent{time.Now(), w.gen, "shutdown"})
	return w.Listener.Shutdown()
}

func TestRealPikoHandoffStress(t *testing.T) {
	dur := 60 * time.Second
	if v := os.Getenv("PIKO_STRESS_DURATION"); v != "" {
		if d, err := time.ParseDuration(v); err == nil {
			dur = d
		}
	}
	slog := &stressLog{}
	var genN atomic.Int32
	seen := sync.Map{} // request ids that reached the backend
	r := startReal(t, realOpts{
		lifetime: 3 * time.Second, refresh: 0.5,
		backendFn: func(w http.ResponseWriter, req *http.Request) {
			seen.Store(req.URL.Query().Get("id"), true)
			time.Sleep(5 * time.Millisecond)
			_, _ = io.WriteString(w, "echo:"+req.URL.Path)
		},
		wrap: func(ln client.Listener) client.Listener {
			g := int(genN.Add(1))
			slog.add(lnEvent{time.Now(), g, "ready"})
			return &wrapLn{Listener: ln, gen: g, log: slog}
		},
	})
	r.waitServing(t)

	stopLoad := make(chan struct{})
	for i := 0; i < 2; i++ {
		go func() {
			x := 1.0
			for {
				select {
				case <-stopLoad:
					return
				default:
					for j := 0; j < 1e5; j++ {
						x = x*1.0000001 + 1
					}
				}
			}
		}()
	}
	defer close(stopLoad)

	type fail struct {
		start time.Time
		at    time.Time
		id    int64
		code  int
		body  string
		err   error
	}
	var mu sync.Mutex
	var fails []fail
	var total atomic.Int64
	var idc atomic.Int64
	end := time.Now().Add(dur)
	var wg sync.WaitGroup
	c := &http.Client{Timeout: 5 * time.Second, Transport: &http.Transport{MaxIdleConnsPerHost: 8}}
	for w := 0; w < 8; w++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for time.Now().Before(end) {
				id := idc.Add(1)
				req, _ := http.NewRequest("GET", fmt.Sprintf("%s/s?id=%d", r.piko.ProxyURL(), id), nil)
				req.Header.Set("x-piko-endpoint", "orders-api")
				t0 := time.Now()
				resp, err := c.Do(req)
				total.Add(1)
				f := fail{start: t0, at: time.Now(), id: id}
				if err != nil {
					f.err = err
				} else {
					b, _ := io.ReadAll(resp.Body)
					resp.Body.Close()
					f.code, f.body = resp.StatusCode, string(b)
					if resp.StatusCode == 200 {
						continue
					}
				}
				mu.Lock()
				fails = append(fails, f)
				mu.Unlock()
			}
		}()
	}
	wg.Wait()

	r.dmu.Lock()
	renewals := len(r.dialed) - 1
	r.dmu.Unlock()
	slog.mu.Lock()
	ev := append([]lnEvent(nil), slog.ev...)
	slog.mu.Unlock()
	sort.Slice(ev, func(i, j int) bool { return ev[i].at.Before(ev[j].at) })

	t.Logf("STRESS requests=%d failed=%d renewals=%d failures_per_renewal=%.3f", total.Load(), len(fails), renewals, float64(len(fails))/float64(max(renewals, 1)))
	for _, f := range fails {
		_, reached := seen.Load(fmt.Sprint(f.id))
		var lastDrop, lastReady *lnEvent
		alive := map[int]bool{}
		var lastAcceptGens []string
		for i := range ev {
			e := &ev[i]
			if e.at.After(f.at) {
				break
			}
			switch e.kind {
			case "ready":
				lastReady = e
				alive[e.gen] = true
			case "goaway", "shutdown":
				lastDrop = e
				if e.kind == "shutdown" {
					delete(alive, e.gen)
				}
			case "accept":
				lastAcceptGens = append(lastAcceptGens, fmt.Sprint(e.gen))
			}
		}
		if len(lastAcceptGens) > 3 {
			lastAcceptGens = lastAcceptGens[len(lastAcceptGens)-3:]
		}
		var gens []string
		for g := range alive {
			gens = append(gens, fmt.Sprint(g))
		}
		sort.Strings(gens)
		ds, rs := "none", "none"
		if lastDrop != nil {
			ds = fmt.Sprintf("%s(gen %d) %s ago (request started %s after it, took %s)", lastDrop.kind, lastDrop.gen, f.at.Sub(lastDrop.at).Round(time.Microsecond),
				f.start.Sub(lastDrop.at).Round(time.Microsecond), f.at.Sub(f.start).Round(time.Microsecond))
		}
		if lastReady != nil {
			rs = fmt.Sprintf("gen %d %s ago", lastReady.gen, f.at.Sub(lastReady.at).Round(time.Microsecond))
		}
		t.Logf("FAIL id=%d code=%d err=%v body=%q reached_backend=%v gens_alive=[%s] last_drop=%s last_ready=%s last_accepts_gens=%s",
			f.id, f.code, f.err, strings.TrimSpace(f.body), reached, strings.Join(gens, ","), ds, rs, strings.Join(lastAcceptGens, ","))
	}
	if renewals < 30 {
		t.Errorf("only %d renewals", renewals)
	}
	if len(fails) > 0 {
		t.Errorf("%d of %d requests failed", len(fails), total.Load())
	}
}
