// Package events records asynchronous, at-most-once events. Emit never blocks and never fails the caller:
// a full queue or a failed insert drops the event and counts it.
package events

import (
	"context"
	"sync"
	"time"
)

// Writer stores one event.
type Writer func(ctx context.Context, typ string, payload map[string]any, at time.Time) error

type event struct {
	typ     string
	payload map[string]any
	at      time.Time
}

// Recorder is an in-memory bounded queue drained by one goroutine.
type Recorder struct {
	ch     chan event
	write  Writer
	onDrop func()
	now    func() time.Time
	done   chan struct{}
	mu     sync.RWMutex // Emit holds the read lock while sending; Close takes the write lock
	closed bool
}

// New starts a recorder with the given queue size. onDrop (may be nil) is called for every dropped event.
func New(size int, write Writer, onDrop func(), now func() time.Time) *Recorder {
	if now == nil {
		now = time.Now
	}
	r := &Recorder{ch: make(chan event, size), write: write, onDrop: onDrop, now: now, done: make(chan struct{})}
	go r.loop()
	return r
}

func (r *Recorder) drop() {
	if r.onDrop != nil {
		r.onDrop()
	}
}

// Emit queues an event. The payload must not hold secrets.
func (r *Recorder) Emit(typ string, payload map[string]any) {
	if r == nil {
		return
	}
	r.mu.RLock()
	defer r.mu.RUnlock()
	if r.closed {
		r.drop()
		return
	}
	select {
	case r.ch <- event{typ, payload, r.now()}:
	default:
		r.drop()
	}
}

func (r *Recorder) loop() {
	defer close(r.done)
	for e := range r.ch {
		ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
		if err := r.write(ctx, e.typ, e.payload, e.at); err != nil {
			r.drop()
		}
		cancel()
	}
}

// Close stops accepting events and waits (bounded) for the queue to drain.
func (r *Recorder) Close() {
	if r == nil {
		return
	}
	r.mu.Lock()
	if !r.closed {
		r.closed = true
		close(r.ch)
	}
	r.mu.Unlock()
	select {
	case <-r.done:
	case <-time.After(3 * time.Second):
	}
}
