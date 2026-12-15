package events

import (
	"context"
	"errors"
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

func TestDeliversAndNeverBlocks(t *testing.T) {
	var got atomic.Int64
	r := New(4, func(context.Context, string, map[string]any, time.Time) error { got.Add(1); return nil }, nil, nil)
	for i := 0; i < 4; i++ {
		r.Emit("x", nil)
	}
	r.Close()
	if got.Load() != 4 {
		t.Fatalf("delivered %d", got.Load())
	}
}

func TestFullQueueDropsAndCounts(t *testing.T) {
	block := make(chan struct{})
	var drops atomic.Int64
	r := New(2, func(context.Context, string, map[string]any, time.Time) error { <-block; return nil }, func() { drops.Add(1) }, nil)
	done := make(chan struct{})
	go func() {
		for i := 0; i < 100; i++ {
			r.Emit("x", nil) // must never block even though the writer is stuck
		}
		close(done)
	}()
	select {
	case <-done:
	case <-time.After(2 * time.Second):
		t.Fatal("Emit blocked")
	}
	if drops.Load() < 90 {
		t.Fatalf("drops=%d", drops.Load())
	}
	close(block)
	r.Close()
}

func TestWriteFailureCountsAsDropAndEmitAfterCloseIsSafe(t *testing.T) {
	var drops atomic.Int64
	r := New(4, func(context.Context, string, map[string]any, time.Time) error { return errors.New("db down") }, func() { drops.Add(1) }, nil)
	r.Emit("x", nil)
	r.Close()
	if drops.Load() != 1 {
		t.Fatalf("drops=%d", drops.Load())
	}
	var wg sync.WaitGroup
	for i := 0; i < 10; i++ {
		wg.Add(1)
		go func() { defer wg.Done(); r.Emit("late", nil) }()
	}
	wg.Wait()
	r.Close() // idempotent
	var nilRec *Recorder
	nilRec.Emit("x", nil) // a nil recorder is a no-op
	nilRec.Close()
}
