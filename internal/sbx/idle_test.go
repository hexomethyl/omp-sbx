package sbx

import (
	"sync/atomic"
	"testing"
	"time"
)

// The idle watcher must read the timestamp activityWriter updates: frames
// arriving faster than the timeout keep a session alive, silence ends it.
func TestWatchIdle(t *testing.T) {
	t.Run("activity keeps the session", func(t *testing.T) {
		t.Parallel()
		rs := &runState{idleSecs: 1}
		var expired atomic.Int32
		stop := make(chan struct{})
		done := rs.watchIdle(stop, func() { expired.Add(1) })
		w := activityWriter{&rs.modelSeen}
		// A frame every 50 ms for 2.5 timeouts, spanning two checks.
		for end := time.Now().Add(2500 * time.Millisecond); time.Now().Before(end); time.Sleep(50 * time.Millisecond) {
			if _, err := w.Write([]byte{0}); err != nil {
				t.Fatal(err)
			}
		}
		close(stop)
		select {
		case <-done:
		case <-time.After(5 * time.Second):
			t.Fatal("watcher did not stop after stop closed")
		}
		if expired.Load() != 0 || rs.idleExpired.Load() {
			t.Error("watcher ended a session with model traffic")
		}
	})
	t.Run("silence ends the session", func(t *testing.T) {
		t.Parallel()
		rs := &runState{idleSecs: 1}
		var expired atomic.Int32
		stop := make(chan struct{})
		defer close(stop)
		done := rs.watchIdle(stop, func() { expired.Add(1) })
		select {
		case <-done:
		case <-time.After(5 * time.Second):
			t.Fatal("watcher did not end a silent session")
		}
		if expired.Load() != 1 || !rs.idleExpired.Load() {
			t.Errorf("expire called %d times, idleExpired %v; want 1 and true", expired.Load(), rs.idleExpired.Load())
		}
	})
}
