package engine

import (
	"context"
	"testing"
	"time"
)

// The self-checks keep only recent reconnects; the daily count must not lose
// the older ones.
func TestReconnectsTodaySurviveSelfCheck(t *testing.T) {
	e := &Engine{ConfigPath: t.TempDir() + "/profiles.json"}
	now := time.Now()
	midnight := time.Date(now.Year(), now.Month(), now.Day(), 0, 0, 0, 0, now.Location())
	if now.Sub(midnight) < stormWindow+time.Minute {
		t.Skip("too close to midnight to have a reconnect older than the self-check window")
	}
	at := now.Add(-30 * time.Minute)
	if at.Before(midnight) {
		at = midnight.Add(time.Second)
	}
	e.noteReconnect("t", at)
	e.noteReconnect("t", midnight.Add(-time.Hour)) // yesterday
	e.Check(context.Background())
	e.mu.Lock()
	n := e.reconnectsToday("t", now)
	e.mu.Unlock()
	if n != 1 {
		t.Fatalf("reconnects today = %d, want 1", n)
	}
}
