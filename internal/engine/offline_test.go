package engine_test

import (
	"context"
	"errors"
	"fmt"
	"sync/atomic"
	"testing"
	"time"

	"ulan/internal/enginetest"
	"ulan/internal/vpn"
)

// With Wi-Fi off, reconnects cannot reach the server; that must not use up
// the two reconnects meant for a changed password, nor count as one.
func TestUnreachableKeepsRetrying(t *testing.T) {
	var log syncBuffer
	var runs atomic.Int32
	tun := enginetest.Tunnel{F: func(ctx context.Context, p vpn.Profile, h vpn.Host) error {
		switch runs.Add(1) {
		case 1:
			h.SetState(vpn.On, "")
			return errors.New("dropped")
		case 2, 3, 4, 5:
			return fmt.Errorf("%w: getaddrinfo failed", vpn.ErrUnreachable)
		default:
			h.SetState(vpn.On, "")
			<-ctx.Done()
			return nil
		}
	}}
	e := enginetest.New(t, &log, tun, enginetest.Service{})
	if err := e.Connect(context.Background(), "t", nopClient()); err != nil {
		t.Fatal(err)
	}
	deadline := time.Now().Add(3 * time.Second)
	for runs.Load() < 6 && time.Now().Before(deadline) {
		time.Sleep(5 * time.Millisecond)
	}
	if runs.Load() < 6 || !e.Running("t") {
		t.Fatalf("gave up after %d runs:\n%s", runs.Load(), log.String())
	}
	_ = e.Disconnect(context.Background(), "t")
}

func TestUnreachableGivesUpAfterLimit(t *testing.T) {
	var log syncBuffer
	var runs atomic.Int32
	tun := enginetest.Tunnel{F: func(ctx context.Context, p vpn.Profile, h vpn.Host) error {
		if runs.Add(1) == 1 {
			h.SetState(vpn.On, "")
			return errors.New("dropped")
		}
		return fmt.Errorf("%w: getaddrinfo failed", vpn.ErrUnreachable)
	}}
	e := enginetest.New(t, &log, tun, enginetest.Service{})
	e.Offline = 300 * time.Millisecond
	start := time.Now()
	if err := e.Connect(context.Background(), "t", nopClient()); err != nil {
		t.Fatal(err)
	}
	deadline := time.Now().Add(3 * time.Second)
	for e.Running("t") && time.Now().Before(deadline) {
		time.Sleep(5 * time.Millisecond)
	}
	if e.Running("t") {
		t.Fatalf("still retrying after %d runs", runs.Load())
	}
	// One offline window, then the two ordinary reconnects: not three windows.
	if took := time.Since(start); took > 500*time.Millisecond {
		t.Fatalf("gave up after %v", took)
	}
}
