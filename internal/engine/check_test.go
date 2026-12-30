package engine_test

import (
	"context"
	"errors"
	"net/netip"
	"strings"
	"testing"
	"time"

	"ulan/internal/enginetest"
	"ulan/internal/routes"
	"ulan/internal/vpn"
)

func countChecks(ps []string, check string) int {
	n := 0
	for _, p := range ps {
		if p == check {
			n++
		}
	}
	return n
}

func TestCheckSkipsYoungSessions(t *testing.T) {
	var log syncBuffer
	tun := enginetest.Tunnel{F: func(ctx context.Context, p vpn.Profile, h vpn.Host) error {
		s := vpn.Settings{Interface: "utun9", Address: netip.MustParseAddr("10.9.0.2"),
			Include: []netip.Prefix{netip.MustParsePrefix("10.9.0.0/16")}}
		h.Hook(func(map[string]string) error { return nil }) // as real tunnels do first
		if _, err := h.Apply(s); err != nil {
			return err
		}
		h.SetState(vpn.On, "")
		<-ctx.Done()
		return nil
	}}
	e := enginetest.New(t, &log, tun, enginetest.Service{})
	defer e.Shutdown()
	e.Routes = func() (routes.Snapshot, error) { return routes.Snapshot{}, nil } // everything is gone
	e.Settle = 100 * time.Millisecond
	if err := e.Connect(context.Background(), "t", nopClient()); err != nil {
		t.Fatal(err)
	}
	if got := e.Check(context.Background()); len(got) != 0 {
		t.Fatalf("judged a session that just connected: %v", got)
	}
	time.Sleep(150 * time.Millisecond)
	var names []string
	for _, p := range e.Check(context.Background()) {
		names = append(names, p.Check)
	}
	if countChecks(names, "route_missing") != 1 || countChecks(names, "no_interface") != 1 {
		t.Fatalf("checks: %v", names)
	}
	out := log.String()
	if !strings.Contains(out, `"msg":"anomaly"`) || !strings.Contains(out, `"check":"route_missing"`) {
		t.Fatalf("not logged:\n%s", out)
	}
	// The same problem is logged once, not every 30 seconds.
	before := strings.Count(out, `"check":"route_missing"`)
	e.Check(context.Background())
	if after := strings.Count(log.String(), `"check":"route_missing"`); after != before {
		t.Fatalf("logged again: %d → %d", before, after)
	}
}

func TestReconnectStorm(t *testing.T) {
	var log syncBuffer
	tun := enginetest.Tunnel{F: func(ctx context.Context, p vpn.Profile, h vpn.Host) error {
		h.SetState(vpn.On, "")
		return errors.New("dropped")
	}}
	e := enginetest.New(t, &log, tun, enginetest.Service{})
	e.Routes = func() (routes.Snapshot, error) { return routes.Snapshot{}, nil }
	for range 2 { // each connection reconnects twice, then gives up
		if err := e.Connect(context.Background(), "t", nopClient()); err != nil {
			t.Fatal(err)
		}
		deadline := time.Now().Add(2 * time.Second)
		for e.Running("t") && time.Now().Before(deadline) {
			time.Sleep(5 * time.Millisecond)
		}
	}
	var names []string
	for _, p := range e.Check(context.Background()) {
		names = append(names, p.Check)
	}
	if countChecks(names, "reconnect_storm") != 1 {
		t.Fatalf("checks: %v\n%s", names, log.String())
	}
}
