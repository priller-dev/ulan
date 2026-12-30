package engine_test

import (
	"context"
	"errors"
	"net/netip"
	"slices"
	"strings"
	"testing"
	"time"

	"ulan/internal/engine"
	"ulan/internal/enginetest"
	"ulan/internal/ifstat"
	"ulan/internal/vpn"
)

func statusOf(t *testing.T, e *engine.Engine, name string) engine.Status {
	t.Helper()
	r, err := e.Status(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	for _, s := range r.Statuses {
		if s.Name == name {
			return s
		}
	}
	t.Fatalf("no status for %q", name)
	return engine.Status{}
}

func TestStatusShowsTunnelFacts(t *testing.T) {
	e := outputEngine(t, onThenWait(func(h vpn.Host) {
		h.Hook(func(map[string]string) error { return nil })
		if _, err := h.Apply(vpn.Settings{
			Interface: "utun9", Address: netip.MustParseAddr("10.9.0.2"), MTU: 1400,
			Server:  netip.MustParseAddr("203.0.113.5"),
			Include: []netip.Prefix{netip.MustParsePrefix("10.0.0.0/8")},
			Exclude: []netip.Prefix{netip.MustParsePrefix("10.0.5.0/24")},
			DNS:     []netip.Addr{netip.MustParseAddr("10.0.0.3")},
			Domains: []string{"corp.example"},
		}); err != nil {
			t.Error(err)
		}
		h.Log("Data Channel: cipher 'AES-256-GCM', peer-id: 3")
	}))
	e.Counters = func() (map[string]ifstat.Counters, error) {
		return map[string]ifstat.Counters{"utun9": {Rx: 100, Tx: 50}}, nil
	}
	if err := e.Connect(context.Background(), "t", nopClient()); err != nil {
		t.Fatal(err)
	}
	defer e.Disconnect(context.Background(), "t")
	s := statusOf(t, e, "t")
	if s.ServerAddr != "203.0.113.5" || s.MTU != 1400 || s.Cipher != "AES-256-GCM" {
		t.Errorf("server %q mtu %d cipher %q", s.ServerAddr, s.MTU, s.Cipher)
	}
	if !slices.Equal(s.DNS, []string{"10.0.0.3"}) || !slices.Equal(s.Domains, []string{"corp.example"}) {
		t.Errorf("dns %v domains %v", s.DNS, s.Domains)
	}
	if !slices.Equal(s.KeptOutside, []string{"203.0.113.5/32", "10.0.5.0/24"}) {
		t.Errorf("kept outside %v", s.KeptOutside)
	}
	if s.RxBytes != 100 || s.TxBytes != 50 {
		t.Errorf("rx %d tx %d", s.RxBytes, s.TxBytes)
	}
	if s.Since == nil || time.Since(*s.Since) > time.Minute {
		t.Errorf("since %v", s.Since)
	}
}

func TestStatusCountsReconnectsToday(t *testing.T) {
	runs := 0
	e := outputEngine(t, func(ctx context.Context, _ vpn.Profile, h vpn.Host) error {
		runs++
		h.SetState(vpn.On, "")
		if runs == 1 {
			return errors.New("dropped")
		}
		<-ctx.Done()
		return ctx.Err()
	})
	if err := e.Connect(context.Background(), "t", nopClient()); err != nil {
		t.Fatal(err)
	}
	defer e.Disconnect(context.Background(), "t")
	deadline := time.Now().Add(2 * time.Second)
	for statusOf(t, e, "t").Reconnects != 1 && time.Now().Before(deadline) {
		time.Sleep(10 * time.Millisecond)
	}
	if n := statusOf(t, e, "t").Reconnects; n != 1 {
		t.Errorf("reconnects = %d", n)
	}
}

func TestServiceStatusHasNoTunnelFacts(t *testing.T) {
	var log syncBuffer
	e := enginetest.New(t, &log, enginetest.Tunnel{}, enginetest.Service{})
	e.Counters = func() (map[string]ifstat.Counters, error) { return nil, nil }
	s := statusOf(t, e, "s")
	if s.State != vpn.On || s.Cipher != "" || s.Since != nil || s.ServerAddr != "" {
		t.Errorf("got %+v", s)
	}
}

func TestStatusSurvivesCounterError(t *testing.T) {
	e := outputEngine(t, onThenWait(func(h vpn.Host) {
		h.Hook(func(map[string]string) error { return nil })
		_, _ = h.Apply(vpn.Settings{Interface: "utun9", Address: netip.MustParseAddr("10.9.0.2")})
	}))
	e.Counters = func() (map[string]ifstat.Counters, error) { return nil, errors.New("no netstat") }
	if err := e.Connect(context.Background(), "t", nopClient()); err != nil {
		t.Fatal(err)
	}
	defer e.Disconnect(context.Background(), "t")
	if s := statusOf(t, e, "t"); s.State != vpn.On || s.RxBytes != 0 {
		t.Errorf("got %+v", s)
	}
}

// counterEngine is a connected tunnel "t" on utun9 whose traffic counters
// come from read; the log goes to log.
func counterEngine(t *testing.T, log *syncBuffer, read func() (map[string]ifstat.Counters, error)) *engine.Engine {
	t.Helper()
	e := enginetest.New(t, log, enginetest.Tunnel{F: onThenWait(func(h vpn.Host) {
		h.Hook(func(map[string]string) error { return nil })
		_, _ = h.Apply(vpn.Settings{Interface: "utun9", Address: netip.MustParseAddr("10.9.0.2")})
	})}, enginetest.Service{})
	e.Counters = read
	if err := e.Connect(context.Background(), "t", nopClient()); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = e.Disconnect(context.Background(), "t") })
	return e
}

// Two windows and the command line all ask for status; netstat runs at most
// about once a second for all of them.
func TestTrafficCountersAreCached(t *testing.T) {
	var log syncBuffer
	calls := 0
	e := counterEngine(t, &log, func() (map[string]ifstat.Counters, error) {
		calls++
		return map[string]ifstat.Counters{"utun9": {Rx: uint64(calls)}}, nil
	})
	statusOf(t, e, "t")
	statusOf(t, e, "t")
	if calls != 1 {
		t.Errorf("netstat ran %d times for two quick reports", calls)
	}
}

// An error that comes back after the counters worked again is logged again.
func TestTrafficErrorLoggedAgainAfterRecovery(t *testing.T) {
	var log syncBuffer
	fail := true
	e := counterEngine(t, &log, func() (map[string]ifstat.Counters, error) {
		if fail {
			return nil, errors.New("netstat broke")
		}
		return map[string]ifstat.Counters{}, nil
	})
	e.CountersMaxAge = -1 // no caching, to see every call
	statusOf(t, e, "t")
	fail = false
	statusOf(t, e, "t")
	fail = true
	statusOf(t, e, "t")
	if n := strings.Count(log.String(), "netstat broke"); n != 2 {
		t.Errorf("error logged %d times, want 2", n)
	}
}

// Each connect gets a higher attempt number, kept with a failure, so a
// watcher can tell a new result from the last one.
func TestAttemptGoesUpEachConnect(t *testing.T) {
	var log syncBuffer
	e := enginetest.New(t, &log, enginetest.Tunnel{F: func(context.Context, vpn.Profile, vpn.Host) error {
		return errors.New("nope")
	}}, enginetest.Service{})
	for want := 1; want <= 2; want++ {
		if err := e.Connect(context.Background(), "t", nopClient()); err == nil {
			t.Fatal("connect should fail")
		}
		s := statusOf(t, e, "t")
		if s.State != vpn.Failed || s.Attempt != want {
			t.Fatalf("after connect %d: state %s, attempt %d", want, s.State, s.Attempt)
		}
	}
}

func TestAttemptShownWhileOn(t *testing.T) {
	var log syncBuffer
	e := counterEngine(t, &log, func() (map[string]ifstat.Counters, error) { return nil, nil })
	if s := statusOf(t, e, "t"); s.State != vpn.On || s.Attempt != 1 {
		t.Fatalf("state %s, attempt %d", s.State, s.Attempt)
	}
}

// A tunnel that was stopped still shows its last attempt, so a watcher sees
// that the attempt it waited for has ended.
func TestAttemptKeptWhenOff(t *testing.T) {
	var log syncBuffer
	e := counterEngine(t, &log, func() (map[string]ifstat.Counters, error) { return nil, nil })
	if err := e.Disconnect(context.Background(), "t"); err != nil {
		t.Fatal(err)
	}
	if s := statusOf(t, e, "t"); s.State != vpn.Off || s.Attempt != 1 {
		t.Fatalf("state %s, attempt %d", s.State, s.Attempt)
	}
}
