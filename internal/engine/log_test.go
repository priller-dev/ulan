package engine_test

import (
	"bytes"
	"context"
	"errors"
	"strings"
	"sync"
	"testing"
	"time"

	"ulan/internal/engine"
	"ulan/internal/enginetest"
	"ulan/internal/logx"
	"ulan/internal/vpn"
)

// syncBuffer is a bytes.Buffer safe for the engine's goroutines.
type syncBuffer struct {
	mu sync.Mutex
	b  bytes.Buffer
}

func (s *syncBuffer) Write(p []byte) (int, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.b.Write(p)
}

func (s *syncBuffer) String() string {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.b.String()
}

func nopClient() engine.Client {
	return engine.Client{
		Notify: func(engine.Status) {},
		Ask:    func(context.Context, vpn.Question) (string, error) { return "", errors.New("no") },
	}
}

func TestStateChangesAreLogged(t *testing.T) {
	var log syncBuffer
	attempts := 0
	tun := enginetest.Tunnel{F: func(ctx context.Context, p vpn.Profile, h vpn.Host) error {
		attempts++
		if attempts > 1 {
			return vpn.ErrAuth // ends the session
		}
		h.SetState(vpn.On, "")
		return errors.New("dropped")
	}}
	e := enginetest.New(t, &log, tun, enginetest.Service{})
	if err := e.Connect(context.Background(), "t", nopClient()); err != nil {
		t.Fatal(err)
	}
	deadline := time.Now().Add(2 * time.Second)
	for !strings.Contains(log.String(), `"msg":"reconnect"`) && time.Now().Before(deadline) {
		time.Sleep(10 * time.Millisecond)
	}
	for e.Running("t") && time.Now().Before(deadline) { // let it finish before its files go
		time.Sleep(5 * time.Millisecond)
	}
	out := log.String()
	if !strings.Contains(out, `"msg":"state"`) || !strings.Contains(out, `"state":"on"`) || !strings.Contains(out, `"vpn":"t"`) {
		t.Fatalf("no state line:\n%s", out)
	}
	if !strings.Contains(out, `"msg":"reconnect"`) || !strings.Contains(out, "dropped") {
		t.Fatalf("no reconnect line:\n%s", out)
	}
}

func TestServiceErrorIsAnomaly(t *testing.T) {
	var log syncBuffer
	e := enginetest.New(t, &log, enginetest.Tunnel{}, enginetest.Service{UpErr: errors.New("boom")})
	if err := e.Connect(context.Background(), "s", nopClient()); err == nil {
		t.Fatal("want an error")
	}
	out := log.String()
	if !strings.Contains(out, `"msg":"anomaly"`) || !strings.Contains(out, `"check":"service_error"`) || !strings.Contains(out, "boom") {
		t.Fatalf("no anomaly:\n%s", out)
	}
}

// recordingService remembers the context its State was called with.
type recordingService struct {
	enginetest.Service
	mu   sync.Mutex
	ctxs []context.Context
}

func (r *recordingService) State(ctx context.Context, p vpn.Profile) (vpn.Info, error) {
	r.mu.Lock()
	r.ctxs = append(r.ctxs, ctx)
	r.mu.Unlock()
	return vpn.Info{State: vpn.Off}, nil
}

func TestStatusPollingIsQuiet(t *testing.T) {
	var log syncBuffer
	svc := &recordingService{}
	e := enginetest.New(t, &log, enginetest.Tunnel{}, enginetest.Service{})
	e.Services["svc"] = svc
	if _, err := e.Status(context.Background()); err != nil {
		t.Fatal(err)
	}
	svc.mu.Lock()
	defer svc.mu.Unlock()
	if len(svc.ctxs) == 0 {
		t.Fatal("State not called")
	}
	for _, ctx := range svc.ctxs {
		if !logx.IsQuiet(ctx) || logx.VPN(ctx) != "s" {
			t.Fatalf("State got quiet=%v vpn=%q", logx.IsQuiet(ctx), logx.VPN(ctx))
		}
	}
}
