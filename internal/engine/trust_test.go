package engine_test

import (
	"context"
	"errors"
	"strings"
	"sync/atomic"
	"testing"

	"ulan/internal/engine"
	"ulan/internal/enginetest"
	"ulan/internal/vpn"
)

const pin = "pin-sha256:AAAA="

var trustQ = vpn.Question{Kind: vpn.TrustServer, Prompt: "trust?", Fingerprint: pin}

// trustingClient answers the trust question with yes, and counts how often it was asked.
func trustingClient(asked *atomic.Int32) engine.Client {
	return engine.Client{
		Notify: func(engine.Status) {},
		Ask: func(_ context.Context, q vpn.Question) (string, error) {
			if q.Kind == vpn.TrustServer {
				asked.Add(1)
				return q.Fingerprint, nil
			}
			return "", errors.New("no")
		},
	}
}

func TestTrustIsSaved(t *testing.T) {
	var log syncBuffer
	tun := enginetest.Tunnel{F: func(ctx context.Context, p vpn.Profile, h vpn.Host) error {
		h.Hook(func(map[string]string) error { return nil })
		if a, err := h.Ask(ctx, trustQ); err != nil || a != pin {
			return errors.New("not trusted")
		}
		if err := h.TrustServer(pin); err != nil {
			return err
		}
		h.SetState(vpn.On, "")
		<-ctx.Done()
		return nil
	}}
	e := enginetest.New(t, &log, tun, enginetest.Service{})
	defer e.Shutdown()
	var asked atomic.Int32
	if err := e.Connect(context.Background(), "t", trustingClient(&asked)); err != nil {
		t.Fatal(err)
	}
	ps, _ := e.Profiles()
	for _, p := range ps {
		if p.Name == "t" && p.ServerCert != pin {
			t.Fatalf("not saved: %+v", p)
		}
	}
	if out := log.String(); !strings.Contains(out, `"msg":"trust_asked"`) || !strings.Contains(out, `"msg":"trust_saved"`) {
		t.Fatalf("not logged:\n%s", out)
	}
}

func TestTrustNotCached(t *testing.T) {
	var log syncBuffer
	tun := enginetest.Tunnel{F: func(ctx context.Context, p vpn.Profile, h vpn.Host) error {
		h.Ask(ctx, trustQ)
		h.Ask(ctx, trustQ)
		return vpn.ErrAuth
	}}
	e := enginetest.New(t, &log, tun, enginetest.Service{})
	var asked atomic.Int32
	_ = e.Connect(context.Background(), "t", trustingClient(&asked))
	if asked.Load() != 2 {
		t.Fatalf("asked %d times, want 2", asked.Load())
	}
}

func TestTrustWithoutClient(t *testing.T) {
	var log syncBuffer
	got := make(chan error, 1)
	tun := enginetest.Tunnel{F: func(ctx context.Context, p vpn.Profile, h vpn.Host) error {
		h.SetState(vpn.On, "") // connected: from here on nobody is there to ask
		_, err := h.Ask(ctx, trustQ)
		got <- err
		<-ctx.Done()
		return nil
	}}
	e := enginetest.New(t, &log, tun, enginetest.Service{})
	defer e.Shutdown()
	var asked atomic.Int32
	if err := e.Connect(context.Background(), "t", trustingClient(&asked)); err != nil {
		t.Fatal(err)
	}
	if err := <-got; !errors.Is(err, vpn.ErrAuth) || asked.Load() != 0 {
		t.Fatalf("err %v, asked %d", err, asked.Load())
	}
}
