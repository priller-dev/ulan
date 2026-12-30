package engine_test

import (
	"context"
	"net/netip"
	"strings"
	"testing"
	"time"

	"ulan/internal/engine"
	"ulan/internal/enginetest"
	"ulan/internal/outlog"
	"ulan/internal/vpn"
)

// outputEngine runs tunnel f as profile "t" and keeps output in a temp dir.
func outputEngine(t *testing.T, f func(context.Context, vpn.Profile, vpn.Host) error) *engine.Engine {
	t.Helper()
	var log syncBuffer
	e := enginetest.New(t, &log, enginetest.Tunnel{F: f}, enginetest.Service{})
	e.Output = outlog.New(t.TempDir())
	return e
}

// onThenWait turns on after calling before, then waits for the end.
func onThenWait(before func(vpn.Host)) func(context.Context, vpn.Profile, vpn.Host) error {
	return func(ctx context.Context, _ vpn.Profile, h vpn.Host) error {
		before(h)
		h.SetState(vpn.On, "")
		<-ctx.Done()
		return ctx.Err()
	}
}

func texts(t *testing.T, e *engine.Engine, name string) []outlog.Line {
	t.Helper()
	ls, err := e.Lines(name, -1)
	if err != nil {
		t.Fatal(err)
	}
	return ls
}

func has(ls []outlog.Line, kind, sub string) bool {
	for _, l := range ls {
		if l.Kind == kind && strings.Contains(l.Text, sub) {
			return true
		}
	}
	return false
}

func connectAndStop(t *testing.T, e *engine.Engine, name string) {
	t.Helper()
	if err := e.Connect(context.Background(), name, nopClient()); err != nil {
		t.Fatal(err)
	}
	if err := e.Disconnect(context.Background(), name); err != nil {
		t.Fatal(err)
	}
}

func TestProgramOutputIsKept(t *testing.T) {
	e := outputEngine(t, onThenWait(func(h vpn.Host) { h.Log("hello %s", "there") }))
	connectAndStop(t, e, "t")
	ls := texts(t, e, "t")
	if !has(ls, "program", "hello there") {
		t.Errorf("no program line: %+v", ls)
	}
	if !has(ls, "engine", "state on") {
		t.Errorf("no state line: %+v", ls)
	}
}

func TestApplyWritesRoutesLine(t *testing.T) {
	e := outputEngine(t, onThenWait(func(h vpn.Host) {
		h.Hook(func(map[string]string) error { return nil })
		_, err := h.Apply(vpn.Settings{
			Interface: "utun9", Address: netip.MustParseAddr("10.9.0.2"),
			Include: []netip.Prefix{netip.MustParsePrefix("10.0.0.0/8")},
			DNS:     []netip.Addr{netip.MustParseAddr("10.0.0.3")},
		})
		if err != nil {
			t.Error(err)
		}
	}))
	connectAndStop(t, e, "t")
	ls := texts(t, e, "t")
	if !has(ls, "engine", "10.0.0.0/8 via utun9") || !has(ls, "engine", "DNS 10.0.0.3") {
		t.Errorf("no routes line: %+v", ls)
	}
}

func TestServiceStateIsKept(t *testing.T) {
	e := outputEngine(t, nil)
	if err := e.Connect(context.Background(), "s", nopClient()); err != nil {
		t.Fatal(err)
	}
	if ls := texts(t, e, "s"); !has(ls, "engine", "state on") {
		t.Errorf("got %+v", ls)
	}
}

func TestRenameMovesOutput(t *testing.T) {
	e := outputEngine(t, onThenWait(func(h vpn.Host) { h.Log("hi") }))
	connectAndStop(t, e, "t")
	if err := e.SaveProfile(vpn.Profile{Name: "t2", Type: "tun"}, "t"); err != nil {
		t.Fatal(err)
	}
	if len(texts(t, e, "t2")) == 0 || len(texts(t, e, "t")) != 0 {
		t.Errorf("t2 %+v, t %+v", texts(t, e, "t2"), texts(t, e, "t"))
	}
}

func TestDeleteRemovesOutput(t *testing.T) {
	e := outputEngine(t, onThenWait(func(h vpn.Host) { h.Log("hi") }))
	connectAndStop(t, e, "t")
	if err := e.DeleteProfile("t"); err != nil {
		t.Fatal(err)
	}
	if ls := texts(t, e, "t"); len(ls) != 0 {
		t.Errorf("got %+v", ls)
	}
}

// Only the named fields of an event are copied, so secrets in other fields
// (such as a hook's environment) never reach the file.
func TestSecretsAreNotKept(t *testing.T) {
	tokens := make(chan string, 1)
	e := outputEngine(t, onThenWait(func(h vpn.Host) {
		tokens <- h.Hook(func(map[string]string) error { return nil })
	}))
	if err := e.Connect(context.Background(), "t", nopClient()); err != nil {
		t.Fatal(err)
	}
	select {
	case tok := <-tokens:
		if err := e.Hook(tok, map[string]string{"reason": "connect", "password": "hunter2"}); err != nil {
			t.Fatal(err)
		}
	case <-time.After(time.Second):
		t.Fatal("no hook")
	}
	_ = e.Disconnect(context.Background(), "t")
	ls := texts(t, e, "t")
	if !has(ls, "engine", "hook connect") {
		t.Errorf("no hook line: %+v", ls)
	}
	for _, l := range ls {
		if strings.Contains(l.Text, "hunter2") {
			t.Errorf("secret kept: %+v", l)
		}
	}
}
