package ipc

import (
	"bytes"
	"context"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"

	"ulan/internal/engine"
	"ulan/internal/enginetest"
	"ulan/internal/outlog"
	"ulan/internal/vpn"
)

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

func TestIPCRequestLoggedWithoutSecrets(t *testing.T) {
	var log syncBuffer
	tun := enginetest.Tunnel{F: func(ctx context.Context, p vpn.Profile, h vpn.Host) error {
		if _, err := h.Ask(ctx, vpn.Question{Kind: vpn.Password, Prompt: "Password"}); err != nil {
			return err
		}
		h.SetState(vpn.On, "")
		<-ctx.Done()
		return nil
	}}
	e := enginetest.New(t, &log, tun, enginetest.Service{})
	defer e.Shutdown()
	sock := filepath.Join(t.TempDir(), "s")
	l, err := Listen(sock, os.Getuid())
	if err != nil {
		t.Fatal(err)
	}
	defer l.Close()
	go Serve(l, e)

	_, err = Call(sock, Request{Cmd: "connect", Name: "t"}, func(engine.Status) {},
		func(vpn.Question) (string, error) { return "s3cret", nil })
	if err != nil {
		t.Fatal(err)
	}
	out := log.String()
	if strings.Contains(out, "s3cret") {
		t.Fatalf("answer logged:\n%s", out)
	}
	var lines []map[string]any
	for _, l := range strings.Split(strings.TrimSpace(out), "\n") {
		var m map[string]any
		if err := json.Unmarshal([]byte(l), &m); err != nil {
			t.Fatalf("not JSON: %s", l)
		}
		lines = append(lines, m)
	}
	find := func(msg, key, val string) map[string]any {
		for _, m := range lines {
			if m["msg"] == msg && (key == "" || m[key] == val) {
				return m
			}
		}
		t.Fatalf("no %s line with %s=%s:\n%s", msg, key, val, out)
		return nil
	}
	id, _ := find("request", "cmd", "connect")["req"].(string)
	if len(id) != 8 {
		t.Fatalf("bad request id %q", id)
	}
	if find("request_done", "req", id) == nil || find("state", "state", "on")["req"] != id {
		t.Fatalf("lines not tied to request %s:\n%s", id, out)
	}
}

func TestOutputCommand(t *testing.T) {
	var log syncBuffer
	e := enginetest.New(t, &log, enginetest.Tunnel{}, enginetest.Service{})
	e.Output = outlog.New(t.TempDir())
	for _, x := range []string{"one", "two"} {
		if err := e.Output.Append("t", "program", "info", x); err != nil {
			t.Fatal(err)
		}
	}
	sock := filepath.Join(t.TempDir(), "s")
	l, err := Listen(sock, os.Getuid())
	if err != nil {
		t.Fatal(err)
	}
	defer l.Close()
	go Serve(l, e)

	r, err := Call(sock, Request{Cmd: "output", Name: "t"}, nil, nil)
	if err != nil {
		t.Fatal(err)
	}
	if len(r.Lines) != 2 || r.Lines[1].Text != "two" {
		t.Fatalf("got %+v", r.Lines)
	}
	after := r.Lines[0].Seq
	r, err = Call(sock, Request{Cmd: "output", Name: "t", After: &after}, nil, nil)
	if err != nil {
		t.Fatal(err)
	}
	if len(r.Lines) != 1 || r.Lines[0].Text != "two" {
		t.Fatalf("after %d got %+v", after, r.Lines)
	}
	if strings.Contains(log.String(), `"cmd":"output"`) {
		t.Errorf("output requests are logged:\n%s", log.String())
	}
}

func TestDoctorCommand(t *testing.T) {
	var log syncBuffer
	e := enginetest.New(t, &log, enginetest.Tunnel{ToolName: "openconnect", ToolPath: "/x/oc"}, enginetest.Service{})
	sock := filepath.Join(t.TempDir(), "s")
	l, err := Listen(sock, os.Getuid())
	if err != nil {
		t.Fatal(err)
	}
	defer l.Close()
	go Serve(l, e)
	r, err := Call(sock, Request{Cmd: "doctor"}, nil, nil)
	if err != nil {
		t.Fatal(err)
	}
	if r.Version != Version || len(r.Checks) != 1 || r.Checks[0].Status != "ok" {
		t.Fatalf("got version %q, checks %+v", r.Version, r.Checks)
	}
}
