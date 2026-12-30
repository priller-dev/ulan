package main

import (
	"encoding/json"
	"errors"
	"strings"
	"testing"
	"time"

	"ulan/internal/engine"
	"ulan/internal/ipc"
	"ulan/internal/vpn"
)

type result struct {
	out, errOut string
	code        int
}

// runHandoff runs the command for work with no terminal and a fake app; once the link
// arrives, app plays the app's part. It returns what the command printed.
func runHandoff(t *testing.T, e *testEngine, env []string, app func(), args ...string) result {
	t.Helper()
	env = append(fakeApp(t, e.dir, 0), env...)
	done := make(chan result, 1)
	go func() {
		o, er, c := runCLI(t, env, append([]string{"work"}, args...)...)
		done <- result{o, er, c}
	}()
	if app != nil {
		eventually(t, "link", func() bool { return strings.Contains(links(t, e.dir), "://connect/work") })
		app()
	}
	select {
	case r := <-done:
		return r
	case <-time.After(60 * time.Second):
		t.Fatal("the command did not finish")
		return result{}
	}
}

// answer connects work through the engine as the app would, answering pw.
func answer(e *testEngine, pw string) func() {
	return func() {
		ipc.Call(e.sock, ipc.Request{Cmd: "connect", Name: "work"}, func(engine.Status) {},
			func(vpn.Question) (string, error) { return pw, nil })
	}
}

func TestHandoffConnects(t *testing.T) {
	e := startEngine(t)
	e.save(t, work)
	r := runHandoff(t, e, nil, answer(e, "right"))
	if r.code != 0 || !strings.Contains(r.out, "work on") {
		t.Fatalf("%+v", r)
	}
}

func TestHandoffReportsFailure(t *testing.T) {
	e := startEngine(t)
	e.save(t, work)
	r := runHandoff(t, e, nil, answer(e, "wrong"))
	if r.code != 1 || !strings.Contains(r.errOut, "login refused") {
		t.Fatalf("%+v", r)
	}
}

func TestHandoffIgnoresOldFailure(t *testing.T) {
	e := startEngine(t)
	e.save(t, work)
	answer(e, "wrong")() // an old failure, still shown in the status
	r := runHandoff(t, e, nil, func() { time.Sleep(time.Second); answer(e, "right")() })
	if r.code != 0 {
		t.Fatalf("took the old failure: %+v", r)
	}
}

func TestHandoffWithoutApp(t *testing.T) {
	e := startEngine(t)
	e.save(t, work)
	o, er, code := runCLI(t, fakeApp(t, e.dir, 1), "work")
	if code != 1 || !strings.Contains(er, "open it") {
		t.Fatalf("exit %d: %q %q", code, o, er)
	}
}

func TestHandoffAppNeverStarts(t *testing.T) {
	e := startEngine(t)
	e.save(t, work)
	r := runHandoff(t, e, []string{"ULAN_START_WAIT=1s"}, nil)
	if r.code != 1 || !strings.Contains(r.errOut, "didn't start") {
		t.Fatalf("%+v", r)
	}
}

func TestHandoffCancelled(t *testing.T) {
	e := startEngine(t)
	e.save(t, work)
	start := time.Now()
	r := runHandoff(t, e, []string{"ULAN_ANSWER_WAIT=30s"}, func() {
		ipc.Call(e.sock, ipc.Request{Cmd: "connect", Name: "work"}, func(engine.Status) {},
			func(vpn.Question) (string, error) { return "", errors.New("cancelled") })
	})
	if r.code != 1 || !strings.Contains(r.errOut, "cancelled") || time.Since(start) > 20*time.Second {
		t.Fatalf("after %s: %+v", time.Since(start), r)
	}
}

func TestHandoffEngineStops(t *testing.T) {
	e := startEngine(t)
	e.save(t, work)
	hold := make(chan struct{})
	defer close(hold)
	r := runHandoff(t, e, nil, func() {
		go ipc.Call(e.sock, ipc.Request{Cmd: "connect", Name: "work"}, func(engine.Status) {},
			func(vpn.Question) (string, error) { <-hold; return "", errors.New("gone") })
		time.Sleep(time.Second)
		e.cmd.Process.Kill()
		e.cmd.Wait()
	})
	if r.code != 1 || !strings.Contains(r.errOut, "not running") {
		t.Fatalf("%+v", r)
	}
}

func TestHandoffJSONLines(t *testing.T) {
	e := startEngine(t)
	e.save(t, work)
	r := runHandoff(t, e, nil, answer(e, "right"), "-json")
	lines := strings.Split(strings.TrimSpace(r.out), "\n")
	var last engine.Status
	for _, l := range lines {
		if err := json.Unmarshal([]byte(l), &last); err != nil {
			t.Fatalf("line %q: %v", l, err)
		}
	}
	if r.code != 0 || last.State != vpn.On {
		t.Fatalf("%+v", r)
	}
}

// A VPN already connecting (here: waiting for its password) is watched,
// not connected again: the result is that attempt's.
func TestHandoffWatchesBusyVPN(t *testing.T) {
	e := startEngine(t)
	e.save(t, work)
	release := make(chan struct{})
	go ipc.Call(e.sock, ipc.Request{Cmd: "connect", Name: "work"}, func(engine.Status) {},
		func(vpn.Question) (string, error) { <-release; return "right", nil })
	eventually(t, "busy", func() bool {
		o, _, _ := runCLI(t, nil, "show", "work", "-json")
		return strings.Contains(o, `"state": "needs input"`)
	})
	done := make(chan result, 1)
	go func() {
		o, er, c := runCLI(t, fakeApp(t, e.dir, 0), "work")
		done <- result{o, er, c}
	}()
	time.Sleep(2 * time.Second)
	close(release)
	r := <-done
	if r.code != 0 || strings.Contains(links(t, e.dir), "connect/work") {
		t.Fatalf("%+v, links %q", r, links(t, e.dir))
	}
}

// With -json a failed connect still prints one JSON object per line,
// the error included.
func TestHandoffJSONFailureLines(t *testing.T) {
	e := startEngine(t)
	e.save(t, work)
	r := runHandoff(t, e, nil, answer(e, "wrong"), "-json")
	lines := strings.Split(strings.TrimSpace(r.out), "\n")
	for _, l := range lines {
		var v map[string]any
		if err := json.Unmarshal([]byte(l), &v); err != nil {
			t.Fatalf("line %q is not JSON: %v", l, err)
		}
	}
	if r.code != 1 || !strings.Contains(lines[len(lines)-1], `"error"`) {
		t.Fatalf("%+v", r)
	}
}
