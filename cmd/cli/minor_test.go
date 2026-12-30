package main

import (
	"encoding/json"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"ulan/internal/engine"
	"ulan/internal/ipc"
	"ulan/internal/vpn"
)

// A leading -json is refused, in JSON, so stdout stays parseable.
func TestLeadingJSONRefusedAsJSON(t *testing.T) {
	out, _, code := runCLI(t, nil, "-json", "status")
	var r struct{ Error string }
	if code != 1 || json.Unmarshal([]byte(out), &r) != nil || !strings.Contains(r.Error, "after the command") {
		t.Fatalf("exit %d: %q", code, out)
	}
}

func TestStatusRefusesExtraArgs(t *testing.T) {
	startEngine(t)
	if _, errOut, code := runCLI(t, nil, "status", "-jsn"); code != 1 || !strings.Contains(errOut, "usage") {
		t.Fatalf("exit %d: %q", code, errOut)
	}
}

// Commands that change things answer -json with ok and the message.
func TestChangesAnswerJSON(t *testing.T) {
	e := startEngine(t)
	e.save(t, work)
	out, _, code := runCLI(t, nil, "edit", "work", "-server", "x.example.com", "-json")
	var r struct {
		OK      bool
		Message string
	}
	if code != 0 || json.Unmarshal([]byte(out), &r) != nil || !r.OK || !strings.Contains(r.Message, "work") {
		t.Fatalf("exit %d: %q", code, out)
	}
}

func TestSecretWithNewlineRefused(t *testing.T) {
	securityBin = "/nonexistent/security" // never the real Keychain
	if err := keychainWrite("work", vpn.Password, "a\nb"); err == nil {
		t.Fatal("a newline would end the security command early")
	}
}

// An engine that restarts while the command waits is named as the reason.
func TestHandoffEngineRestarted(t *testing.T) {
	e := startEngine(t)
	e.save(t, work)
	r := runHandoff(t, e, nil, func() {
		go ipc.Call(e.sock, ipc.Request{Cmd: "connect", Name: "work"}, func(engine.Status) {},
			func(vpn.Question) (string, error) { select {} })
		time.Sleep(1500 * time.Millisecond)
		e.cmd.Process.Kill()
		e.cmd.Wait()
		again := exec.Command(e.bin, "daemon", "-dry-run", "-openconnect", filepath.Join(e.dir, "fake"))
		again.Stdout, again.Stderr = e.logs, e.logs
		if err := again.Start(); err != nil {
			t.Error(err)
			return
		}
		t.Cleanup(func() { again.Process.Kill(); again.Wait() })
		eventually(t, "restart", func() bool { return strings.Count(e.logs.String(), `"msg":"engine_ready"`) == 2 })
		e.save(t, work) // a dry-run engine keeps no profiles; a real one does
	})
	if r.code != 1 || !strings.Contains(r.errOut, "restarted") {
		t.Fatalf("%+v", r)
	}
}
