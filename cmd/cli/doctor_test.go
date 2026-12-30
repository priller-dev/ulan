package main

import (
	"bufio"
	"encoding/json"
	"flag"
	"net"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"testing"

	"ulan/internal/engine"
	"ulan/internal/ipc"
	"ulan/internal/vpn"
)

func TestDoctorJSON(t *testing.T) {
	startEngine(t)
	out, errOut, _ := runCLI(t, nil, "doctor", "-json")
	var r struct{ Checks []engine.Check }
	if err := json.Unmarshal([]byte(out), &r); err != nil || len(r.Checks) == 0 {
		t.Fatalf("%q %q", out, errOut)
	}
	if c := r.Checks[0]; c.Name != "engine" || c.Status != "ok" || c.Detail != ipc.Version {
		t.Errorf("engine check: %+v", c)
	}
	found := false
	for _, c := range r.Checks {
		found = found || (c.Name == "openconnect" && c.Status == "ok")
	}
	if !found {
		t.Errorf("no ok openconnect check: %+v", r.Checks)
	}
}

func TestDoctorEngineDown(t *testing.T) {
	out, errOut, code := runCLI(t, []string{"ULAN_SOCKET=/tmp/nothing-here.sock"}, "doctor")
	if code != 1 || !strings.Contains(out+errOut, "ulan"+" install") {
		t.Fatalf("exit %d: %q %q", code, out, errOut)
	}
}

func TestAgentGuideMentionsEveryType(t *testing.T) {
	out, _, code := runCLI(t, nil, "agent-guide")
	for _, want := range []string{"-type forti", "-type globalprotect", "-type openvpn", "-type tailscale", "-type netbird", "-json", "doctor"} {
		if !strings.Contains(out, want) {
			t.Errorf("guide lacks %q", want)
		}
	}
	if code != 0 || strings.Contains(out, "{Name}") || strings.Contains(out, "{slug}") {
		t.Errorf("exit %d or placeholders left", code)
	}
}

// Every flag the guide shows must exist, so an agent never runs a bad one.
func TestAgentGuideFlagsExist(t *testing.T) {
	ok := map[string]bool{"json": true, "vpn": true, "n": true, "name": true, "anomalies": true, "split=false": true, "h": true}
	fs := flag.NewFlagSet("x", flag.ContinueOnError)
	profileFlags(fs, &vpn.Profile{})
	fs.VisitAll(func(f *flag.Flag) { ok[f.Name] = true })
	for _, m := range regexp.MustCompile(`(?:^|[\s(\x60])-([a-z][a-z=-]*)`).FindAllStringSubmatch(guide, -1) {
		if !ok[m[1]] {
			t.Errorf("the guide uses -%s, which is not a flag", m[1])
		}
	}
}

// An engine from before doctor existed answers "unknown command": it is
// running but too old, not down.
func TestDoctorOldEngine(t *testing.T) {
	dir, err := os.MkdirTemp("/tmp", "old")
	if err != nil {
		t.Fatal(err)
	}
	defer os.RemoveAll(dir)
	sock := filepath.Join(dir, "s")
	l, err := net.Listen("unix", sock)
	if err != nil {
		t.Fatal(err)
	}
	defer l.Close()
	go func() {
		for {
			c, err := l.Accept()
			if err != nil {
				return
			}
			bufio.NewReader(c).ReadString('\n')
			c.Write([]byte(`{"error":"unknown command \"doctor\"","done":true}` + "\n"))
			c.Close()
		}
	}()
	out, _, code := runCLI(t, []string{"ULAN_SOCKET=" + sock}, "doctor")
	if code != 1 || strings.Contains(out, "not running") || !strings.Contains(out, "older") {
		t.Fatalf("exit %d: %q", code, out)
	}
}

// With the engine down, -json has the usual shape: a failed engine check.
func TestDoctorEngineDownJSON(t *testing.T) {
	out, _, code := runCLI(t, []string{"ULAN_SOCKET=/tmp/nothing-here.sock"}, "doctor", "-json")
	var r struct{ Checks []engine.Check }
	if code != 1 || json.Unmarshal([]byte(out), &r) != nil || len(r.Checks) != 1 ||
		r.Checks[0].Name != "engine" || r.Checks[0].Status != "failed" || !strings.Contains(r.Checks[0].Fix, "install") {
		t.Fatalf("exit %d: %q", code, out)
	}
}

// fakeEngine answers every request with reply, like an engine would.
func fakeEngine(t *testing.T, reply string) string {
	t.Helper()
	dir, err := os.MkdirTemp("/tmp", "fake")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { os.RemoveAll(dir) })
	sock := filepath.Join(dir, "s")
	l, err := net.Listen("unix", sock)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { l.Close() })
	go func() {
		for {
			c, err := l.Accept()
			if err != nil {
				return
			}
			bufio.NewReader(c).ReadString('\n')
			c.Write([]byte(reply + "\n"))
			c.Close()
		}
	}()
	return sock
}

func TestDoctorLoginLine(t *testing.T) {
	sock := fakeEngine(t, `{"version":"`+ipc.Version+`","checks":[{"name":"tailscale","status":"login","fix":"open Tailscale and log in","needed_by":["tailnet"]}],"done":true}`)
	out, _, code := runCLI(t, []string{"ULAN_SOCKET=" + sock}, "doctor")
	if code != 1 || !strings.Contains(out, "not logged in") || !strings.Contains(out, "open Tailscale") {
		t.Fatalf("exit %d: %q", code, out)
	}
}

func TestDoctorLoginUnusedIsFine(t *testing.T) {
	sock := fakeEngine(t, `{"version":"`+ipc.Version+`","checks":[{"name":"tailscale","status":"login","fix":"open Tailscale and log in"}],"done":true}`)
	if out, _, code := runCLI(t, []string{"ULAN_SOCKET=" + sock}, "doctor"); code != 0 {
		t.Fatalf("exit %d: %q", code, out)
	}
}
