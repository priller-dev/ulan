package main

import (
	"bytes"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"sync"
	"testing"

	"ulan/internal/ipc"
	"ulan/internal/vpn"
)

var (
	buildOnce sync.Once
	binDir    string
	buildErr  error
)

func TestMain(m *testing.M) {
	code := m.Run()
	if binDir != "" {
		os.RemoveAll(binDir)
	}
	os.Exit(code)
}

// cliBin builds the command once per test run.
func cliBin(t *testing.T) string {
	t.Helper()
	buildOnce.Do(func() {
		if binDir, buildErr = os.MkdirTemp("/tmp", "clibin"); buildErr != nil {
			return
		}
		if out, err := exec.Command("go", "build", "-race", "-o", filepath.Join(binDir, "app"), ".").CombinedOutput(); err != nil {
			buildErr = fmt.Errorf("%v %s", err, out)
			return
		}
		// The opener every run gets unless a test sets its own: it records
		// the link and acts as an installed app, so nothing reaches the
		// real app or Keychain.
		opener := "#!/bin/sh\necho \"$1\" >> \"" + filepath.Join(binDir, "default-links") + "\"\n"
		buildErr = os.WriteFile(filepath.Join(binDir, "open"), []byte(opener), 0o755)
	})
	if buildErr != nil {
		t.Fatal(buildErr)
	}
	return filepath.Join(binDir, "app")
}

// testEngine is a dry-run engine in its own process, with a fake openconnect
// that accepts the password "right".
type testEngine struct {
	bin, sock, dir string
	cmd            *exec.Cmd
	logs           *buffer
}

func startEngine(t *testing.T) *testEngine {
	t.Helper()
	dir, err := os.MkdirTemp("/tmp", "e2e") // socket paths must be short
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { os.RemoveAll(dir) })
	fake := filepath.Join(dir, "fake")
	if err := os.WriteFile(fake, []byte(fakeOpenconnect), 0o755); err != nil {
		t.Fatal(err)
	}
	e := &testEngine{bin: cliBin(t), sock: filepath.Join(dir, "s"), dir: dir, logs: &buffer{}}
	t.Setenv("HOME", dir)
	t.Setenv("ULAN_SOCKET", e.sock)
	e.cmd = exec.Command(e.bin, "daemon", "-dry-run", "-openconnect", fake)
	e.cmd.Stdout, e.cmd.Stderr = e.logs, e.logs
	if err := e.cmd.Start(); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		if e.cmd.ProcessState == nil {
			e.cmd.Process.Kill()
			e.cmd.Wait()
		}
		if t.Failed() {
			t.Log(e.logs.String())
		}
	})
	eventually(t, "engine", func() bool { return strings.Contains(e.logs.String(), `"msg":"engine_ready"`) })
	return e
}

// save adds a profile through the engine.
func (e *testEngine) save(t *testing.T, p vpn.Profile) {
	t.Helper()
	if _, err := ipc.Call(e.sock, ipc.Request{Cmd: "save", Profile: &p}, nil, nil); err != nil {
		t.Fatal(err)
	}
}

// profile reads a saved profile, or fails the test.
func (e *testEngine) profile(t *testing.T, name string) (vpn.Profile, bool) {
	t.Helper()
	r, err := ipc.Call(e.sock, ipc.Request{Cmd: "profiles"}, nil, nil)
	if err != nil {
		t.Fatal(err)
	}
	for _, p := range r.Profiles {
		if p.Name == name {
			return p, true
		}
	}
	return vpn.Profile{}, false
}

// runCLI runs the command with no terminal on stdin, plus env.
func runCLI(t *testing.T, env []string, args ...string) (stdout, stderr string, code int) {
	t.Helper()
	var o, e bytes.Buffer
	c := exec.Command(cliBin(t), args...)
	safe := []string{"ULAN_OPEN=" + filepath.Join(binDir, "open"), "ULAN_TERMINAL=0"}
	c.Env = append(append(os.Environ(), safe...), env...) // later entries win
	c.Stdout, c.Stderr = &o, &e
	err := c.Run()
	var x *exec.ExitError
	switch {
	case errors.As(err, &x):
		code = x.ExitCode()
	case err != nil:
		t.Fatal(err)
	}
	return o.String(), e.String(), code
}

// No test may reach the real app (and through it the Keychain): runCLI
// gives every run a recording opener unless the test sets its own.
func TestTestsNeverOpenRealLinks(t *testing.T) {
	e := startEngine(t)
	e.save(t, work)
	runCLI(t, nil, "forget", "work")
	b, _ := os.ReadFile(filepath.Join(binDir, "default-links"))
	if !strings.Contains(string(b), "://forget/work") {
		t.Fatalf("the link did not go to the test opener: %q", b)
	}
}
