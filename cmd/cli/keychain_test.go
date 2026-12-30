package main

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// fakeApp writes an opener that records each link in dir/links and exits
// with code: 0 for an installed app, 1 for none.
func fakeApp(t *testing.T, dir string, code int) []string {
	t.Helper()
	script := filepath.Join(dir, "open")
	body := "#!/bin/sh\necho \"$1\" >> \"" + filepath.Join(dir, "links") + "\"\nexit " + string(rune('0'+code)) + "\n"
	if err := os.WriteFile(script, []byte(body), 0o755); err != nil {
		t.Fatal(err)
	}
	return []string{"ULAN_OPEN=" + script, "ULAN_TERMINAL=0"}
}

func links(t *testing.T, dir string) string {
	t.Helper()
	b, _ := os.ReadFile(filepath.Join(dir, "links"))
	return string(b)
}

func TestAppLink(t *testing.T) {
	if got := appLink("move", "a", "b"); got != "ulan"+"://move/a/b" {
		t.Fatal(got)
	}
}

func TestForgetOpensLink(t *testing.T) {
	e := startEngine(t)
	e.save(t, work)
	if _, errOut, code := runCLI(t, fakeApp(t, e.dir, 0), "forget", "work"); code != 0 {
		t.Fatalf("exit %d: %s", code, errOut)
	}
	if !strings.Contains(links(t, e.dir), "ulan"+"://forget/work") {
		t.Fatalf("links: %q", links(t, e.dir))
	}
}

func TestRemoveForgetsToo(t *testing.T) {
	e := startEngine(t)
	e.save(t, work)
	if _, errOut, code := runCLI(t, fakeApp(t, e.dir, 0), "remove", "work"); code != 0 {
		t.Fatalf("exit %d: %s", code, errOut)
	}
	if _, ok := e.profile(t, "work"); ok || !strings.Contains(links(t, e.dir), "://forget/work") {
		t.Fatalf("still there: %v, links %q", ok, links(t, e.dir))
	}
}

func TestRenameMovesSecrets(t *testing.T) {
	e := startEngine(t)
	e.save(t, work)
	if _, errOut, code := runCLI(t, fakeApp(t, e.dir, 0), "edit", "work", "-name", "job"); code != 0 {
		t.Fatalf("exit %d: %s", code, errOut)
	}
	if !strings.Contains(links(t, e.dir), "://move/work/job") {
		t.Fatalf("links: %q", links(t, e.dir))
	}
}

func TestRenameWithoutAppKeepsProfileChange(t *testing.T) {
	e := startEngine(t)
	e.save(t, work)
	out, errOut, code := runCLI(t, fakeApp(t, e.dir, 1), "edit", "work", "-name", "job")
	if code != 0 || !strings.Contains(out, "stayed under work") {
		t.Fatalf("exit %d: %q %q", code, out, errOut)
	}
	if _, ok := e.profile(t, "job"); !ok {
		t.Fatal("not renamed")
	}
}

func TestForgetWithoutAppOrTerminalFails(t *testing.T) {
	e := startEngine(t)
	e.save(t, work)
	_, errOut, code := runCLI(t, fakeApp(t, e.dir, 1), "forget", "work")
	if code != 1 || !strings.Contains(errOut, "open "+"Ulan") {
		t.Fatalf("exit %d: %q", code, errOut)
	}
}

func TestPasswordNeedsTerminal(t *testing.T) {
	e := startEngine(t)
	e.save(t, work)
	_, errOut, code := runCLI(t, fakeApp(t, e.dir, 0), "password", "work")
	if code != 1 || !strings.Contains(errOut, "terminal") {
		t.Fatalf("exit %d: %q", code, errOut)
	}
}
