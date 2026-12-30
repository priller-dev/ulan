package main

import (
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
)

// The release sets the version at build time, from the VERSION file.
func TestVersionFromBuild(t *testing.T) {
	bin := filepath.Join(t.TempDir(), "ulan")
	if out, err := exec.Command("go", "build", "-ldflags", "-X ulan/internal/ipc.Version=9.8.7", "-o", bin, ".").CombinedOutput(); err != nil {
		t.Fatalf("%v: %s", err, out)
	}
	out, err := exec.Command(bin, "version").Output()
	if err != nil || strings.TrimSpace(string(out)) != "Ulan 9.8.7" {
		t.Fatalf("%q %v", out, err)
	}
}
