package logx

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestRotates(t *testing.T) {
	p := filepath.Join(t.TempDir(), "x.log")
	f, err := Open(p, 100, 2, os.Getuid(), os.Getgid())
	if err != nil {
		t.Fatal(err)
	}
	line := strings.Repeat("a", 19) + "\n"
	for range 30 {
		if _, err := f.Write([]byte(line)); err != nil {
			t.Fatal(err)
		}
	}
	f.Close()
	for _, name := range []string{p, p + ".1", p + ".2"} {
		b, err := os.ReadFile(name)
		if err != nil {
			t.Fatal(err)
		}
		if len(b) > 100 || len(b)%len(line) != 0 {
			t.Fatalf("%s has %d bytes", name, len(b))
		}
	}
	if _, err := os.Stat(p + ".3"); !os.IsNotExist(err) {
		t.Fatal("kept too many files")
	}
}

func TestFixesOldPermissions(t *testing.T) {
	p := filepath.Join(t.TempDir(), "x.log")
	if err := os.WriteFile(p, []byte("old\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	f, err := Open(p, MaxBytes, Keep, os.Getuid(), os.Getgid())
	if err != nil {
		t.Fatal(err)
	}
	defer f.Close()
	if fi, _ := os.Stat(p); fi.Mode().Perm() != 0o600 {
		t.Fatalf("mode %v", fi.Mode().Perm())
	}
}

func TestFallsBackToStderr(t *testing.T) {
	dir := t.TempDir()
	p := filepath.Join(dir, "x.log")
	f, err := Open(p, 10, 1, os.Getuid(), os.Getgid()) // tiny, so the next write must rotate
	if err != nil {
		t.Fatal(err)
	}
	defer f.Close()
	if _, err := f.Write([]byte("first\n")); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(p, 0o400); err != nil { // and the file cannot be reopened
		t.Fatal(err)
	}
	if err := os.Chmod(dir, 0o500); err != nil { // rotation can no longer rename or create
		t.Fatal(err)
	}
	defer os.Chmod(dir, 0o700)
	if _, err := f.Write([]byte("a line longer than ten bytes\n")); err != nil {
		t.Fatalf("write failed instead of falling back: %v", err)
	}
}
