package outlog

import (
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func appendAll(t *testing.T, s *Store, name string, texts ...string) {
	t.Helper()
	for _, x := range texts {
		if err := s.Append(name, "program", "info", x); err != nil {
			t.Fatal(err)
		}
	}
}

func TestAppendThenRead(t *testing.T) {
	s := New(t.TempDir())
	appendAll(t, s, "office", "one", "two")
	if err := s.Append("office", "engine", "warn", "three"); err != nil {
		t.Fatal(err)
	}
	got, err := s.Read("office", -1)
	if err != nil {
		t.Fatal(err)
	}
	if len(got) != 3 {
		t.Fatalf("got %d lines: %+v", len(got), got)
	}
	for i, l := range got {
		if l.Seq != int64(i+1) {
			t.Errorf("line %d has seq %d", i, l.Seq)
		}
		if l.Time.IsZero() {
			t.Errorf("line %d has no time", i)
		}
	}
	if got[2].Kind != "engine" || got[2].Level != "warn" || got[2].Text != "three" {
		t.Errorf("last line is %+v", got[2])
	}
	if got[0].Kind != "program" || got[0].Text != "one" {
		t.Errorf("first line is %+v", got[0])
	}
}

func TestReadAfter(t *testing.T) {
	s := New(t.TempDir())
	appendAll(t, s, "office", "one", "two", "three")
	got, _ := s.Read("office", 2)
	if len(got) != 1 || got[0].Text != "three" {
		t.Fatalf("got %+v", got)
	}
}

func TestSeqContinuesAfterReopen(t *testing.T) {
	dir := t.TempDir()
	appendAll(t, New(dir), "office", "one", "two", "three")
	s := New(dir)
	appendAll(t, s, "office", "four")
	got, _ := s.Read("office", 3)
	if len(got) != 1 || got[0].Seq != 4 {
		t.Fatalf("got %+v", got)
	}
}

func TestCapKeepsLast200(t *testing.T) {
	dir := t.TempDir()
	s := New(dir)
	pad := strings.Repeat("x", 190)
	for i := range 2000 {
		appendAll(t, s, "office", fmt.Sprintf("%04d %s", i, pad))
	}
	fi, err := os.Stat(filepath.Join(dir, "office.log"))
	if err != nil {
		t.Fatal(err)
	}
	if fi.Size() > maxBytes+1024 {
		t.Errorf("file is %d bytes", fi.Size())
	}
	got, _ := s.Read("office", -1)
	if len(got) == 0 || len(got) > keep {
		t.Fatalf("read %d lines", len(got))
	}
	if last := got[len(got)-1]; !strings.HasPrefix(last.Text, "1999 ") || last.Seq != 2000 {
		t.Errorf("last line is %d %q", last.Seq, last.Text[:5])
	}
}

func TestRefusesUnsafeNames(t *testing.T) {
	root := t.TempDir()
	dir := filepath.Join(root, "output")
	s := New(dir)
	for _, name := range []string{"../x", "a/b", "", ".."} {
		if err := s.Append(name, "program", "info", "hi"); err == nil {
			t.Errorf("Append(%q) worked", name)
		}
		if _, err := s.Read(name, -1); err == nil {
			t.Errorf("Read(%q) worked", name)
		}
	}
	if _, err := os.Stat(filepath.Join(root, "x.log")); err == nil {
		t.Error("wrote outside the dir")
	}
}

func TestRenameAndRemove(t *testing.T) {
	s := New(t.TempDir())
	appendAll(t, s, "office", "one")
	if err := s.Rename("office", "work"); err != nil {
		t.Fatal(err)
	}
	if got, _ := s.Read("office", -1); len(got) != 0 {
		t.Errorf("old name still has %+v", got)
	}
	got, _ := s.Read("work", -1)
	if len(got) != 1 {
		t.Fatalf("new name has %+v", got)
	}
	appendAll(t, s, "work", "two")
	if got, _ := s.Read("work", 1); len(got) != 1 || got[0].Seq != 2 {
		t.Errorf("after rename got %+v", got)
	}
	if err := s.Remove("work"); err != nil {
		t.Fatal(err)
	}
	if got, err := s.Read("work", -1); err != nil || len(got) != 0 {
		t.Errorf("after remove got %+v, %v", got, err)
	}
	if err := s.Rename("nothing", "other"); err != nil {
		t.Errorf("renaming a VPN with no output: %v", err)
	}
}

func TestNilStore(t *testing.T) {
	var s *Store
	if err := s.Append("a", "program", "info", "x"); err != nil {
		t.Error(err)
	}
	if got, err := s.Read("a", -1); err != nil || len(got) != 0 {
		t.Error(got, err)
	}
	if s.Rename("a", "b") != nil || s.Remove("a") != nil {
		t.Error("nil store returned an error")
	}
}

func TestMissingFileReadsEmpty(t *testing.T) {
	got, err := New(t.TempDir()).Read("nobody", -1)
	if err != nil || got == nil || len(got) != 0 {
		t.Fatalf("got %#v, %v", got, err)
	}
}

// A reader that falls behind gets the next lines in order, not a gap.
func TestReadAfterReturnsOldestFirst(t *testing.T) {
	s := New(t.TempDir())
	for i := range 250 {
		appendAll(t, s, "office", fmt.Sprintf("line %d", i+1))
	}
	got, _ := s.Read("office", 10)
	if len(got) != keep || got[0].Seq != 11 || got[len(got)-1].Seq != 10+keep {
		t.Fatalf("got %d lines, seq %d..%d", len(got), got[0].Seq, got[len(got)-1].Seq)
	}
}
