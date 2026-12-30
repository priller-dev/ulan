package logx

import (
	"slices"
	"sync"
	"testing"
	"time"
)

type sink struct {
	mu      sync.Mutex
	lines   []string
	repeats []int
}

func (s *sink) repeats0() *Repeats {
	return s.with(time.Minute)
}

func (s *sink) with(window time.Duration) *Repeats {
	return NewRepeats(
		func(l string) { s.mu.Lock(); s.lines = append(s.lines, l); s.mu.Unlock() },
		func(_ string, n int) { s.mu.Lock(); s.repeats = append(s.repeats, n); s.mu.Unlock() },
		window)
}

func (s *sink) got() ([]string, []int) {
	s.mu.Lock()
	defer s.mu.Unlock()
	return slices.Clone(s.lines), slices.Clone(s.repeats)
}

func TestCollapsesSameShape(t *testing.T) {
	var s sink
	r := s.repeats0()
	r.Line("2026-12-24 22:30:22 AEAD error [ #360 ]")
	r.Line("2026-12-24 22:30:42 AEAD error [ #390 ]")
	r.Line("Closing utun")
	lines, reps := s.got()
	if !slices.Equal(lines, []string{"2026-12-24 22:30:22 AEAD error [ #360 ]", "Closing utun"}) || !slices.Equal(reps, []int{1}) {
		t.Fatalf("lines %q repeats %v", lines, reps)
	}
}

func TestDifferentShapesPassThrough(t *testing.T) {
	var s sink
	r := s.repeats0()
	for _, l := range []string{"one", "two", "three"} {
		r.Line(l)
	}
	lines, reps := s.got()
	if len(lines) != 3 || len(reps) != 0 {
		t.Fatalf("lines %q repeats %v", lines, reps)
	}
}

func TestFlushOnClose(t *testing.T) {
	var s sink
	r := s.repeats0()
	for range 4 {
		r.Line("same 1")
	}
	r.Close()
	if _, reps := s.got(); !slices.Equal(reps, []int{3}) {
		t.Fatalf("repeats %v", reps)
	}
}

func TestFlushAfterWindow(t *testing.T) {
	var s sink
	r := s.with(50 * time.Millisecond)
	defer r.Close()
	for range 3 {
		r.Line("same 1")
	}
	time.Sleep(120 * time.Millisecond)
	if _, reps := s.got(); !slices.Equal(reps, []int{2}) {
		t.Fatalf("repeats %v", reps)
	}
}
