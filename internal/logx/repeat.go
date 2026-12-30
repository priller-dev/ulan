package logx

import (
	"regexp"
	"sync"
	"time"
)

var (
	stamp  = regexp.MustCompile(`^\d{4}-\d\d-\d\d \d\d:\d\d:\d\d `)
	digits = regexp.MustCompile(`\d+`)
)

// shape is a line without its timestamp and with numbers masked, so lines
// that differ only by a counter count as the same.
func shape(s string) string { return digits.ReplaceAllString(stamp.ReplaceAllString(s, ""), "#") }

// Repeats passes lines on, but only the first of a run of same-shaped lines;
// the rest are counted and reported once.
type Repeats struct {
	mu      sync.Mutex
	emit    func(string)
	summary func(string, int)
	window  time.Duration
	shape   string
	first   string
	n       int
	timer   *time.Timer
}

func NewRepeats(emit func(line string), summary func(line string, n int), window time.Duration) *Repeats {
	return &Repeats{emit: emit, summary: summary, window: window}
}

func (r *Repeats) Line(s string) {
	r.mu.Lock()
	defer r.mu.Unlock()
	sh := shape(s)
	if sh == r.shape && r.timer != nil {
		r.n++
		return
	}
	r.flush()
	r.shape, r.first = sh, s
	r.emit(s)
	var t *time.Timer
	t = time.AfterFunc(r.window, func() {
		r.mu.Lock()
		defer r.mu.Unlock()
		if r.timer == t { // a newer run may have started meanwhile
			r.flush()
		}
	})
	r.timer = t
}

// flush reports the count and ends the run. Caller holds r.mu.
func (r *Repeats) flush() {
	if r.timer != nil {
		r.timer.Stop()
		r.timer = nil
	}
	if r.n > 0 {
		r.summary(r.first, r.n)
	}
	r.n, r.shape = 0, ""
}

func (r *Repeats) Close() {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.flush()
}
