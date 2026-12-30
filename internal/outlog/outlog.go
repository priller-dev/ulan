// Package outlog keeps each VPN's recent output lines in a small file, so the
// app can show them after a disconnect or an engine restart.
package outlog

import (
	"bufio"
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"time"
)

const (
	maxBytes = 256 << 10 // a file past this is cut down to its last `keep` lines
	keep     = 200
)

type Line struct {
	Seq   int64     `json:"seq"`
	Time  time.Time `json:"time"`
	Kind  string    `json:"kind"`  // "program" or "engine"
	Level string    `json:"level"` // "info", "warn" or "error"
	Text  string    `json:"text"`
}

type Store struct {
	Dir string

	mu   sync.Mutex
	next map[string]int64 // next sequence number, by name
}

func New(dir string) *Store { return &Store{Dir: dir, next: map[string]int64{}} }

func (s *Store) path(name string) (string, error) {
	if name == "" || name == "." || name == ".." || strings.ContainsAny(name, `/\`) || strings.Contains(name, "..") {
		return "", fmt.Errorf("unsafe output name %q", name)
	}
	return filepath.Join(s.Dir, name+".log"), nil
}

// readAll returns every line in the file; a missing file has none.
func readAll(path string) ([]Line, error) {
	b, err := os.ReadFile(path)
	if errors.Is(err, os.ErrNotExist) {
		return []Line{}, nil
	}
	if err != nil {
		return nil, err
	}
	out := []Line{}
	sc := bufio.NewScanner(bytes.NewReader(b))
	sc.Buffer(make([]byte, 64<<10), 1<<20)
	for sc.Scan() {
		var l Line
		if json.Unmarshal(sc.Bytes(), &l) == nil {
			out = append(out, l)
		}
	}
	return out, sc.Err()
}

func (s *Store) Append(name, kind, level, text string) error {
	if s == nil {
		return nil
	}
	path, err := s.path(name)
	if err != nil {
		return err
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	seq, ok := s.next[name]
	if !ok {
		all, err := readAll(path)
		if err != nil {
			return err
		}
		seq = 1
		if len(all) > 0 {
			seq = all[len(all)-1].Seq + 1
		}
	}
	b, err := json.Marshal(Line{Seq: seq, Time: time.Now(), Kind: kind, Level: level, Text: text})
	if err != nil {
		return err
	}
	if err := os.MkdirAll(s.Dir, 0o700); err != nil {
		return err
	}
	f, err := os.OpenFile(path, os.O_CREATE|os.O_WRONLY|os.O_APPEND, 0o600)
	if err != nil {
		return err
	}
	_, werr := f.Write(append(b, '\n'))
	fi, serr := f.Stat()
	if err := errors.Join(werr, serr, f.Close()); err != nil {
		return err
	}
	s.next[name] = seq + 1
	if fi.Size() > maxBytes {
		return cut(path)
	}
	return nil
}

// cut rewrites the file with only its last `keep` lines.
func cut(path string) error {
	all, err := readAll(path)
	if err != nil {
		return err
	}
	if len(all) > keep {
		all = all[len(all)-keep:]
	}
	var buf bytes.Buffer
	enc := json.NewEncoder(&buf)
	for _, l := range all {
		if err := enc.Encode(l); err != nil {
			return err
		}
	}
	tmp := path + ".tmp"
	if err := os.WriteFile(tmp, buf.Bytes(), 0o600); err != nil {
		return err
	}
	return os.Rename(tmp, path)
}

// Read returns, at most `keep` at a time, the lines right after seq `after`,
// or the latest ones if after < 0.
func (s *Store) Read(name string, after int64) ([]Line, error) {
	if s == nil {
		return []Line{}, nil
	}
	path, err := s.path(name)
	if err != nil {
		return nil, err
	}
	s.mu.Lock()
	all, err := readAll(path)
	s.mu.Unlock()
	if err != nil {
		return nil, err
	}
	if after < 0 { // the latest lines
		if len(all) > keep {
			all = all[len(all)-keep:]
		}
		return all, nil
	}
	// The lines right after `after`, so a reader that fell behind catches up
	// in order by asking again.
	i := 0
	for i < len(all) && all[i].Seq <= after {
		i++
	}
	all = all[i:]
	if len(all) > keep {
		all = all[:keep]
	}
	return all, nil
}

func (s *Store) Rename(old, name string) error {
	if s == nil {
		return nil
	}
	from, err := s.path(old)
	if err != nil {
		return err
	}
	to, err := s.path(name)
	if err != nil {
		return err
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	delete(s.next, old)
	delete(s.next, name)
	if err := os.Rename(from, to); err != nil && !errors.Is(err, os.ErrNotExist) {
		return err
	}
	return nil
}

func (s *Store) Remove(name string) error {
	if s == nil {
		return nil
	}
	path, err := s.path(name)
	if err != nil {
		return err
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	delete(s.next, name)
	if err := os.Remove(path); err != nil && !errors.Is(err, os.ErrNotExist) {
		return err
	}
	return nil
}
