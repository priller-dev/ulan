package logx

import (
	"fmt"
	"os"
	"sync"
)

const (
	MaxBytes = 5 << 20
	Keep     = 5
)

// File is a log file that rotates itself. If it cannot be written, lines go
// to standard error, so logging never stops the engine.
type File struct {
	mu       sync.Mutex
	path     string
	max      int64
	keep     int
	uid, gid int
	f        *os.File
	size     int64
}

func Open(path string, maxBytes int64, keep int, uid, gid int) (*File, error) {
	l := &File{path: path, max: maxBytes, keep: keep, uid: uid, gid: gid}
	if err := l.open(); err != nil {
		return nil, err
	}
	return l, nil
}

func (l *File) open() error {
	f, err := os.OpenFile(l.path, os.O_WRONLY|os.O_APPEND|os.O_CREATE, 0o600)
	if err != nil {
		return err
	}
	// An older file may have looser permissions or belong to root.
	_ = f.Chmod(0o600)
	_ = f.Chown(l.uid, l.gid)
	fi, err := f.Stat()
	if err != nil {
		f.Close()
		return err
	}
	l.f, l.size = f, fi.Size()
	return nil
}

// Write expects whole lines, as slog writes them.
func (l *File) Write(p []byte) (int, error) {
	l.mu.Lock()
	defer l.mu.Unlock()
	if l.f != nil && l.size > 0 && l.size+int64(len(p)) > l.max {
		if err := l.rotate(); err != nil {
			fmt.Fprintf(os.Stderr, "log rotation failed: %v\n", err)
		}
	}
	if l.f != nil {
		if n, err := l.f.Write(p); err == nil {
			l.size += int64(n)
			return n, nil
		}
	}
	return os.Stderr.Write(p)
}

func (l *File) rotate() error {
	l.f.Close()
	l.f = nil
	for i := l.keep; i > 1; i-- {
		_ = os.Rename(fmt.Sprintf("%s.%d", l.path, i-1), fmt.Sprintf("%s.%d", l.path, i))
	}
	if err := os.Rename(l.path, l.path+".1"); err != nil {
		_ = l.open() // keep writing to the old file
		return err
	}
	return l.open()
}

func (l *File) Close() error {
	l.mu.Lock()
	defer l.mu.Unlock()
	if l.f == nil {
		return nil
	}
	err := l.f.Close()
	l.f = nil
	return err
}
