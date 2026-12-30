package logx

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"log/slog"
	"strings"
	"testing"
	"time"
)

func TestRedactsSecrets(t *testing.T) {
	var b bytes.Buffer
	New(&b, slog.LevelInfo).Info("x", "password", "p1", "Answer", "a1", "hook_token", "t1", "key_password", "k1", "name", "vpn1")
	out := b.String()
	if !strings.Contains(out, "vpn1") {
		t.Fatalf("lost a normal field: %s", out)
	}
	for _, s := range []string{"p1", "a1", "t1", "k1"} {
		if strings.Contains(out, `"`+s+`"`) {
			t.Fatalf("secret %s logged: %s", s, out)
		}
	}
	if n := strings.Count(out, "[hidden]"); n != 4 {
		t.Fatalf("hidden %d values, want 4: %s", n, out)
	}
}

func TestRequestIDFromContext(t *testing.T) {
	var b bytes.Buffer
	l := New(&b, slog.LevelInfo)
	l.InfoContext(WithRequest(context.Background(), "ab12cd34"), "x")
	l.InfoContext(context.Background(), "y")
	lines := strings.Split(strings.TrimSpace(b.String()), "\n")
	if !strings.Contains(lines[0], `"req":"ab12cd34"`) || strings.Contains(lines[1], `"req"`) {
		t.Fatalf("got %q", lines)
	}
	if id := NewRequestID(); len(id) != 8 || id == NewRequestID() {
		t.Fatalf("bad request id %q", id)
	}
}

func TestLinesHaveDate(t *testing.T) {
	var b bytes.Buffer
	New(&b, slog.LevelInfo).Info("x")
	var m map[string]any
	if err := json.Unmarshal(b.Bytes(), &m); err != nil {
		t.Fatal(err)
	}
	tm, err := time.Parse(time.RFC3339Nano, m["time"].(string))
	if err != nil || tm.Year() < 2000 {
		t.Fatalf("time %v: %v", m["time"], err)
	}
}

func TestCommandCarriesRequestAndVPN(t *testing.T) {
	var b bytes.Buffer
	ctx := WithVPN(WithRequest(context.Background(), "ab12cd34"), "work")
	Command(ctx, New(&b, slog.LevelInfo), "/bin/x", nil, time.Now(), nil, "")
	if out := b.String(); !strings.Contains(out, `"req":"ab12cd34"`) || !strings.Contains(out, `"vpn":"work"`) {
		t.Fatalf("got %s", out)
	}
}

func TestQuietCommandLogsOnlyFailures(t *testing.T) {
	var b bytes.Buffer
	l := New(&b, slog.LevelInfo)
	ctx := Quiet(context.Background())
	Command(ctx, l, "/bin/ok", nil, time.Now(), nil, "")
	if b.Len() != 0 {
		t.Fatalf("logged a quiet success: %s", b.String())
	}
	Command(ctx, l, "/bin/bad", nil, time.Now(), errors.New("exit status 1"), "boom")
	if !strings.Contains(b.String(), "boom") {
		t.Fatalf("quiet failure not logged: %s", b.String())
	}
}
