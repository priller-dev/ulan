package runas

import (
	"bytes"
	"context"
	"log/slog"
	"os"
	"strings"
	"testing"

	"ulan/internal/logx"
)

func TestRunLogsCommand(t *testing.T) {
	var b bytes.Buffer
	u := User{UID: uint32(os.Getuid()), GID: uint32(os.Getgid()), Home: t.TempDir(), Log: logx.New(&b, slog.LevelInfo)}
	if _, err := u.Run(context.Background(), nil, "/bin/sh", "-c", "echo oops >&2; exit 3"); err == nil {
		t.Fatal("want an error")
	}
	out := b.String()
	for _, want := range []string{`"msg":"command"`, `"bin":"sh"`, `"exit":3`, `"stderr":"oops"`, `"ms":`} {
		if !strings.Contains(out, want) {
			t.Fatalf("missing %s in %s", want, out)
		}
	}
}
