package logx

import (
	"context"
	"errors"
	"log/slog"
	"os/exec"
	"path/filepath"
	"time"
)

// SlowCommand is how long a command may take before it counts as an anomaly.
const SlowCommand = 10 * time.Second

// ExitCode is the program's exit code: 0 on success, -1 if it never ran or was killed.
func ExitCode(err error) int {
	if err == nil {
		return 0
	}
	var ee *exec.ExitError
	if errors.As(err, &ee) {
		return ee.ExitCode()
	}
	return -1
}

// Command logs one finished command, with the request and VPN from ctx.
// stderr is logged only when it failed. In a Quiet context only failures
// and slow commands are logged.
func Command(ctx context.Context, l *slog.Logger, bin string, args []string, start time.Time, err error, stderr string) {
	took := time.Since(start)
	attrs := []any{"bin", filepath.Base(bin), "args", args, "exit", ExitCode(err), "ms", took.Milliseconds()}
	if err != nil {
		attrs = append(attrs, "stderr", stderr, "error", err.Error())
		l.WarnContext(ctx, "command", attrs...)
	} else if !IsQuiet(ctx) {
		l.InfoContext(ctx, "command", attrs...)
	}
	if took > SlowCommand {
		l.WarnContext(ctx, "anomaly", "check", "slow_command", "bin", filepath.Base(bin), "ms", took.Milliseconds())
	}
}
