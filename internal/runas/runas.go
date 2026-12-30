// Package runas runs a VPN's own command as the logged-in user, since those
// tools keep accounts and profiles per user.
package runas

import (
	"context"
	"fmt"
	"log/slog"
	"os"
	"os/exec"
	"strings"
	"syscall"
	"time"

	"ulan/internal/logx"
)

type User struct {
	UID, GID uint32
	Home     string
	Log      *slog.Logger // nil: commands are not logged
}

// Run returns standard output. Errors include standard error.
func (u User) Run(ctx context.Context, env []string, bin string, args ...string) ([]byte, error) {
	cmd := exec.CommandContext(ctx, bin, args...)
	cmd.Env = append([]string{"HOME=" + u.Home, "PATH=/usr/bin:/bin:/usr/sbin:/sbin", "LC_ALL=C"}, env...)
	cmd.WaitDelay = 2 * time.Second
	if os.Geteuid() == 0 && u.UID != 0 {
		cmd.SysProcAttr = &syscall.SysProcAttr{Credential: &syscall.Credential{Uid: u.UID, Gid: u.GID}}
	}
	var stderr strings.Builder
	cmd.Stderr = &stderr
	start := time.Now()
	out, err := cmd.Output()
	msg := ""
	if err != nil {
		msg = strings.TrimSpace(stderr.String())
		if msg == "" {
			msg = strings.TrimSpace(string(out))
		}
		msg = lastLine(msg)
	}
	if u.Log != nil {
		logx.Command(ctx, u.Log, bin, args, start, err, msg)
	}
	if err != nil {
		return out, fmt.Errorf("%w: %s", err, msg)
	}
	return out, nil
}

func lastLine(s string) string {
	lines := strings.Split(s, "\n")
	return lines[len(lines)-1]
}

// Find returns the first path that exists.
func Find(paths ...string) string {
	for _, p := range paths {
		if _, err := os.Stat(p); err == nil {
			return p
		}
	}
	return ""
}
