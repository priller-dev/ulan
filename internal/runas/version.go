package runas

import (
	"context"
	"os/exec"
	"strings"
)

// VersionCheck runs bin --version: it works if it exits 0 or its first line
// starts with prefix (old openvpn builds exit 1 after printing it).
func VersionCheck(ctx context.Context, name, bin, prefix string) (status, detail, fix string) {
	out, err := exec.CommandContext(ctx, bin, "--version").CombinedOutput()
	first, _, _ := strings.Cut(strings.TrimSpace(string(out)), "\n")
	if err == nil || strings.HasPrefix(first, prefix) {
		return "ok", first, ""
	}
	if first == "" {
		first = err.Error()
	}
	return "failed", first, "brew reinstall " + name
}
