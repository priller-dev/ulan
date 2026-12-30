package tailscale

import (
	"context"
	"os"
	"path/filepath"
	"testing"

	"ulan/internal/runas"
	"ulan/internal/vpn"
)

func TestParse(t *testing.T) {
	running := `{"BackendState":"Running","TailscaleIPs":["100.70.1.2","fd7a::1"],"Self":{"UserID":7},"User":{"7":{"LoginName":"me@x"}},"CurrentTailnet":{"Name":"x.net"}}`
	info, current, err := parse([]byte(running))
	if err != nil || info.State != vpn.On || !current["me@x"] || !current["x.net"] || len(info.Addrs) != 1 {
		t.Fatal(info, current, err)
	}
	for in, want := range map[string]vpn.State{`{"BackendState":"Stopped"}`: vpn.Off, `{"BackendState":"NeedsLogin"}`: vpn.NeedsInput} {
		if info, _, _ := parse([]byte(in)); info.State != want {
			t.Errorf("%s: %s", in, info.State)
		}
	}
}

func TestParseList(t *testing.T) {
	out := "ID    Tailnet          Account\nd487  example.com      me@example.com\nc98d  me@gmail.com     me@gmail.com*\n"
	rows := parseList([]byte(out))
	if len(rows) != 2 || rows[0].tailnet != "example.com" || rows[1].current != true || rows[1].account != "me@gmail.com" {
		t.Fatal(rows)
	}
}

// A real Tailscale refuses "up" with any flag once a setting was changed in
// its app, so Up must not pass flags to it.
func TestUpPassesNoFlags(t *testing.T) {
	dir := t.TempDir()
	bin := filepath.Join(dir, "tailscale")
	script := "#!/bin/sh\necho \"$@\" >> " + dir + "/calls\n" +
		"if [ \"$1\" = up ] && [ $# -gt 1 ]; then echo 'Error: changing settings via tailscale up requires mentioning all' >&2; exit 1; fi\n"
	if err := os.WriteFile(bin, []byte(script), 0o755); err != nil {
		t.Fatal(err)
	}
	a := Adapter{User: runas.User{UID: uint32(os.Getuid()), GID: uint32(os.Getgid()), Home: dir}, Bin: bin}
	if err := a.Up(context.Background(), vpn.Profile{Name: "t", Type: "tailscale"}); err != nil {
		t.Fatal(err)
	}
	calls, _ := os.ReadFile(filepath.Join(dir, "calls"))
	if string(calls) != "up\n" {
		t.Fatalf("calls = %q, want just %q", calls, "up\n")
	}
}
