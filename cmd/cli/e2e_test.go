package main

import (
	"bytes"
	"net"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"syscall"
	"testing"
	"time"

	"ulan/internal/engine"
	"ulan/internal/ipc"
	"ulan/internal/vpn"
)

// fakeOpenconnect behaves like the real program as seen from outside: it reads
// the option file and password, calls the script, and ends on SIGTERM.
const fakeOpenconnect = `#!/bin/sh
[ "$1" = --version ] && { echo "OpenConnect version v9.99"; exit 0; }
opts="$2"; dir="$(dirname "$0")"
script=$(sed -n 's/^script=//p' "$opts")
echo x >> "$dir/starts"
read -r pw
[ "$pw" = right ] || { echo "Login failed." >&2; exit 2; }
export TUNDEV=utun77 INTERNAL_IP4_ADDRESS=10.9.0.2 INTERNAL_IP4_DNS=10.0.0.53 CISCO_DEF_DOMAIN=corp.example VPNGATEWAY=203.0.113.5
export CISCO_SPLIT_INC=1 CISCO_SPLIT_INC_0_ADDR=10.0.0.0 CISCO_SPLIT_INC_0_MASKLEN=8
trap 'reason=disconnect sh -c "$script"; exit 0' TERM
reason=connect sh -c "$script" || exit 1
while [ ! -e "$dir/drop" ]; do sleep 0.1; done
rm "$dir/drop"; echo "connection lost" >&2; exit 1
`

type buffer struct {
	mu sync.Mutex
	b  bytes.Buffer
}

func (b *buffer) Write(p []byte) (int, error) { b.mu.Lock(); defer b.mu.Unlock(); return b.b.Write(p) }
func (b *buffer) String() string              { b.mu.Lock(); defer b.mu.Unlock(); return b.b.String() }

func eventually(t *testing.T, what string, f func() bool) {
	t.Helper()
	for range 150 {
		if f() {
			return
		}
		time.Sleep(100 * time.Millisecond)
	}
	t.Fatalf("timed out waiting for %s", what)
}

func TestEndToEnd(t *testing.T) {
	te := startEngine(t)
	dir, sock, d, logs := te.dir, te.sock, te.cmd, te.logs
	l, err := net.Listen("tcp", "127.0.0.1:0") // the "service inside the VPN"
	if err != nil {
		t.Fatal(err)
	}
	defer l.Close()

	for _, p := range []vpn.Profile{
		{Name: "work", Type: "globalprotect", Server: "vpn.example.com", User: "me", Check: l.Addr().String()},
		{Name: "client", Type: "forti", Server: "vpn.example.org:10443", User: "me"},
	} {
		if _, err := ipc.Call(sock, ipc.Request{Cmd: "save", Profile: &p}, nil, nil); err != nil {
			t.Fatal(err)
		}
	}
	bad := vpn.Profile{Name: "status", Type: "forti", Server: "x", User: "me"}
	if _, err := ipc.Call(sock, ipc.Request{Cmd: "save", Profile: &bad}, nil, nil); err == nil {
		t.Fatal("a command name was accepted as a profile name")
	}

	connect := func(name, pw string) error {
		_, err := ipc.Call(sock, ipc.Request{Cmd: "connect", Name: name}, func(engine.Status) {},
			func(vpn.Question) (string, error) { return pw, nil })
		return err
	}
	state := func(name string) vpn.State {
		r, err := ipc.Call(sock, ipc.Request{Cmd: "status"}, nil, nil)
		if err != nil {
			t.Fatal(err)
		}
		for _, s := range r.Report.Statuses {
			if s.Name == name {
				return s.State
			}
		}
		t.Fatalf("%s missing from %v", name, r.Report.Statuses)
		return ""
	}
	starts := func() int { b, _ := os.ReadFile(filepath.Join(dir, "starts")); return strings.Count(string(b), "x") }

	if err := connect("work", "wrong"); err == nil || !strings.Contains(err.Error(), "login refused") {
		t.Fatal(err)
	}
	if state("work") != vpn.Failed || starts() != 1 {
		t.Fatalf("a wrong password must fail once: %s, %d tries", state("work"), starts())
	}
	if err := connect("work", "right"); err != nil {
		t.Fatal(err)
	}
	if state("work") != vpn.On {
		t.Fatal(state("work"))
	}
	if err := connect("client", "right"); err == nil || !strings.Contains(err.Error(), `already used by "work"`) {
		t.Fatalf("conflict not reported: %v", err)
	}
	if state("work") != vpn.On {
		t.Fatal("the refused VPN disturbed the first one")
	}

	n := starts()
	if err := os.WriteFile(filepath.Join(dir, "drop"), nil, 0o600); err != nil {
		t.Fatal(err)
	}
	eventually(t, "reconnect", func() bool { return starts() == n+1 && state("work") == vpn.On })

	if _, err := ipc.Call(sock, ipc.Request{Cmd: "disconnect", Name: "work"}, nil, nil); err != nil {
		t.Fatal(err)
	}
	if state("work") != vpn.Off {
		t.Fatal(state("work"))
	}
	if _, err := ipc.Call(sock, ipc.Request{Cmd: "hook", Token: "guess"}, nil, nil); err == nil {
		t.Fatal("a hook with a wrong token was accepted")
	}

	if err := connect("work", "right"); err != nil {
		t.Fatal(err)
	}
	if err := d.Process.Signal(syscall.SIGTERM); err != nil {
		t.Fatal(err)
	}
	if err := d.Wait(); err != nil {
		t.Fatal(err)
	}
	out := logs.String()
	count := func(msg, kind string) int {
		return strings.Count(out, `"msg":"`+msg+`","vpn":"work","kind":"`+kind+`"`)
	}
	if add, del := count("net_change", "route"), count("net_undo", "route"); add == 0 || add != del {
		t.Errorf("%d routes added, %d removed", add, del)
	}
	if set, rm := count("net_change", "dns"), count("net_undo", "dns"); set == 0 || set != rm {
		t.Errorf("DNS set %d times, removed %d times", set, rm)
	}
	if strings.Contains(out, "right") {
		t.Error("the password was logged")
	}
	for _, want := range []string{`"msg":"request","req":`, `"cmd":"connect"`, `"state":"on"`, `"msg":"engine_stop"`} {
		if !strings.Contains(out, want) {
			t.Errorf("log lacks %s", want)
		}
	}
}
