// Package tunnel runs a VPN program that reports its network settings to our
// hook instead of changing the system itself. It is shared by the adapters.
package tunnel

import (
	"bufio"
	"context"
	"errors"
	"fmt"
	"io"
	"net"
	"net/netip"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"syscall"
	"time"

	"ulan/internal/logx"
	"ulan/internal/vpn"
)

type T struct {
	Token   string
	profile vpn.Profile
	host    vpn.Host
	ctx     context.Context
	fail    context.CancelCauseFunc
	mu      sync.Mutex
	up      bool
}

// Start registers hook with the engine. Call Run next, or Close.
func Start(ctx context.Context, p vpn.Profile, h vpn.Host, hook func(*T, map[string]string) error) *T {
	ctx, cancel := context.WithCancelCause(ctx)
	t := &T{profile: p, host: h, ctx: ctx, fail: cancel}
	t.Token = h.Hook(func(env map[string]string) error { return hook(t, env) })
	return t
}

func (t *T) Close() { t.fail(nil) }

type Cmd struct {
	Bin     string
	Args    []string
	Env     []string
	Stdin   string
	Explain func(lines []string, err error) error // turns output into a useful error
	Wake    syscall.Signal                        // sent after the computer wakes up
}

// Run blocks until the program ends.
func (t *T) Run(c Cmd) error {
	defer t.fail(nil)
	cmd := exec.CommandContext(t.ctx, c.Bin, c.Args...)
	cmd.Env = append([]string{"PATH=/usr/bin:/bin:/usr/sbin:/sbin", "LC_ALL=C"}, c.Env...)
	cmd.SysProcAttr = &syscall.SysProcAttr{Setpgid: true} // Ctrl-C reaches only us
	cmd.Cancel = func() error { return cmd.Process.Signal(syscall.SIGTERM) }
	cmd.WaitDelay = 10 * time.Second
	if c.Stdin != "" {
		cmd.Stdin = strings.NewReader(c.Stdin)
	}
	r, w := io.Pipe()
	cmd.Stdout, cmd.Stderr = w, w
	var mu sync.Mutex
	var lines []string
	logged := make(chan struct{})
	go func() {
		defer close(logged)
		sc := bufio.NewScanner(r)
		sc.Buffer(make([]byte, 64<<10), 1<<20)
		for sc.Scan() {
			line := strings.TrimSpace(sc.Text())
			if line == "" {
				continue
			}
			mu.Lock()
			if lines = append(lines, line); len(lines) > 40 {
				lines = lines[1:]
			}
			mu.Unlock()
			t.host.Log("%s: %s", filepath.Base(c.Bin), line)
		}
		_, _ = io.Copy(io.Discard, r)
	}()
	finish := func() { w.Close(); <-logged }

	log := t.host.Logger()
	if err := cmd.Start(); err != nil {
		finish()
		log.Warn("process_start", "bin", filepath.Base(c.Bin), "error", err.Error())
		return err
	}
	started := time.Now()
	pid := cmd.Process.Pid
	log.Info("process_start", "bin", filepath.Base(c.Bin), "pid", pid)
	if err := t.host.TrackProcess(cmd.Process.Pid, c.Bin); err != nil {
		t.fail(err)
	}
	if c.Wake != 0 {
		go t.watchSleep(cmd.Process, c.Wake)
	}
	err := cmd.Wait()
	finish()
	log.Info("process_exit", "bin", filepath.Base(c.Bin), "pid", pid, "exit", logx.ExitCode(err),
		"ran_s", int(time.Since(started).Seconds()))
	if cause := context.Cause(t.ctx); cause != nil {
		return cause
	}
	mu.Lock()
	defer mu.Unlock()
	return c.Explain(lines, err)
}

// Adjust applies the user's choices to what the server asked for.
func Adjust(p vpn.Profile, s vpn.Settings) (vpn.Settings, []string) {
	var warnings []string
	if len(p.MatchDomains) > 0 {
		s.Domains = p.MatchDomains
	}
	if p.Traffic == vpn.Split {
		wide := func(n netip.Prefix) bool { return n.Bits() <= 1 }
		if s.Full || slices.ContainsFunc(s.Include, wide) {
			warnings = append(warnings, "office networks only, although the server asked for all traffic")
		}
		s.Full = false
		s.Include = slices.DeleteFunc(slices.Clone(s.Include), wide)
		// A public DNS server is only useful for all traffic; keep yours.
		s.DNS = slices.DeleteFunc(slices.Clone(s.DNS), func(a netip.Addr) bool { return !internal(a) })
	}
	for _, r := range p.ExtraRoutes {
		if n, err := netip.ParsePrefix(r); err == nil && !slices.Contains(s.Include, n.Masked()) {
			s.Include = append(s.Include, n.Masked())
		}
	}
	if p.Traffic == vpn.Split && len(s.Include) == 0 {
		warnings = append(warnings, "the server lists no office networks, so add some under “Also route”")
	}
	return s, warnings
}

var cgnat = netip.MustParsePrefix("100.64.0.0/10")

func internal(a netip.Addr) bool { return a.IsPrivate() || cgnat.Contains(a) }

// Connected applies the settings, then checks the tunnel really works.
func (t *T) Connected(s vpn.Settings) error {
	s, mine := Adjust(t.profile, s)
	warnings, err := t.host.Apply(s)
	if err != nil {
		return t.Fail(err)
	}
	warnings = append(mine, warnings...)
	t.mu.Lock()
	t.up = true
	t.mu.Unlock()
	go t.verify(strings.Join(append([]string{s.Address.String()}, warnings...), "; "))
	return nil
}

func (t *T) Reconnecting() error {
	t.host.SetState(vpn.Reconnecting, "")
	return t.host.RefreshServerRoute()
}

func (t *T) Reconnected() { go t.verify("reconnected") }

// Fail ends the tunnel with err.
func (t *T) Fail(err error) error {
	t.fail(err)
	return err
}

func (t *T) verify(detail string) {
	if t.profile.Check == "" {
		t.host.SetState(vpn.On, detail)
		return
	}
	t.host.SetState(vpn.Connecting, "checking "+t.profile.Check)
	var err error
	for range 5 {
		var c net.Conn
		d := net.Dialer{Timeout: 3 * time.Second}
		if c, err = d.DialContext(t.ctx, "tcp", t.profile.Check); err == nil {
			c.Close()
			t.host.SetState(vpn.On, detail+"; verified")
			return
		}
		select {
		case <-t.ctx.Done():
			return
		case <-time.After(time.Second):
		}
	}
	t.fail(fmt.Errorf("tunnel is up but %s does not answer: %w", t.profile.Check, err))
}

// watchSleep notices that the computer slept: the monotonic clock stops during
// sleep and the wall clock does not.
func (t *T) watchSleep(p *os.Process, sig syscall.Signal) {
	tick := time.NewTicker(5 * time.Second)
	defer tick.Stop()
	last := time.Now()
	for {
		select {
		case <-t.ctx.Done():
			return
		case <-tick.C:
		}
		now := time.Now()
		slept := now.Round(0).Sub(last.Round(0)) - now.Sub(last)
		last = now
		t.mu.Lock()
		up := t.up
		t.mu.Unlock()
		if up && slept > 15*time.Second {
			t.host.Log("woke after %s, reconnecting", slept.Round(time.Second))
			_ = p.Signal(sig)
		}
	}
}

// SecretFile writes content to a new file only root can read.
func SecretFile(dir, content string) (string, error) {
	f, err := os.CreateTemp(dir, "secret-*")
	if err != nil {
		return "", err
	}
	_, err = f.WriteString(content)
	if err = errors.Join(err, f.Close()); err != nil {
		os.Remove(f.Name())
		return "", err
	}
	return f.Name(), nil
}

// AskSecrets asks for the password and key password a profile needs.
func AskSecrets(ctx context.Context, p vpn.Profile, h vpn.Host, keyLocked bool) (password, keyPassword string, err error) {
	if p.User != "" {
		if password, err = h.Ask(ctx, vpn.Question{Kind: vpn.Password, Prompt: "Password for " + p.User}); err != nil {
			return
		}
	}
	if keyLocked {
		if keyPassword, err = h.Ask(ctx, vpn.Question{Kind: vpn.KeyPassword, Prompt: "Certificate password"}); err != nil {
			return
		}
	}
	if strings.ContainsAny(password+keyPassword, "\r\n\x00") {
		err = errors.New("passwords cannot contain line breaks")
	}
	return
}
