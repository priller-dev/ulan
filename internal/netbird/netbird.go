// Package netbird controls an installed NetBird. It never touches routes.
// Written against NetBird 0.69 without a running service to test on.
package netbird

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/netip"
	"os"
	"strings"
	"time"

	"ulan/internal/runas"
	"ulan/internal/vpn"
)

var paths = []string{"/opt/homebrew/bin/netbird", "/usr/local/bin/netbird", "/Applications/NetBird.app/Contents/MacOS/netbird"}

const defaultSocket = "/var/run/netbird.sock"

// Adapter runs the NetBird command as the user, since profiles are per user.
type Adapter struct {
	User   runas.User
	Bin    string
	Socket string
}

// Tool is the program this adapter runs, for the engine's checks.
func (a Adapter) Tool() (string, string) {
	if a.Bin != "" {
		return "netbird", a.Bin
	}
	return "netbird", runas.Find(paths...)
}

func (Adapter) Validate(vpn.Profile) error { return nil }

func (a Adapter) bin() (string, error) {
	if a.Bin != "" {
		return a.Bin, nil
	}
	if b := runas.Find(paths...); b != "" {
		return b, nil
	}
	return "", errors.New("NetBird is not installed")
}

func (a Adapter) socket() string {
	if a.Socket != "" {
		return a.Socket
	}
	return defaultSocket
}

func (a Adapter) running() bool {
	_, err := os.Stat(a.socket())
	return err == nil
}

func (a Adapter) run(ctx context.Context, args ...string) ([]byte, error) {
	bin, err := a.bin()
	if err != nil {
		return nil, err
	}
	out, err := a.User.Run(ctx, nil, bin, args...)
	if err != nil {
		return out, fmt.Errorf("netbird %s: %w", args[0], err)
	}
	return out, nil
}

func (a Adapter) Up(ctx context.Context, p vpn.Profile) error {
	if !a.running() {
		bin, err := a.bin()
		if err != nil {
			return err
		}
		// Starting the installed service needs root, which the engine has.
		if _, err := (runas.User{}).Run(ctx, nil, bin, "service", "start"); err != nil {
			return fmt.Errorf("cannot start the NetBird service (install it with: sudo netbird service install): %w", err)
		}
		for i := 0; i < 20 && !a.running(); i++ {
			time.Sleep(500 * time.Millisecond)
		}
	}
	if p.Account != "" {
		if _, err := a.run(ctx, "profile", "select", p.Account); err != nil {
			return err
		}
	}
	ctx, cancel := context.WithTimeout(ctx, 40*time.Second)
	defer cancel()
	if _, err := a.run(ctx, "up"); err != nil {
		return fmt.Errorf("%w (if it needs a sign-in, run once in a terminal: netbird up)", err)
	}
	return nil
}

func (a Adapter) Down(ctx context.Context, _ vpn.Profile) error {
	if !a.running() {
		return nil
	}
	_, err := a.run(ctx, "down")
	return err
}

func (a Adapter) State(ctx context.Context, p vpn.Profile) (vpn.Info, error) {
	if _, err := a.bin(); err != nil {
		return vpn.Info{State: vpn.Off, Detail: err.Error()}, nil
	}
	if !a.running() {
		return vpn.Info{State: vpn.Off, Detail: "NetBird service is not running"}, nil
	}
	out, err := a.run(ctx, "status", "--json")
	if err != nil {
		if strings.Contains(err.Error(), "NeedsLogin") {
			return vpn.Info{State: vpn.NeedsInput, Detail: "sign in with: netbird up"}, nil
		}
		return vpn.Info{State: vpn.Off, Detail: err.Error()}, nil
	}
	return parse(out, p.Account)
}

func parse(out []byte, account string) (vpn.Info, error) {
	var s struct {
		IP          string `json:"netbirdIp"`
		FQDN        string `json:"fqdn"`
		ProfileName string `json:"profileName"`
		Management  struct {
			Connected bool `json:"connected"`
		} `json:"management"`
	}
	if i := bytes.IndexByte(out, '{'); i >= 0 {
		out = out[i:]
	}
	if err := json.Unmarshal(out, &s); err != nil {
		return vpn.Info{State: vpn.Failed}, fmt.Errorf("netbird status: %w", err)
	}
	if !s.Management.Connected || s.IP == "" {
		return vpn.Info{State: vpn.Off}, nil
	}
	if account != "" && s.ProfileName != "" && s.ProfileName != account {
		return vpn.Info{State: vpn.Off, Detail: "another profile is active"}, nil
	}
	info := vpn.Info{State: vpn.On, Detail: s.FQDN}
	if p, err := netip.ParsePrefix(s.IP); err == nil {
		info.Addrs = []netip.Addr{p.Addr()}
	} else if a, err := netip.ParseAddr(s.IP); err == nil {
		info.Addrs = []netip.Addr{a}
	}
	return info, nil
}

func (a Adapter) Choices(ctx context.Context) ([]vpn.Choice, error) {
	if !a.running() {
		return nil, errors.New("NetBird service is not running")
	}
	out, err := a.run(ctx, "profile", "list")
	if err != nil {
		return nil, err
	}
	return parseProfiles(out), nil
}

// parseProfiles reads lines such as "✓ default" or "✗ work".
func parseProfiles(out []byte) []vpn.Choice {
	var cs []vpn.Choice
	for _, line := range strings.Split(string(out), "\n") {
		l := strings.TrimLeft(strings.TrimSpace(line), "✓✗*-> \t")
		if l == "" || strings.Contains(l, ":") {
			continue
		}
		name := strings.Fields(l)[0]
		cs = append(cs, vpn.Choice{Value: name, Label: name})
	}
	return cs
}
