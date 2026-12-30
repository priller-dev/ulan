// Package tailscale controls an installed Tailscale. It never touches routes.
package tailscale

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/netip"
	"regexp"
	"strings"
	"time"

	"ulan/internal/runas"
	"ulan/internal/vpn"
)

var paths = []string{
	"/Applications/Tailscale.app/Contents/MacOS/Tailscale",
	"/opt/homebrew/bin/tailscale",
	"/usr/local/bin/tailscale",
}

// Adapter runs the Tailscale command as the user, because the macOS app only
// accepts its own user.
type Adapter struct {
	User runas.User
	Bin  string // empty: look in the usual places
}

func (Adapter) Validate(vpn.Profile) error { return nil }

// Tool is the program this adapter runs, for the engine's checks.
func (a Adapter) Tool() (string, string) {
	if a.Bin != "" {
		return "tailscale", a.Bin
	}
	return "tailscale", runas.Find(paths...)
}

func (a Adapter) run(ctx context.Context, args ...string) ([]byte, error) {
	bin := a.Bin
	if bin == "" {
		bin = runas.Find(paths...)
	}
	if bin == "" {
		return nil, errors.New("Tailscale is not installed")
	}
	out, err := a.User.Run(ctx, []string{"TAILSCALE_BE_CLI=1"}, bin, args...)
	if err != nil {
		return out, fmt.Errorf("tailscale %s: %w", args[0], err)
	}
	return out, nil
}

// Check asks the Tailscale service for its state, as the user.
func (a Adapter) Check(ctx context.Context) (string, string, string) {
	out, err := a.run(ctx, "status", "--json")
	return checkState(out, err)
}

// checkState reads tailscale status --json: a running or stopped service
// works; one that needs a login is "login".
func checkState(out []byte, err error) (status, detail, fix string) {
	var s struct{ BackendState string }
	if err != nil || json.Unmarshal(out, &s) != nil || s.BackendState == "" {
		return "failed", "Tailscale isn't running", "open the Tailscale app"
	}
	switch s.BackendState {
	case "NeedsLogin", "NeedsMachineAuth":
		return "login", "not logged in", "open Tailscale and log in"
	}
	return "ok", strings.ToLower(s.BackendState), ""
}

func (a Adapter) Up(ctx context.Context, p vpn.Profile) error {
	if p.Account != "" {
		if _, err := a.run(ctx, "switch", p.Account); err != nil {
			return err
		}
	}
	// No flags: with any flag, Tailscale refuses to start if a setting was
	// changed in its app. The time limit is ours instead.
	ctx, cancel := context.WithTimeout(ctx, 20*time.Second)
	defer cancel()
	_, err := a.run(ctx, "up")
	if ctx.Err() != nil {
		return errors.New("Tailscale did not connect within 20 seconds; open the Tailscale app to check its login")
	}
	return err
}

func (a Adapter) Down(ctx context.Context, _ vpn.Profile) error {
	_, err := a.run(ctx, "down")
	return err
}

func (a Adapter) State(ctx context.Context, p vpn.Profile) (vpn.Info, error) {
	out, err := a.run(ctx, "status", "--json")
	if err != nil {
		return vpn.Info{State: vpn.Off, Detail: err.Error()}, nil
	}
	info, current, err := parse(out)
	if err != nil || p.Account == "" || info.State == vpn.Off || current[p.Account] {
		return info, err
	}
	// The account may be a profile ID, which only the list shows.
	if out, err := a.run(ctx, "switch", "--list"); err == nil {
		for _, r := range parseList(out) {
			if r.current && r.id == p.Account {
				return info, nil
			}
		}
	}
	return vpn.Info{State: vpn.Off, Detail: "another account is active"}, nil
}

// parse returns the state and the names that identify the current account.
func parse(out []byte) (vpn.Info, map[string]bool, error) {
	var s struct {
		BackendState   string
		TailscaleIPs   []string
		Self           *struct{ UserID int64 }
		User           map[string]struct{ LoginName string }
		CurrentTailnet *struct{ Name string }
	}
	if err := json.Unmarshal(out, &s); err != nil {
		return vpn.Info{State: vpn.Failed}, nil, fmt.Errorf("tailscale status: %w", err)
	}
	current := map[string]bool{}
	info := vpn.Info{State: vpn.Off}
	if s.CurrentTailnet != nil {
		current[s.CurrentTailnet.Name] = true
		info.Detail = s.CurrentTailnet.Name
	}
	if s.Self != nil {
		current[s.User[fmt.Sprint(s.Self.UserID)].LoginName] = true
	}
	for _, ip := range s.TailscaleIPs {
		if a, err := netip.ParseAddr(ip); err == nil && a.Is4() {
			info.Addrs = append(info.Addrs, a)
		}
	}
	switch s.BackendState {
	case "Running":
		info.State = vpn.On
	case "Starting":
		info.State = vpn.Connecting
	case "NeedsLogin", "NeedsMachineAuth":
		info.State, info.Detail = vpn.NeedsInput, "sign in using the Tailscale app"
	default:
		info.Detail = ""
	}
	return info, current, nil
}

type row struct {
	id, tailnet, account string
	current              bool
}

var columns = regexp.MustCompile(`\s{2,}`)

func parseList(out []byte) []row {
	var rows []row
	for i, line := range strings.Split(strings.TrimSpace(string(out)), "\n") {
		f := columns.Split(strings.TrimSpace(line), -1)
		if i == 0 || len(f) < 3 {
			continue
		}
		r := row{id: f[0], tailnet: f[1], account: strings.TrimSuffix(f[2], "*")}
		r.current = r.account != f[2]
		rows = append(rows, r)
	}
	return rows
}

func (a Adapter) Choices(ctx context.Context) ([]vpn.Choice, error) {
	out, err := a.run(ctx, "switch", "--list")
	if err != nil {
		return nil, err
	}
	rows := parseList(out)
	count := map[string]int{}
	for _, r := range rows {
		count[r.tailnet]++
	}
	var cs []vpn.Choice
	for _, r := range rows {
		value := r.tailnet
		if count[r.tailnet] > 1 {
			value = r.id
		}
		label := r.account
		if r.tailnet != r.account {
			label += " · " + r.tailnet
		}
		cs = append(cs, vpn.Choice{Value: value, Label: label})
	}
	return cs, nil
}
