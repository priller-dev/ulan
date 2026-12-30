package engine

import (
	"context"
	"slices"
	"strings"
	"time"

	"ulan/internal/vpn"
)

// Check is one thing Doctor looked at.
type Check struct {
	Name   string   `json:"name"`             // the program, e.g. "openconnect"
	Status string   `json:"status"`           // ok, missing (no VPN needs it), failed, or login
	Detail string   `json:"detail,omitempty"` // the path or version when ok, else what is wrong
	Fix    string   `json:"fix,omitempty"`
	Types  []string `json:"types,omitempty"`     // VPN types this program serves
	Needed []string `json:"needed_by,omitempty"` // saved VPNs that use it
}

var fixes = map[string]string{
	"openconnect": "brew install openconnect",
	"openvpn":     "brew install openvpn",
	"tailscale":   "install the Tailscale app from tailscale.com",
	"netbird":     "brew install netbird",
}

// Doctor checks each program the VPN types run, once per program: whether it
// is installed and, if the adapter can tell, whether it works. A missing
// program is a failure only when a saved VPN needs it.
func (e *Engine) Doctor() ([]Check, error) {
	profiles, err := e.Profiles()
	if err != nil {
		return nil, err
	}
	byName := map[string]*Check{}
	checker := map[string]vpn.Checked{}
	add := func(typ string, a any) {
		l, ok := a.(vpn.Located)
		if !ok {
			return
		}
		name, path := l.Tool()
		if name == "" {
			return
		}
		c := byName[name]
		if c == nil {
			c = &Check{Name: name, Status: "ok", Detail: path}
			if path == "" {
				c.Status, c.Detail, c.Fix = "missing", "", fixes[name]
			} else if ch, ok := a.(vpn.Checked); ok {
				checker[name] = ch
			}
			byName[name] = c
		}
		c.Types = append(c.Types, typ)
		for _, p := range profiles {
			if p.Type == typ && !slices.Contains(c.Needed, p.Name) {
				c.Needed = append(c.Needed, p.Name)
			}
		}
	}
	for typ, t := range e.Tunnels {
		add(typ, t)
	}
	for typ, s := range e.Services {
		add(typ, s)
	}
	for name, ch := range checker {
		ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		status, detail, fix := ch.Check(ctx)
		cancel()
		c := byName[name]
		if status != "ok" || detail != "" {
			c.Detail = detail
		}
		c.Status, c.Fix = status, fix
	}
	out := make([]Check, 0, len(byName))
	for _, c := range byName {
		if c.Status == "missing" && len(c.Needed) > 0 {
			c.Status = "failed"
		}
		slices.Sort(c.Needed)
		slices.Sort(c.Types)
		out = append(out, *c)
	}
	slices.SortFunc(out, func(a, b Check) int { return strings.Compare(a.Name, b.Name) })
	return out, nil
}
