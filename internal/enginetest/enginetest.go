// Package enginetest has fakes for testing the engine and its clients.
// Only tests import it.
package enginetest

import (
	"context"
	"io"
	"log/slog"
	"net/netip"
	"testing"
	"time"

	"ulan/internal/engine"
	"ulan/internal/logx"
	"ulan/internal/netcfg"
	"ulan/internal/vpn"
)

// System is a netcfg.System that changes nothing.
type System struct{}

func (System) DefaultGateway() (string, error)                       { return "192.0.2.1", nil }
func (System) SetAddress(string, netip.Addr, int) error              { return nil }
func (System) AddRoute(string, string) error                         { return nil }
func (System) DeleteRoute(string, string) error                      { return nil }
func (System) SetDNS(string, []netip.Addr, []string, []string) error { return nil }
func (System) RemoveDNS(string) error                                { return nil }
func (System) DNSPresent(string) (bool, error)                       { return true, nil }
func (System) ProcessPath(int) string                                { return "" }

// Tunnel runs F for each connection attempt.
type Tunnel struct {
	F                  func(ctx context.Context, p vpn.Profile, h vpn.Host) error
	ToolName, ToolPath string // what Tool reports
	CheckStatus        string // what Check reports; "" is ok
	CheckDetail        string
	CheckFix           string
}

func (t Tunnel) Check(context.Context) (string, string, string) {
	return okOr(t.CheckStatus), t.CheckDetail, t.CheckFix
}

func okOr(s string) string {
	if s == "" {
		return "ok"
	}
	return s
}

func (t Tunnel) Tool() (string, string) { return t.ToolName, t.ToolPath }

func (Tunnel) Validate(vpn.Profile) error { return nil }
func (t Tunnel) Run(ctx context.Context, p vpn.Profile, h vpn.Host) error {
	return t.F(ctx, p, h)
}

// Service is a vpn.Service whose Up returns UpErr and which is then on.
type Service struct {
	UpErr              error
	ToolName, ToolPath string // what Tool reports
	CheckStatus        string // what Check reports; "" is ok
	CheckDetail        string
	CheckFix           string
}

func (s Service) Check(context.Context) (string, string, string) {
	return okOr(s.CheckStatus), s.CheckDetail, s.CheckFix
}

func (s Service) Tool() (string, string) { return s.ToolName, s.ToolPath }

func (Service) Validate(vpn.Profile) error                    { return nil }
func (s Service) Up(context.Context, vpn.Profile) error       { return s.UpErr }
func (Service) Down(context.Context, vpn.Profile) error       { return nil }
func (Service) Choices(context.Context) ([]vpn.Choice, error) { return nil, nil }
func (Service) State(context.Context, vpn.Profile) (vpn.Info, error) {
	return vpn.Info{State: vpn.On}, nil
}

// New returns an engine logging to w, with tunnel type "tun" and service type
// "svc", and one profile of each, named "t" and "s".
func New(t *testing.T, w io.Writer, tun Tunnel, svc Service) *engine.Engine {
	t.Helper()
	dir := t.TempDir()
	net, err := netcfg.New(dir, System{})
	if err != nil {
		t.Fatal(err)
	}
	e := &engine.Engine{
		Net:        net,
		Tunnels:    map[string]vpn.Tunnel{"tun": tun},
		Services:   map[string]vpn.Service{"svc": svc},
		ConfigPath: dir + "/profiles.json",
		KnownPath:  dir + "/known.json",
		Log:        logx.New(w, slog.LevelDebug),
		Backoff:    time.Millisecond,
	}
	for _, p := range []vpn.Profile{{Name: "t", Type: "tun"}, {Name: "s", Type: "svc"}} {
		if err := e.SaveProfile(p, ""); err != nil {
			t.Fatal(err)
		}
	}
	return e
}
