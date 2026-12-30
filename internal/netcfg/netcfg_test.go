package netcfg

import (
	"bytes"
	"errors"
	"log/slog"
	"net/netip"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"ulan/internal/logx"
	"ulan/internal/vpn"
)

type fake struct {
	routes map[string]string
	dns    map[string]bool
	gw     string
	failOn string
}

func newFake() *fake {
	return &fake{routes: map[string]string{}, dns: map[string]bool{}, gw: "192.168.1.1"}
}
func (f *fake) DefaultGateway() (string, error)          { return f.gw, nil }
func (f *fake) SetAddress(string, netip.Addr, int) error { return nil }
func (f *fake) AddRoute(d, v string) error {
	if d == f.failOn {
		return errors.New("boom")
	}
	if f.routes[d] != "" {
		return errExists
	}
	f.routes[d] = v
	return nil
}
func (f *fake) DeleteRoute(d, _ string) error { delete(f.routes, d); return nil }
func (f *fake) SetDNS(k string, _ []netip.Addr, _, _ []string) error {
	f.dns[k] = true
	return nil
}
func (f *fake) RemoveDNS(k string) error          { delete(f.dns, k); return nil }
func (f *fake) ProcessPath(int) string            { return "" }
func (f *fake) DNSPresent(k string) (bool, error) { return f.dns[k], nil }

func settings(iface string, nets ...string) vpn.Settings {
	s := vpn.Settings{Interface: iface, Address: netip.MustParseAddr("10.9.0.2"), Server: netip.MustParseAddr("203.0.113.5"),
		DNS: []netip.Addr{netip.MustParseAddr("10.0.0.53")}, Domains: []string{"corp.example"}}
	for _, n := range nets {
		s.Include = append(s.Include, netip.MustParsePrefix(n))
	}
	s.Full = len(nets) == 0
	return s
}

func (f *fake) clean(t *testing.T) {
	t.Helper()
	if len(f.routes)+len(f.dns) != 0 {
		t.Fatalf("left behind: %v %v", f.routes, f.dns)
	}
}

func TestApplyAndRollback(t *testing.T) {
	f := newFake()
	m, _ := New(t.TempDir(), f)
	if _, err := m.Apply("a", settings("utun5", "10.0.0.0/8")); err != nil {
		t.Fatal(err)
	}
	if f.routes["10.0.0.0/8"] != "utun5" || f.routes["203.0.113.5/32"] != "192.168.1.1" || len(f.dns) != 1 {
		t.Fatal(f.routes, f.dns)
	}
	f.gw = "172.16.0.1"
	if err := m.RefreshServerRoute("a"); err != nil || f.routes["203.0.113.5/32"] != "172.16.0.1" {
		t.Fatal(err, f.routes)
	}
	if err := m.Rollback("a"); err != nil {
		t.Fatal(err)
	}
	f.clean(t)
}

func TestFailureHalfwayUndoesEverything(t *testing.T) {
	f := newFake()
	f.failOn = "172.20.0.0/16"
	m, _ := New(t.TempDir(), f)
	if _, err := m.Apply("a", settings("utun5", "10.0.0.0/8", "172.20.0.0/16")); err == nil {
		t.Fatal("expected an error")
	}
	f.clean(t)
}

func TestCrashIsCleanedUpOnNextStart(t *testing.T) {
	f, dir := newFake(), t.TempDir()
	m, _ := New(dir, f)
	if _, err := m.Apply("a", settings("utun5")); err != nil {
		t.Fatal(err)
	}
	if _, err := New(dir, f); err != nil { // the first manager "crashed"
		t.Fatal(err)
	}
	f.clean(t)
}

func TestConflicts(t *testing.T) {
	f := newFake()
	m, _ := New(t.TempDir(), f)
	if _, err := m.Apply("a", settings("utun5", "10.0.0.0/8")); err != nil {
		t.Fatal(err)
	}
	if _, err := m.Apply("b", settings("utun6", "10.0.0.0/8")); err == nil || !strings.Contains(err.Error(), `"a"`) {
		t.Fatal(err)
	}
	if f.routes["10.0.0.0/8"] != "utun5" {
		t.Fatal("the refused VPN damaged the first one")
	}
	w, err := m.Apply("b", settings("utun6", "10.1.0.0/16"))
	if err != nil || len(w) != 1 {
		t.Fatal(w, err)
	}
}

func TestDamagedJournalIsReported(t *testing.T) {
	dir := t.TempDir()
	os.WriteFile(filepath.Join(dir, "journal.json"), []byte("{"), 0o600)
	if _, err := New(dir, newFake()); err == nil {
		t.Fatal("expected an error")
	}
}

func TestParseGateway(t *testing.T) {
	for in, want := range map[string]string{
		"   route to: default\n    gateway: 192.168.1.1\n  interface: en0\n": "192.168.1.1",
		"   route to: default\n  interface: utun3\n":                         "utun3",
	} {
		if got, err := parseGateway(in); err != nil || got != want {
			t.Errorf("got %q, %v", got, err)
		}
	}
	if _, err := parseGateway("route: writing to routing socket: not in table"); err == nil {
		t.Error("expected an error")
	}
}

func TestFullTunnelNeedsAServerAddress(t *testing.T) {
	f := newFake()
	m, _ := New(t.TempDir(), f)
	s := settings("utun5")
	s.Server = netip.Addr{}
	if _, err := m.Apply("a", s); err == nil {
		t.Fatal("expected an error")
	}
	f.clean(t)
}

func TestRouteTakenBySomeoneElse(t *testing.T) {
	f := newFake()
	f.routes["10.0.0.0/8"] = "utun3" // e.g. Tailscale
	m, _ := New(t.TempDir(), f)
	if _, err := m.Apply("a", settings("utun5", "10.0.0.0/8")); err == nil || !strings.Contains(err.Error(), "already routed") {
		t.Fatal(err)
	}
	if f.routes["10.0.0.0/8"] != "utun3" || len(f.routes) != 1 {
		t.Fatal(f.routes)
	}
}

func TestTemporaryServerRouteIsReplaced(t *testing.T) {
	f := newFake()
	f.routes["203.0.113.5/32"] = "cloned" // made by macOS for the connection
	m, _ := New(t.TempDir(), f)
	if _, err := m.Apply("a", settings("utun5")); err != nil {
		t.Fatal(err)
	}
	if f.routes["203.0.113.5/32"] != "192.168.1.1" {
		t.Fatalf("server route is %q", f.routes["203.0.113.5/32"])
	}
	if err := m.Rollback("a"); err != nil {
		t.Fatal(err)
	}
	f.clean(t)
}

func TestSharedServerRouteIsKept(t *testing.T) {
	f := newFake()
	m, _ := New(t.TempDir(), f)
	if _, err := m.Apply("a", settings("utun5", "10.1.0.0/16")); err != nil {
		t.Fatal(err)
	}
	if _, err := m.Apply("b", settings("utun6", "10.2.0.0/16")); err != nil {
		t.Fatal(err)
	}
	if f.routes["203.0.113.5/32"] != "192.168.1.1" {
		t.Fatal("the second VPN took over the first one's server route")
	}
}

func TestApplyLogsChanges(t *testing.T) {
	var b bytes.Buffer
	m, _ := New(t.TempDir(), newFake())
	m.Log = logx.New(&b, slog.LevelInfo)
	if _, err := m.Apply("a", settings("utun5", "10.0.0.0/8")); err != nil {
		t.Fatal(err)
	}
	if err := m.Rollback("a"); err != nil {
		t.Fatal(err)
	}
	out := b.String()
	changes, undos := strings.Count(out, `"msg":"net_change"`), strings.Count(out, `"msg":"net_undo"`)
	if changes == 0 || changes != undos || !strings.Contains(out, `"dst":"10.0.0.0/8"`) || !strings.Contains(out, `"kind":"route"`) {
		t.Fatalf("%d changes, %d undos:\n%s", changes, undos, out)
	}
}

// GlobalProtect servers can list 0.0.0.0/0 as excluded, meaning "everything
// else". That is already where other traffic goes, so no route is added.
func TestExcludingEverythingAddsNoRoute(t *testing.T) {
	f := newFake()
	m, _ := New(t.TempDir(), f)
	s := settings("utun9", "10.9.0.0/16")
	s.Exclude = []netip.Prefix{netip.MustParsePrefix("0.0.0.0/0"), netip.MustParsePrefix("192.0.2.0/24")}
	if _, err := m.Apply("a", s); err != nil {
		t.Fatal(err)
	}
	if _, ok := f.routes["0.0.0.0/0"]; ok {
		t.Fatal("added a route for the whole internet")
	}
	if f.routes["192.0.2.0/24"] != "192.168.1.1" {
		t.Fatalf("a real exclusion was dropped: %v", f.routes)
	}
}
