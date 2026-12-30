package netcfg

import (
	"net/netip"
	"testing"
	"time"

	"ulan/internal/routes"
)

// snapshotOf is the routing table as the fake system holds it.
func snapshotOf(f *fake) routes.Snapshot {
	var s routes.Snapshot
	for dst, via := range f.routes {
		iface := via
		if _, err := netip.ParseAddr(via); err == nil {
			iface = "en0"
		}
		s.Routes = append(s.Routes, routes.Route{Dst: netip.MustParsePrefix(dst), Iface: iface})
	}
	return s
}

func settled(string) (bool, bool) { return true, true }

func applied(t *testing.T) (*fake, *Manager) {
	t.Helper()
	f := newFake()
	m, _ := New(t.TempDir(), f)
	if _, err := m.Apply("a", settings("utun9", "10.9.0.0/16")); err != nil {
		t.Fatal(err)
	}
	return f, m
}

func checks(ps []Problem) map[string]int {
	n := map[string]int{}
	for _, p := range ps {
		n[p.Check]++
	}
	return n
}

func TestVerifyAllPresent(t *testing.T) {
	f, m := applied(t)
	if ps := m.Verify(snapshotOf(f), settled); len(ps) != 0 {
		t.Fatalf("problems: %v", ps)
	}
}

func TestVerifyFindsMissingRoute(t *testing.T) {
	f, m := applied(t)
	delete(f.routes, "10.9.0.0/16")
	ps := m.Verify(snapshotOf(f), settled)
	if len(ps) != 1 || ps[0].Check != "route_missing" || ps[0].Owner != "a" {
		t.Fatalf("problems: %v", ps)
	}
}

func TestVerifyRouteOnWrongInterface(t *testing.T) {
	f, m := applied(t)
	f.routes["10.9.0.0/16"] = "utun3"
	if n := checks(m.Verify(snapshotOf(f), settled)); n["route_missing"] != 1 {
		t.Fatalf("problems: %v", n)
	}
}

func TestVerifyOrphan(t *testing.T) {
	f, m := applied(t)
	delete(f.routes, "10.9.0.0/16")
	n := checks(m.Verify(snapshotOf(f), func(string) (bool, bool) { return false, false }))
	if n["orphan_change"] == 0 || n["route_missing"] != 0 {
		t.Fatalf("problems: %v", n)
	}
}

func TestVerifySkipsUnsettled(t *testing.T) {
	f, m := applied(t)
	delete(f.routes, "10.9.0.0/16")
	if ps := m.Verify(snapshotOf(f), func(string) (bool, bool) { return true, false }); len(ps) != 0 {
		t.Fatalf("problems while still connecting: %v", ps)
	}
}

func TestVerifyDNSMissing(t *testing.T) {
	f, m := applied(t)
	clear(f.dns)
	if n := checks(m.Verify(snapshotOf(f), settled)); n["dns_missing"] != 1 {
		t.Fatalf("problems: %v", n)
	}
}

// blockingDNS answers DNSPresent only when released.
type blockingDNS struct {
	*fake
	entered, release chan struct{}
}

func (b blockingDNS) DNSPresent(string) (bool, error) {
	b.entered <- struct{}{}
	<-b.release
	return true, nil
}

func TestVerifyDoesNotBlockChanges(t *testing.T) {
	f := newFake()
	b := blockingDNS{f, make(chan struct{}), make(chan struct{})}
	m, _ := New(t.TempDir(), b)
	if _, err := m.Apply("a", settings("utun9", "10.9.0.0/16")); err != nil {
		t.Fatal(err)
	}
	go m.Verify(snapshotOf(f), settled)
	<-b.entered // Verify is waiting on a slow DNS read
	done := make(chan error)
	go func() { done <- m.Rollback("a") }()
	select {
	case err := <-done:
		if err != nil {
			t.Fatal(err)
		}
	case <-time.After(time.Second):
		t.Fatal("a slow DNS read blocked disconnecting")
	}
	close(b.release)
}
