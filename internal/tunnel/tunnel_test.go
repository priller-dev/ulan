package tunnel

import (
	"net/netip"
	"slices"
	"testing"

	"ulan/internal/vpn"
)

func ps(ss ...string) []netip.Prefix {
	var out []netip.Prefix
	for _, s := range ss {
		out = append(out, netip.MustParsePrefix(s))
	}
	return out
}

func TestAdjustSplit(t *testing.T) {
	server := vpn.Settings{
		Full: true, Include: ps("10.8.0.0/24", "10.0.0.0/8", "0.0.0.0/1"),
		DNS: []netip.Addr{netip.MustParseAddr("1.1.1.1"), netip.MustParseAddr("10.0.0.3")},
	}
	p := vpn.Profile{Traffic: vpn.Split, ExtraRoutes: []string{"203.0.113.7/32", "10.0.0.0/8"}}
	s, w := Adjust(p, server)
	if s.Full || !slices.Equal(s.Include, ps("10.8.0.0/24", "10.0.0.0/8", "203.0.113.7/32")) {
		t.Fatalf("%+v", s)
	}
	if len(s.DNS) != 1 || s.DNS[0].String() != "10.0.0.3" || len(w) != 1 {
		t.Fatalf("%v %v", s.DNS, w)
	}
	if server.Include[2].Bits() != 1 {
		t.Fatal("the server's settings were changed in place")
	}
}

func TestAdjustSplitWithNothingLeft(t *testing.T) {
	if _, w := Adjust(vpn.Profile{Traffic: vpn.Split}, vpn.Settings{Full: true}); len(w) != 2 {
		t.Fatal(w)
	}
}

func TestAdjustAllTrafficKeepsServerChoice(t *testing.T) {
	s, w := Adjust(vpn.Profile{ExtraRoutes: []string{"192.0.2.0/24"}}, vpn.Settings{Full: true, DNS: []netip.Addr{netip.MustParseAddr("1.1.1.1")}})
	if !s.Full || len(s.DNS) != 1 || len(s.Include) != 1 || len(w) != 0 {
		t.Fatalf("%+v %v", s, w)
	}
}
