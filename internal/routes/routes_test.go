package routes

import (
	"net/netip"
	"slices"
	"testing"
)

func TestTakeReadsTheRealTable(t *testing.T) {
	if _, err := Take(); err != nil {
		t.Fatal(err)
	}
}

func p(s string) netip.Prefix { return netip.MustParsePrefix(s) }

func TestVia(t *testing.T) {
	s := Snapshot{
		Addrs: map[string][]netip.Prefix{"utun4": {p("100.70.1.2/32")}, "en0": {p("192.168.1.5/24")}},
		Routes: []Route{
			{p("100.64.0.0/10"), "utun4"}, {p("100.100.100.100/32"), "utun4"}, {p("100.70.1.2/32"), "utun4"},
			{p("224.0.0.0/4"), "utun4"}, {p("10.20.0.0/16"), "utun4"}, {p("10.20.0.0/16"), "utun4"},
			{p("192.168.1.0/24"), "en0"}, {p("128.0.0.0/1"), "utun4"}, {p("169.254.0.0/16"), "utun4"},
		},
	}
	got := s.Via("utun4")
	want := []netip.Prefix{p("10.20.0.0/16"), p("100.64.0.0/10"), p("128.0.0.0/1")}
	if !slices.Equal(got, want) {
		t.Fatal(got)
	}
	if s.IfaceOf(netip.MustParseAddr("100.70.1.2")) != "utun4" {
		t.Fatal("interface not found")
	}
	if l := s.Local(); len(l) != 1 || l["en0"][0] != p("192.168.1.0/24") {
		t.Fatal(l)
	}
}
