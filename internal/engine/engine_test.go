package engine

import (
	"context"
	"encoding/json"
	"net/netip"
	"strings"
	"testing"
)

func nets(ss ...string) []netip.Prefix {
	var out []netip.Prefix
	for _, s := range ss {
		out = append(out, netip.MustParsePrefix(s))
	}
	return out
}

func TestFindOverlaps(t *testing.T) {
	entries := []entry{
		{"work", nets("10.0.0.0/8", "0.0.0.0/1"), true},
		{"client", nets("10.20.0.0/16"), false}, // off: compared with live ones only
		{"lab", nets("172.16.0.0/12"), false},   // off and overlaps nothing live
		{"home", nets("192.168.1.0/24", "172.16.5.0/24"), false},
	}
	local := map[string][]netip.Prefix{"en0": nets("192.168.1.0/24")}
	got := findOverlaps(entries, local)
	want := []Overlap{
		{"work", "10.0.0.0/8", "client", "10.20.0.0/16", false},
		{"home", "192.168.1.0/24", "local network (en0)", "192.168.1.0/24", false},
	}
	if len(got) != len(want) {
		t.Fatalf("got %+v", got)
	}
	for i := range want {
		if got[i] != want[i] {
			t.Errorf("got %+v, want %+v", got[i], want[i])
		}
	}
}

// The app reads these lists directly, so they must never be null.
func TestReportListsAreNeverNull(t *testing.T) {
	dir := t.TempDir()
	e := &Engine{ConfigPath: dir + "/profiles.json"}
	r, err := e.Status(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	b, _ := json.Marshal(r)
	if strings.Contains(string(b), "null") {
		t.Fatalf("report has null lists: %s", b)
	}
}
