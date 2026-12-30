package main

import (
	"bytes"
	"strings"
	"testing"
)

const fixture = `{"time":"2026-12-24T10:00:00+05:00","level":"WARN","msg":"anomaly","check":"route_missing","vpn":"a","detail":"10.9.0.0/16 via utun9"}
{"time":"2026-12-24T10:00:01+05:00","level":"INFO","msg":"state","vpn":"b","state":"on"}
panic: something not JSON
`

func TestLogCommandFilters(t *testing.T) {
	run := func(o logOpts) []string {
		var b bytes.Buffer
		if err := printLog(&b, strings.NewReader(fixture), o); err != nil {
			t.Fatal(err)
		}
		return strings.Split(strings.TrimSpace(b.String()), "\n")
	}
	all := run(logOpts{n: 50})
	if len(all) != 3 {
		t.Fatalf("all: %q", all)
	}
	if !strings.HasPrefix(all[0], "10:00:00 WARN a anomaly ") || !strings.Contains(all[0], "check=route_missing") ||
		!strings.Contains(all[0], `detail="10.9.0.0/16 via utun9"`) {
		t.Fatalf("not readable: %q", all[0])
	}
	if got := run(logOpts{n: 50, anomalies: true}); len(got) != 1 || !strings.Contains(got[0], "route_missing") {
		t.Fatalf("anomalies: %q", got)
	}
	if got := run(logOpts{n: 50, vpn: "b"}); len(got) != 1 || !strings.Contains(got[0], "state=on") {
		t.Fatalf("vpn b: %q", got)
	}
	if got := run(logOpts{n: 1}); len(got) != 1 || got[0] != "panic: something not JSON" {
		t.Fatalf("last line: %q", got)
	}
}
