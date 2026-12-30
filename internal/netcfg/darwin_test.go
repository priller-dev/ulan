package netcfg

import (
	"bytes"
	"log/slog"
	"strings"
	"testing"

	"ulan/internal/logx"
)

// A route through an interface that is gone went with it; running route(8)
// for it only waits for a DNS lookup of the interface name.
func TestDeleteRouteOnGoneInterfaceRunsNothing(t *testing.T) {
	var out bytes.Buffer
	d := Darwin{Log: logx.New(&out, slog.LevelDebug)}
	if err := d.DeleteRoute("10.0.0.0/8", "utun-gone-9"); err != nil {
		t.Fatal(err)
	}
	if strings.Contains(out.String(), `"msg":"command"`) {
		t.Fatalf("ran a command: %s", out.String())
	}
}
