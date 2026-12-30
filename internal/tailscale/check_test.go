package tailscale

import (
	"errors"
	"testing"
)

func TestCheckState(t *testing.T) {
	for _, c := range []struct {
		out  string
		err  error
		want string
	}{
		{`{"BackendState":"Running"}`, nil, "ok"},
		{`{"BackendState":"Stopped"}`, nil, "ok"},
		{`{"BackendState":"NeedsLogin"}`, nil, "login"},
		{`{"BackendState":"NeedsMachineAuth"}`, nil, "login"},
		{``, errors.New("no daemon"), "failed"},
		{`{`, nil, "failed"},
	} {
		if got, _, fix := checkState([]byte(c.out), c.err); got != c.want || (got != "ok" && fix == "") {
			t.Errorf("%q %v: got %s fix %q, want %s", c.out, c.err, got, fix, c.want)
		}
	}
}
