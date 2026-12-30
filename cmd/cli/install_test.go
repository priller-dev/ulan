package main

import (
	"strings"
	"testing"
)

func TestInstallUID(t *testing.T) {
	for _, c := range []struct {
		args    []string
		euid    int
		sudo    string
		want    int
		wantErr string
	}{
		{nil, 501, "", 0, "needs root"},
		{[]string{"-user", "501"}, 0, "", 501, ""},
		{[]string{"-user", "0"}, 0, "", 0, "your own user id"},
		{nil, 0, "502", 502, ""},
		{nil, 0, "", 0, "with sudo"},
	} {
		got, err := installUID(c.args, c.euid, c.sudo)
		if c.wantErr != "" {
			if err == nil || !strings.Contains(err.Error(), c.wantErr) {
				t.Errorf("%v: got %d, %v; want error %q", c.args, got, err, c.wantErr)
			}
			continue
		}
		if err != nil || got != c.want {
			t.Errorf("%v: got %d, %v; want %d", c.args, got, err, c.want)
		}
	}
}
