package main

import (
	"bytes"
	"strings"
	"testing"

	"ulan/internal/vpn"
)

func TestConfirmTrust(t *testing.T) {
	q := vpn.Question{Kind: vpn.TrustServer, Prompt: "trust?", Fingerprint: "pin-sha256:AAAA="}
	for in, want := range map[string]string{
		"y\n": q.Fingerprint, "YES\n": q.Fingerprint, " yes \n": q.Fingerprint,
		"\n": "", "n\n": "", "": "", "sure\n": "",
	} {
		var out bytes.Buffer
		if got := confirmTrust(&out, strings.NewReader(in), q); got != want {
			t.Errorf("%q → %q, want %q", in, got, want)
		}
		if !strings.Contains(out.String(), q.Fingerprint) || !strings.Contains(out.String(), "[y/N]") {
			t.Errorf("prompt lacks fingerprint or [y/N]: %q", out.String())
		}
	}
}
