package netbird

import (
	"testing"

	"ulan/internal/vpn"
)

func TestParse(t *testing.T) {
	on := `{"netbirdIp":"100.90.1.2/16","fqdn":"mac.netbird.cloud","profileName":"work","management":{"connected":true}}`
	if info, err := parse([]byte(on), "work"); err != nil || info.State != vpn.On || info.Addrs[0].String() != "100.90.1.2" {
		t.Fatal(info, err)
	}
	if info, _ := parse([]byte(on), "home"); info.State != vpn.Off {
		t.Fatal("wrong profile reported as on")
	}
	if info, _ := parse([]byte(`{"management":{"connected":false}}`), ""); info.State != vpn.Off {
		t.Fatal(info)
	}
}

func TestParseProfiles(t *testing.T) {
	cs := parseProfiles([]byte("Found 2 profiles:\n✓ default\n✗ work\n"))
	if len(cs) != 2 || cs[1].Value != "work" {
		t.Fatal(cs)
	}
}
