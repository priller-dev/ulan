package openconnect

import (
	"errors"
	"strings"
	"testing"

	"ulan/internal/vpn"
)

func env() map[string]string {
	return map[string]string{
		"TUNDEV": "utun7", "INTERNAL_IP4_ADDRESS": "10.9.0.2", "INTERNAL_IP4_MTU": "1400", "VPNGATEWAY": "203.0.113.5",
		"INTERNAL_IP4_DNS": "10.0.0.53 10.0.0.54", "CISCO_DEF_DOMAIN": "corp.example", "CISCO_SPLIT_DNS": "corp.example,lab.example",
		"CISCO_SPLIT_INC": "2", "CISCO_SPLIT_INC_0_ADDR": "10.0.0.0", "CISCO_SPLIT_INC_0_MASKLEN": "8",
		"CISCO_SPLIT_INC_1_ADDR": "172.20.0.0", "CISCO_SPLIT_INC_1_MASKLEN": "16",
	}
}

func TestParseEnv(t *testing.T) {
	s, err := parseEnv(env())
	if err != nil || s.Full || len(s.Include) != 2 || len(s.DNS) != 2 || len(s.Domains) != 2 || s.MTU != 1400 {
		t.Fatalf("%+v %v", s, err)
	}
}

func TestParseEnvRefusesBadServerData(t *testing.T) {
	for k, v := range map[string]string{
		"TUNDEV": "en0", "INTERNAL_IP4_ADDRESS": "x", "INTERNAL_IP4_MTU": "9; rm", "INTERNAL_IP4_DNS": "a",
		"CISCO_DEF_DOMAIN": "a\nremove", "CISCO_SPLIT_INC": "-1", "CISCO_SPLIT_INC_0_MASKLEN": "99",
	} {
		e := env()
		e[k] = v
		if _, err := parseEnv(e); err == nil {
			t.Errorf("%s=%q was accepted", k, v)
		}
	}
}

func TestOptions(t *testing.T) {
	got := Adapter{Protocol: "gp", Self: "/a b/x"}.options(vpn.Profile{User: "me", Cert: "/c.p12"}, "s3cret")
	want := "protocol=gp\nuser=me\ncertificate=/c.p12\nkey-password=s3cret\nscript='/a b/x' hook\npasswd-on-stdin\nnon-inter\n"
	if got != want {
		t.Fatalf("got:\n%s", got)
	}
}

func TestExplain(t *testing.T) {
	if err := explain([]string{"Login failed."}, errors.New("exit 2")); !errors.Is(err, vpn.ErrAuth) {
		t.Error(err)
	}
	lines := []string{"Certificate from VPN server failed verification.", "To trust this server, add --servercert pin-sha256:AbC="}
	if err := explain(lines, errors.New("exit 1")); errors.Is(err, vpn.ErrAuth) || !strings.Contains(err.Error(), "pin-sha256:AbC=") {
		t.Error(err)
	}
}

// Wi-Fi off: openconnect cannot find the server, then says it could not
// complete authentication. That is no wrong password.
func TestExplainUnreachable(t *testing.T) {
	lines := []string{
		"POST https://vpn.example/global-protect/prelogin.esp",
		"getaddrinfo failed for host 'vpn.example': nodename nor servname provided, or not known",
		"Failed to open HTTPS connection to vpn.example",
		"Failed to complete authentication",
	}
	err := explain(lines, errors.New("exit status 1"))
	if errors.Is(err, vpn.ErrAuth) || !errors.Is(err, vpn.ErrUnreachable) {
		t.Fatal(err)
	}
}
