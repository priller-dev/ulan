package openvpn

import (
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"ulan/internal/vpn"
)

func env() map[string]string {
	return map[string]string{
		"script_type": "route-up", "dev": "utun9", "ifconfig_local": "10.8.0.6", "ifconfig_netmask": "255.255.255.0",
		"tun_mtu": "1500", "trusted_ip": "203.0.113.9", "route_net_gateway": "192.168.1.1",
		"route_network_1": "10.10.0.0", "route_netmask_1": "255.255.0.0", "route_gateway_1": "10.8.0.1",
		"route_network_2": "198.51.100.0", "route_netmask_2": "255.255.255.0", "route_gateway_2": "192.168.1.1",
		"foreign_option_1": "dhcp-option DNS 10.10.0.53", "foreign_option_2": "dhcp-option DOMAIN corp.example",
		"dns_server_0_address_0": "10.10.0.54", "dns_search_domain_0": "lab.example",
	}
}

func TestParseEnv(t *testing.T) {
	s, err := parseEnv(env())
	if err != nil {
		t.Fatal(err)
	}
	if s.Full || len(s.Include) != 2 || len(s.Exclude) != 1 || len(s.DNS) != 2 || len(s.Domains) != 2 || s.Server.String() != "203.0.113.9" {
		t.Fatalf("%+v", s)
	}
	for _, k := range []string{"route_redirect_gateway_ipv4", "redirect_gateway"} {
		e := env()
		e[k] = "2"
		if s, _ := parseEnv(e); !s.Full {
			t.Fatalf("%s ignored", k)
		}
	}
}

func TestParseEnvRefusesBadServerData(t *testing.T) {
	for k, v := range map[string]string{"dev": "en0", "ifconfig_local": "x", "route_netmask_1": "255.0.255.0", "foreign_option_2": "dhcp-option DOMAIN a;b"} {
		e := env()
		e[k] = v
		if _, err := parseEnv(e); err == nil {
			t.Errorf("%s=%q was accepted", k, v)
		}
	}
}

func TestReadConfig(t *testing.T) {
	dir := t.TempDir()
	write := func(s string) string {
		p := filepath.Join(dir, "c.ovpn")
		os.WriteFile(p, []byte(s), 0o600)
		return p
	}
	if needs, err := readConfig(write("client\nremote vpn.example.com 1194\nauth-user-pass\n<ca>\nplugin inside a block is data\n</ca>\n")); err != nil || !needs {
		t.Fatal(needs, err)
	}
	if _, err := readConfig(write("client\n--plugin /tmp/evil.so\n")); err == nil {
		t.Fatal("plugin was accepted")
	}
	if err := (Adapter{}).Validate(vpn.Profile{Config: write("client\nauth-user-pass\n")}); err == nil {
		t.Fatal("missing user was accepted")
	}
}

func TestOptionsOverrideTheConfig(t *testing.T) {
	o := Adapter{Self: "/x/app", Socket: "/s"}.options(vpn.Profile{Config: "/c.ovpn"}, "tok", "/auth", "")
	if !strings.HasPrefix(o, `config "/c.ovpn"`+"\n") || !strings.Contains(o, `up "'/x/app' hook"`) || !strings.Contains(o, `auth-user-pass "/auth"`) {
		t.Fatal(o)
	}
}

func TestExplain(t *testing.T) {
	if err := explain([]string{"AUTH: Received control message: AUTH_FAILED"}, errors.New("exit 1")); !errors.Is(err, vpn.ErrAuth) {
		t.Error(err)
	}
}
