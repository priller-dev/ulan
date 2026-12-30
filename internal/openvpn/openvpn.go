// Package openvpn runs OpenVPN tunnels from .ovpn files. openvpn does login
// and encryption; it reports the network settings to our hook.
package openvpn

import (
	"context"
	"errors"
	"fmt"
	"net"
	"net/netip"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"syscall"

	"ulan/internal/runas"
	"ulan/internal/tunnel"
	"ulan/internal/vpn"
)

var paths = []string{"/opt/homebrew/sbin/openvpn", "/opt/homebrew/bin/openvpn", "/usr/local/sbin/openvpn", "/usr/local/bin/openvpn"}

type Adapter struct {
	Bin    string // empty: look in the usual places
	Self   string // our own executable, called back as the script
	Socket string // where the hook reaches the engine
	Dir    string // private directory for option files
}

// Options a config may not contain: they would run programs as root, hide
// the output we read, or detach openvpn from us.
var forbidden = map[string]bool{
	"plugin": true, "daemon": true, "log": true, "log-append": true, "management": true, "chroot": true,
	"user": true, "group": true, "cd": true, "writepid": true, "tls-verify": true, "ipchange": true,
	"learn-address": true, "client-connect": true, "client-disconnect": true, "auth-user-pass-verify": true,
	"route-pre-down": true, "status": true, "setenv-safe": true,
}

// readConfig checks a config and reports whether it asks for a user name.
func readConfig(path string) (needsUser bool, err error) {
	if !filepath.IsAbs(path) {
		return false, fmt.Errorf("%s: use a full path", path)
	}
	if strings.ContainsAny(path, `"'\`) {
		return false, errors.New("the config path cannot contain quotes or backslashes")
	}
	b, err := os.ReadFile(path)
	if err != nil {
		return false, err
	}
	if len(b) > 1<<20 {
		return false, errors.New("the config is too large")
	}
	block := ""
	for i, line := range strings.Split(string(b), "\n") {
		l := strings.TrimSpace(line)
		if block != "" {
			if strings.EqualFold(l, "</"+block+">") {
				block = ""
			}
			continue
		}
		if strings.HasPrefix(l, "<") && strings.HasSuffix(l, ">") {
			if block = strings.Trim(l, "<>"); block == "auth-user-pass" {
				needsUser = true
			}
			continue
		}
		if l == "" || l[0] == '#' || l[0] == ';' {
			continue
		}
		key := strings.ToLower(strings.TrimPrefix(strings.Fields(l)[0], "--"))
		if forbidden[key] {
			return false, fmt.Errorf("%s line %d: %q is not allowed here; remove that line", filepath.Base(path), i+1, key)
		}
		if key == "auth-user-pass" {
			needsUser = true
		}
	}
	return needsUser, nil
}

func (a Adapter) Validate(p vpn.Profile) error {
	if p.Config == "" {
		return errors.New("an .ovpn config file is required")
	}
	needsUser, err := readConfig(p.Config)
	if err != nil {
		return err
	}
	if needsUser && p.User == "" {
		return errors.New("this config logs in with a user name; add one")
	}
	if p.Check != "" {
		if _, _, err := net.SplitHostPort(p.Check); err != nil {
			return fmt.Errorf("check must be host:port: %w", err)
		}
	}
	return nil
}

func q(s string) string { return `"` + s + `"` }

// options come after the user's config, so they override it.
func (a Adapter) options(p vpn.Profile, token, authFile, askFile string) string {
	hookCmd := q("'" + a.Self + "' hook")
	lines := []string{
		"config " + q(p.Config),
		"route-noexec", "ifconfig-noexec", "script-security 2",
		"up " + hookCmd, "route-up " + hookCmd, "down " + hookCmd,
		"setenv ULAN_SOCKET " + q(a.Socket),
		"setenv ULAN_HOOK_TOKEN " + token,
		"remap-usr1 SIGTERM", // restarts end the process; the engine reconnects
		"connect-retry-max 3", "auth-retry none", "verb 3",
	}
	if authFile != "" {
		lines = append(lines, "auth-user-pass "+q(authFile))
	}
	if askFile != "" {
		lines = append(lines, "askpass "+q(askFile))
	}
	return strings.Join(lines, "\n") + "\n"
}

// Tool is the program this adapter runs, for the engine's checks.
func (a Adapter) Tool() (string, string) {
	if a.Bin != "" {
		return "openvpn", a.Bin
	}
	return "openvpn", runas.Find(paths...)
}

// Check runs openvpn --version.
func (a Adapter) Check(ctx context.Context) (string, string, string) {
	_, bin := a.Tool()
	return runas.VersionCheck(ctx, "openvpn", bin, "OpenVPN ")
}

func (a Adapter) Run(ctx context.Context, p vpn.Profile, h vpn.Host) error {
	bin := a.Bin
	if bin == "" {
		bin = runas.Find(paths...)
	}
	if bin == "" {
		return errors.New("openvpn is not installed; run: brew install openvpn")
	}
	for _, s := range []string{a.Self, a.Socket, a.Dir} {
		if strings.ContainsAny(s, `"'\`) {
			return fmt.Errorf("%s: paths with quotes or backslashes are not supported", s)
		}
	}
	password, keyPassword, err := tunnel.AskSecrets(ctx, p, h, p.KeyLocked)
	if err != nil {
		return err
	}
	h.SetState(vpn.Connecting, "logging in")
	t := tunnel.Start(ctx, p, h, hook)
	defer t.Close()

	var authFile, askFile string
	if p.User != "" {
		if authFile, err = tunnel.SecretFile(a.Dir, p.User+"\n"+password+"\n"); err != nil {
			return err
		}
		defer os.Remove(authFile)
	}
	if p.KeyLocked {
		if askFile, err = tunnel.SecretFile(a.Dir, keyPassword+"\n"); err != nil {
			return err
		}
		defer os.Remove(askFile)
	}
	opt, err := tunnel.SecretFile(a.Dir, a.options(p, t.Token, authFile, askFile))
	if err != nil {
		return err
	}
	defer os.Remove(opt)
	return t.Run(tunnel.Cmd{Bin: bin, Args: []string{"--config", opt}, Explain: explain, Wake: syscall.SIGUSR1})
}

// hook acts once routes are known; openvpn calls it for up and down as well.
func hook(t *tunnel.T, env map[string]string) error {
	if env["script_type"] != "route-up" {
		return nil
	}
	s, err := parseEnv(env)
	if err != nil {
		return t.Fail(err)
	}
	return t.Connected(s)
}

var ifaceRE = regexp.MustCompile(`^utun[0-9]+$`)

func addr4(s string) (netip.Addr, bool) {
	a, err := netip.ParseAddr(s)
	return a, err == nil && a.Is4()
}

func withMask(addr, mask string) (netip.Prefix, error) {
	a, ok1 := addr4(addr)
	m, ok2 := addr4(mask)
	if !ok1 || !ok2 {
		return netip.Prefix{}, fmt.Errorf("invalid network %q %q from the server", addr, mask)
	}
	ones, bits := net.IPMask(m.AsSlice()).Size()
	if bits == 0 {
		return netip.Prefix{}, fmt.Errorf("invalid netmask %q from the server", mask)
	}
	return netip.PrefixFrom(a, ones).Masked(), nil
}

// parseEnv reads the settings openvpn passes to its scripts. They come from
// the server, so everything is parsed strictly.
func parseEnv(env map[string]string) (vpn.Settings, error) {
	s := vpn.Settings{Interface: env["dev"]}
	if !ifaceRE.MatchString(s.Interface) {
		return s, fmt.Errorf("unexpected tunnel interface %q", s.Interface)
	}
	var ok bool
	if s.Address, ok = addr4(env["ifconfig_local"]); !ok {
		return s, errors.New("the server did not assign an IPv4 address")
	}
	if v := env["tun_mtu"]; v != "" {
		mtu, err := strconv.Atoi(v)
		if err != nil || mtu < 576 || mtu > 65535 {
			return s, fmt.Errorf("invalid MTU %q", v)
		}
		s.MTU = mtu
	}
	if a, ok := addr4(env["trusted_ip"]); ok {
		s.Server = a
	} else if a, ok := addr4(env["remote_1"]); ok {
		s.Server = a
	}
	// openvpn 2.6 and later use the first name; older versions the second.
	for _, k := range []string{"route_redirect_gateway_ipv4", "redirect_gateway"} {
		if v := env[k]; v != "" && v != "0" {
			s.Full = true
		}
	}
	if m := env["ifconfig_netmask"]; m != "" {
		p, err := withMask(env["ifconfig_local"], m)
		if err != nil {
			return s, err
		}
		s.Include = append(s.Include, p)
	}
	netGW := env["route_net_gateway"]
	for i := 1; i <= 10000; i++ {
		n, ok := env[fmt.Sprintf("route_network_%d", i)]
		if !ok {
			break
		}
		p, err := withMask(n, env[fmt.Sprintf("route_netmask_%d", i)])
		if err != nil {
			return s, err
		}
		if gw := env[fmt.Sprintf("route_gateway_%d", i)]; gw != "" && gw == netGW {
			s.Exclude = append(s.Exclude, p)
		} else if !slices.Contains(s.Include, p) {
			s.Include = append(s.Include, p)
		}
	}
	domains := map[string]bool{}
	addDNS := func(v string) {
		if a, ok := addr4(v); ok && !slices.Contains(s.DNS, a) {
			s.DNS = append(s.DNS, a)
		}
	}
	addDomain := func(d string) error {
		if !vpn.ValidDomain(d) {
			return fmt.Errorf("invalid domain %q", d)
		}
		if !domains[d] {
			domains[d] = true
			s.Domains = append(s.Domains, d)
		}
		return nil
	}
	for i := 1; i <= 10000; i++ {
		v, ok := env[fmt.Sprintf("foreign_option_%d", i)]
		if !ok {
			break
		}
		f := strings.Fields(v)
		if len(f) != 3 || f[0] != "dhcp-option" {
			continue
		}
		switch strings.ToUpper(f[1]) {
		case "DNS":
			addDNS(f[2])
		case "DOMAIN", "DOMAIN-SEARCH":
			if err := addDomain(f[2]); err != nil {
				return s, err
			}
		}
	}
	keys := make([]string, 0, len(env))
	for k := range env {
		keys = append(keys, k)
	}
	slices.Sort(keys)
	for _, k := range keys { // the newer --dns option
		switch {
		case strings.HasPrefix(k, "dns_server_") && strings.Contains(k, "_address_"):
			addDNS(env[k])
		case strings.HasPrefix(k, "dns_search_domain_"):
			if err := addDomain(env[k]); err != nil {
				return s, err
			}
		}
	}
	return s, nil
}

func explain(lines []string, err error) error {
	all := strings.ToLower(strings.Join(lines, "\n"))
	last := "no output"
	if len(lines) > 0 {
		last = lines[len(lines)-1]
	}
	for _, l := range lines {
		if strings.Contains(l, "Options error:") {
			return errors.New(l[strings.Index(l, "Options error:"):])
		}
	}
	switch {
	case strings.Contains(all, "auth_failed"):
		return fmt.Errorf("%w: wrong user name or password", vpn.ErrAuth)
	case strings.Contains(all, "private key password verification failed"):
		return fmt.Errorf("%w: wrong certificate password", vpn.ErrAuth)
	case strings.Contains(all, "cannot resolve host address"):
		return errors.New("cannot find the server; check its address and your internet connection")
	case err == nil:
		return fmt.Errorf("the VPN ended: %s", last)
	}
	return fmt.Errorf("openvpn: %w: %s", err, last)
}
