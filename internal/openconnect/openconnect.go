// Package openconnect runs GlobalProtect and Fortinet tunnels. openconnect
// does login and encryption; it reports the network settings to our hook.
package openconnect

import (
	"context"
	"errors"
	"fmt"
	"net"
	"net/netip"
	"os"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
	"syscall"

	"ulan/internal/runas"
	"ulan/internal/tunnel"
	"ulan/internal/vpn"
)

var paths = []string{"/opt/homebrew/bin/openconnect", "/usr/local/bin/openconnect"}

type Adapter struct {
	Protocol string // gp or fortinet
	Bin      string // empty: look in the usual places
	Self     string // our own executable, called back as the script
	Socket   string // where the hook reaches the engine
	Dir      string // private directory for option files
}

func (a Adapter) Validate(p vpn.Profile) error {
	if p.Server == "" {
		return errors.New("server is required")
	}
	if strings.ContainsAny(p.Server, " \t") {
		return errors.New("server cannot contain spaces")
	}
	if p.User == "" && p.Cert == "" {
		return errors.New("set a user, a certificate, or both")
	}
	for _, f := range []string{p.Cert, p.Key} {
		if f != "" && !filepath.IsAbs(f) {
			return fmt.Errorf("%s: use a full path", f)
		}
	}
	return validCheck(p.Check)
}

func validCheck(c string) error {
	if c == "" {
		return nil
	}
	if _, _, err := net.SplitHostPort(c); err != nil {
		return fmt.Errorf("check must be host:port: %w", err)
	}
	return nil
}

func keyLocked(p vpn.Profile) bool {
	ext := strings.ToLower(filepath.Ext(p.Cert))
	return p.KeyLocked || ext == ".p12" || ext == ".pfx"
}

func (a Adapter) options(p vpn.Profile, keyPassword string) string {
	var b strings.Builder
	set := func(k, v string) {
		if v != "" {
			b.WriteString(k + "=" + v + "\n")
		}
	}
	set("protocol", a.Protocol)
	set("user", p.User)
	set("certificate", p.Cert)
	set("sslkey", p.Key)
	set("key-password", keyPassword)
	set("authgroup", p.Gateway)
	set("servercert", p.ServerCert)
	set("script", "'"+strings.ReplaceAll(a.Self, "'", `'\''`)+"' hook")
	if p.User != "" {
		b.WriteString("passwd-on-stdin\n")
	}
	b.WriteString("non-inter\n")
	return b.String()
}

// Tool is the program this adapter runs, for the engine's checks.
func (a Adapter) Tool() (string, string) {
	if a.Bin != "" {
		return "openconnect", a.Bin
	}
	return "openconnect", runas.Find(paths...)
}

// Check runs openconnect --version.
func (a Adapter) Check(ctx context.Context) (string, string, string) {
	_, bin := a.Tool()
	return runas.VersionCheck(ctx, "openconnect", bin, "OpenConnect version")
}

func (a Adapter) Run(ctx context.Context, p vpn.Profile, h vpn.Host) error {
	bin := a.Bin
	if bin == "" {
		bin = runas.Find(paths...)
	}
	if bin == "" {
		return errors.New("openconnect is not installed; run: brew install openconnect")
	}
	password, keyPassword, err := tunnel.AskSecrets(ctx, p, h, keyLocked(p))
	if err != nil {
		return err
	}
	for retried := false; ; retried = true {
		err := a.runOnce(ctx, bin, p, h, password, keyPassword)
		var u untrusted
		if retried || !errors.As(err, &u) {
			return err
		}
		// An unknown or changed certificate: only the user may trust it.
		answer, aerr := h.Ask(ctx, trustQuestion(p, u.pin))
		if aerr != nil {
			return aerr
		}
		if answer != u.pin {
			return err
		}
		if err := h.TrustServer(u.pin); err != nil {
			return err
		}
		p.ServerCert = u.pin
	}
}

func trustQuestion(p vpn.Profile, pin string) vpn.Question {
	prompt := "macOS doesn't trust this server's certificate. If this is your company's VPN server " +
		"(" + p.Server + "), trust it once and it will be remembered."
	if p.ServerCert != "" {
		prompt = "This server's certificate has changed since you trusted it. That's normal when your " +
			"company renews it, but it is also what an impostor server looks like. If you are not sure, " +
			"ask your admin before trusting it."
	}
	return vpn.Question{Kind: vpn.TrustServer, Prompt: prompt, Fingerprint: pin}
}

func (a Adapter) runOnce(ctx context.Context, bin string, p vpn.Profile, h vpn.Host, password, keyPassword string) error {
	h.SetState(vpn.Connecting, "logging in")
	t := tunnel.Start(ctx, p, h, hook)
	defer t.Close()

	// Options go in a private file, so secrets never show up in process lists.
	opt, err := tunnel.SecretFile(a.Dir, a.options(p, keyPassword))
	if err != nil {
		return err
	}
	defer os.Remove(opt)
	c := tunnel.Cmd{
		Bin: bin, Args: []string{"--config", opt, p.Server}, Explain: explain, Wake: syscall.SIGUSR2,
		Env: []string{"ULAN_SOCKET=" + a.Socket, "ULAN_HOOK_TOKEN=" + t.Token},
	}
	if p.User != "" {
		c.Stdin = password + "\n"
	}
	return t.Run(c)
}

// hook runs while openconnect waits, so it must not wait for tunnel traffic.
func hook(t *tunnel.T, env map[string]string) error {
	switch env["reason"] {
	case "connect":
		s, err := parseEnv(env)
		if err != nil {
			return t.Fail(err)
		}
		return t.Connected(s)
	case "attempt-reconnect":
		return t.Reconnecting()
	case "reconnect":
		t.Reconnected()
	}
	return nil
}

var ifaceRE = regexp.MustCompile(`^utun[0-9]+$`)

// parseEnv reads the settings openconnect passes to its script. They come from
// the server, so everything is parsed strictly.
func parseEnv(env map[string]string) (vpn.Settings, error) {
	s := vpn.Settings{Interface: env["TUNDEV"]}
	if !ifaceRE.MatchString(s.Interface) {
		return s, fmt.Errorf("unexpected tunnel interface %q", s.Interface)
	}
	var err error
	if s.Address, err = netip.ParseAddr(env["INTERNAL_IP4_ADDRESS"]); err != nil || !s.Address.Is4() {
		return s, errors.New("the server did not assign an IPv4 address")
	}
	if v := env["INTERNAL_IP4_MTU"]; v != "" {
		if s.MTU, err = strconv.Atoi(v); err != nil || s.MTU < 576 || s.MTU > 65535 {
			return s, fmt.Errorf("invalid MTU %q", v)
		}
	}
	if a, err := netip.ParseAddr(env["VPNGATEWAY"]); err == nil && a.Is4() {
		s.Server = a
	}
	if s.Include, err = prefixes(env, "CISCO_SPLIT_INC"); err != nil {
		return s, err
	}
	s.Full = len(s.Include) == 0
	if s.Exclude, err = prefixes(env, "CISCO_SPLIT_EXC"); err != nil {
		return s, err
	}
	for _, f := range strings.Fields(env["INTERNAL_IP4_DNS"]) {
		a, err := netip.ParseAddr(f)
		if err != nil {
			return s, fmt.Errorf("invalid DNS server %q", f)
		}
		s.DNS = append(s.DNS, a)
	}
	split := func(r rune) bool { return r == ' ' || r == ',' }
	seen := map[string]bool{}
	for _, d := range strings.FieldsFunc(env["CISCO_DEF_DOMAIN"]+" "+env["CISCO_SPLIT_DNS"], split) {
		if !vpn.ValidDomain(d) {
			return s, fmt.Errorf("invalid domain %q", d)
		}
		if !seen[d] {
			seen[d] = true
			s.Domains = append(s.Domains, d)
		}
	}
	return s, nil
}

func prefixes(env map[string]string, key string) ([]netip.Prefix, error) {
	if env[key] == "" {
		return nil, nil
	}
	n, err := strconv.Atoi(env[key])
	if err != nil || n < 0 || n > 10000 {
		return nil, fmt.Errorf("invalid %s %q", key, env[key])
	}
	seen := map[netip.Prefix]bool{}
	var out []netip.Prefix
	for i := range n {
		k := fmt.Sprintf("%s_%d_", key, i)
		p, err := netip.ParsePrefix(env[k+"ADDR"] + "/" + env[k+"MASKLEN"])
		if err != nil || !p.Addr().Is4() {
			return nil, fmt.Errorf("invalid network %q/%q from the server", env[k+"ADDR"], env[k+"MASKLEN"])
		}
		if p = p.Masked(); !seen[p] {
			seen[p] = true
			out = append(out, p)
		}
	}
	return out, nil
}

// untrusted is openconnect refusing the server's certificate.
type untrusted struct{ pin string }

func (u untrusted) Error() string {
	return "the server's certificate is not trusted. Ask your admin whether this fingerprint is right, " +
		"and only then trust it: " + u.pin
}

var pinRE = regexp.MustCompile(`pin-sha256:[A-Za-z0-9+/=]+`)

func explain(lines []string, err error) error {
	all := strings.Join(lines, "\n")
	low := strings.ToLower(all)
	has := func(subs ...string) bool {
		for _, s := range subs {
			if strings.Contains(low, s) {
				return true
			}
		}
		return false
	}
	last := "no output"
	if len(lines) > 0 {
		last = lines[len(lines)-1]
	}
	switch pin := pinRE.FindString(all); {
	case pin != "" && has("servercert", "verification failed", "verify failed"):
		return untrusted{pin}
	case has("getaddrinfo failed", "failed to open https connection", "can't assign requested address",
		"network is unreachable", "no route to host"):
		// Checked before the login cases: openconnect then also says it
		// "failed to complete authentication".
		return fmt.Errorf("%w: %s", vpn.ErrUnreachable, last)
	case has("saml"):
		return fmt.Errorf("%w: the server wants browser login (SSO), which is not supported yet", vpn.ErrAuth)
	case has("user input required", "non-interactive"):
		return fmt.Errorf("%w: wrong password, or the server asked for something else such as a one-time code (not supported yet)", vpn.ErrAuth)
	case has("login failed", "auth-failed", "authentication failed", "invalid username", "failed to obtain webvpn cookie", "failed to complete authentication"):
		return fmt.Errorf("%w: %s", vpn.ErrAuth, last)
	case err == nil:
		return fmt.Errorf("the VPN ended: %s", last)
	}
	return fmt.Errorf("openconnect: %w: %s", err, last)
}
