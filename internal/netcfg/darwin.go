package netcfg

import (
	"context"
	"fmt"
	"log/slog"
	"net"
	"net/netip"
	"os/exec"
	"strconv"
	"strings"
	"time"

	"ulan/internal/logx"
)

// Darwin configures macOS with its own tools. With DryRun set, commands that
// would change the system are logged instead of run.
type Darwin struct {
	DryRun bool
	Log    *slog.Logger // nil: commands are not logged
}

func (d Darwin) change(stdin, name string, args ...string) (string, error) {
	log := d.Log
	if log == nil {
		log = logx.Discard()
	}
	if d.DryRun {
		log.Info("command", "bin", name, "args", args, "dry_run", true)
		return "", nil
	}
	cmd := exec.Command(name, args...)
	cmd.Stdin = strings.NewReader(stdin)
	start := time.Now()
	out, err := cmd.CombinedOutput()
	text := strings.TrimSpace(string(out))
	logx.Command(context.Background(), log, name, args, start, err, text)
	if err != nil {
		return text, fmt.Errorf("%s: %w: %s", name, err, text)
	}
	return text, nil
}

func (Darwin) DefaultGateway() (string, error) {
	out, err := exec.Command("/sbin/route", "-n", "get", "-inet", "default").CombinedOutput()
	if err != nil {
		return "", fmt.Errorf("route: %w: %s", err, strings.TrimSpace(string(out)))
	}
	return parseGateway(string(out))
}

func parseGateway(out string) (string, error) {
	var iface string
	for line := range strings.Lines(out) {
		k, v, _ := strings.Cut(strings.TrimSpace(line), ":")
		v = strings.TrimSpace(v)
		if k == "gateway" {
			if a, err := netip.ParseAddr(v); err == nil && a.Is4() {
				return v, nil
			}
		}
		if k == "interface" {
			iface = v
		}
	}
	if iface == "" {
		return "", fmt.Errorf("no default route")
	}
	return iface, nil
}

func (d Darwin) SetAddress(iface string, a netip.Addr, mtu int) error {
	args := []string{iface, "inet", a.String(), a.String(), "netmask", "255.255.255.255"}
	if mtu > 0 {
		args = append(args, "mtu", strconv.Itoa(mtu))
	}
	_, err := d.change("", "/sbin/ifconfig", append(args, "up")...)
	return err
}

func routeArgs(verb, dst, via string) []string {
	args := []string{"-n", verb, "-inet"}
	if h, ok := strings.CutSuffix(dst, "/32"); ok {
		args = append(args, "-host", h)
	} else {
		args = append(args, "-net", dst)
	}
	if via == "" {
		return args
	}
	if _, err := netip.ParseAddr(via); err == nil {
		return append(args, via)
	}
	return append(args, "-interface", via)
}

// route can print an error and still exit 0, so the text is checked as well.
func (d Darwin) AddRoute(dst, via string) error {
	out, err := d.change("", "/sbin/route", routeArgs("add", dst, via)...)
	if strings.Contains(out, "File exists") {
		return fmt.Errorf("%s: %w", dst, errExists)
	}
	if err == nil && strings.Contains(out, "route:") {
		err = fmt.Errorf("%s", out)
	}
	return err
}

func (d Darwin) DeleteRoute(dst, via string) error {
	if _, err := netip.ParseAddr(via); err != nil { // via an interface
		if _, err := net.InterfaceByName(via); err != nil {
			return nil // gone, and its routes with it
		}
	}
	out, err := d.change("", "/sbin/route", routeArgs("delete", dst, via)...)
	// The kernel drops routes together with their interface.
	if strings.Contains(out, "not in table") || strings.Contains(out, "bad address") || strings.Contains(out, "bad interface") {
		return nil
	}
	return err
}

func dnsScript(key string, servers []netip.Addr, search, match []string) string {
	var b strings.Builder
	b.WriteString("d.init\nd.add ServerAddresses *")
	for _, s := range servers {
		b.WriteString(" " + s.String())
	}
	b.WriteString("\n")
	if len(search) > 0 {
		b.WriteString("d.add SearchDomains * " + strings.Join(search, " ") + "\n")
	}
	if len(match) == 0 {
		match = []string{`""`} // the empty domain matches every name
	}
	b.WriteString("d.add SupplementalMatchDomains * " + strings.Join(match, " ") + "\n")
	b.WriteString("set " + key + "\nquit\n")
	return b.String()
}

func (d Darwin) SetDNS(key string, servers []netip.Addr, search, match []string) error {
	return d.scutil(dnsScript(key, servers, search, match))
}

func (d Darwin) RemoveDNS(key string) error {
	err := d.scutil("remove " + key + "\nquit\n")
	if err != nil && strings.Contains(err.Error(), "No such key") {
		return nil
	}
	return err
}

// scutil exits 0 even when it fails; any output is a complaint.
// DNSPresent reads the setting without changing anything, so it runs in dry-run mode too.
func (d Darwin) DNSPresent(key string) (bool, error) {
	if d.DryRun {
		return true, nil
	}
	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second) // configd can stall around sleep
	defer cancel()
	cmd := exec.CommandContext(ctx, "/usr/sbin/scutil")
	cmd.Stdin = strings.NewReader("show " + key + "\n")
	b, err := cmd.CombinedOutput()
	if err != nil {
		return false, err
	}
	return !strings.Contains(string(b), "No such key"), nil
}

func (d Darwin) scutil(script string) error {
	out, err := d.change(script, "/usr/sbin/scutil")
	if err == nil && out != "" {
		err = fmt.Errorf("scutil: %s", out)
	}
	return err
}

func (Darwin) ProcessPath(pid int) string {
	out, err := exec.Command("/bin/ps", "-o", "comm=", "-p", strconv.Itoa(pid)).Output()
	if err != nil {
		return ""
	}
	return strings.TrimSpace(string(out))
}
