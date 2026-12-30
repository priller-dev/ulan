package main

import (
	"bufio"
	"context"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"log"
	"log/slog"
	"os"
	"os/exec"
	"os/signal"
	"os/user"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"syscall"
	"text/tabwriter"
	"time"

	"golang.org/x/term"

	"ulan/internal/config"
	"ulan/internal/engine"
	"ulan/internal/ifstat"
	"ulan/internal/ipc"
	"ulan/internal/logx"
	"ulan/internal/netbird"
	"ulan/internal/netcfg"
	"ulan/internal/openconnect"
	"ulan/internal/openvpn"
	"ulan/internal/outlog"
	"ulan/internal/routes"
	"ulan/internal/runas"
	"ulan/internal/tailscale"
	"ulan/internal/vpn"
)

const usage = `Ulan: all your VPNs, one command.

  ulan <name>            connect
  ulan off [name]        disconnect one, or everything
  ulan status            show all VPNs and overlapping networks
  ulan show <name>       show one VPN's settings and networks
  ulan output <name>     show the last lines its VPN program printed
  ulan accounts <type>   list Tailscale accounts or NetBird profiles
  ulan add <name> ...    add a VPN (ulan add -h for options)
  ulan edit <name> ...   change a VPN: the add options you give, -name to rename
  ulan remove <name>     remove a VPN
  ulan password <name>   save its password in the Keychain
  ulan forget <name>     remove its saved passwords
  ulan log [-anomalies]  show the engine's log (-h for options)
  ulan doctor            check the engine and the VPN programs
  ulan agent-guide       print a guide for AI agents that set up VPNs

  Add -json after status, show, output, accounts or doctor for JSON.

  sudo ulan install      run the engine in the background, always (-user <uid>: for whom)
  sudo ulan uninstall    stop and remove it
  sudo ulan daemon       run the engine in this terminal instead
`

var commands = []string{"up", "off", "down", "status", "list", "show", "accounts", "doctor", "agent-guide", "add", "edit", "remove", "forget", "password", "daemon", "install", "uninstall", "hook", "log", "output", "help", "version"}

func main() {
	log.SetFlags(log.Ltime)
	if err := run(os.Args[1:]); err != nil {
		if errors.Is(err, flag.ErrHelp) {
			return
		}
		if errors.Is(err, errReported) {
			os.Exit(1)
		}
		if jsonOut {
			b, _ := json.Marshal(map[string]string{"error": err.Error()}) // one line, so it also ends a stream of lines
			fmt.Println(string(b))
			os.Exit(1)
		}
		fmt.Fprintln(os.Stderr, "error:", err)
		os.Exit(1)
	}
}

func run(args []string) error {
	args, err := takeJSON(args)
	if err != nil {
		return err
	}
	if len(args) == 0 {
		return status()
	}
	cmd, rest := args[0], args[1:]
	one := func(f func(string) error) error {
		if len(rest) != 1 {
			return fmt.Errorf("usage: %s %s <name>", "ulan", cmd)
		}
		return f(rest[0])
	}
	switch cmd {
	case "help", "-h", "--help":
		fmt.Print(usage)
		return nil
	case "version", "--version":
		fmt.Println("Ulan", ipc.Version)
		return nil
	case "status", "list":
		if len(rest) > 0 {
			return fmt.Errorf("usage: %s %s [-json]", "ulan", cmd)
		}
		return status()
	case "show":
		return one(show)
	case "output":
		return one(output)
	case "accounts":
		return one(accounts)
	case "doctor":
		return doctor()
	case "agent-guide":
		return agentGuide()
	case "up":
		return one(up)
	case "off", "down":
		if len(rest) == 0 {
			return offAll()
		}
		return one(off)
	case "add":
		return add(rest)
	case "edit":
		return edit(rest)
	case "remove":
		return one(remove)
	case "password":
		return one(savePassword)
	case "forget":
		return one(func(name string) error {
			if _, err := profileNamed(name); err != nil {
				return err
			}
			msg, err := forgetSecrets(name)
			if err == nil {
				say(strings.ToUpper(msg[:1]) + msg[1:] + ".")
			}
			return err
		})
	case "daemon":
		return daemon(rest)
	case "install":
		return install(rest)
	case "uninstall":
		return uninstall(rest)
	case "hook":
		return hook()
	case "log":
		return logCmd(rest)
	}
	if strings.HasPrefix(cmd, "-") || len(rest) > 0 {
		return fmt.Errorf("unknown command %q; see: %s help", cmd, "ulan")
	}
	return up(cmd)
}

func call(r ipc.Request) (ipc.Reply, error) { return ipc.Call(ipc.SocketPath(), r, nil, nil) }

func up(name string) error {
	if !interactive() {
		p, err := profileNamed(name)
		if err != nil {
			return err
		}
		if slices.Contains(tunnelTypes, p.Type) {
			return handoff(name)
		}
	}
	_, err := ipc.Call(ipc.SocketPath(), ipc.Request{Cmd: "connect", Name: name},
		func(s engine.Status) {
			if s.State != vpn.NeedsInput {
				fmt.Println(line(s))
			}
		},
		func(q vpn.Question) (string, error) {
			if q.Kind == vpn.TrustServer {
				return confirmTrust(os.Stderr, os.Stdin, q), nil
			}
			if pw, ok := keychain(name, q.Kind); ok {
				return pw, nil
			}
			fmt.Fprint(os.Stderr, q.Prompt+": ")
			b, err := term.ReadPassword(int(os.Stdin.Fd()))
			fmt.Fprintln(os.Stderr)
			return string(b), err
		})
	return err
}

// confirmTrust asks whether to trust a server certificate. Yes is answered
// with the fingerprint; anything else with "".
func confirmTrust(w io.Writer, r io.Reader, q vpn.Question) string {
	fmt.Fprintf(w, "%s\n  fingerprint: %s\nTrust it? [y/N] ", q.Prompt, q.Fingerprint)
	line, _ := bufio.NewReader(r).ReadString('\n')
	switch strings.ToLower(strings.TrimSpace(line)) {
	case "y", "yes":
		return q.Fingerprint
	}
	return ""
}

func off(name string) error {
	if _, err := call(ipc.Request{Cmd: "disconnect", Name: name}); err != nil {
		return err
	}
	say("○ " + name + " off")
	return nil
}

func report() (engine.Report, error) {
	r, err := call(ipc.Request{Cmd: "status"})
	if err != nil || r.Report == nil {
		return engine.Report{}, err
	}
	return *r.Report, nil
}

func offAll() error {
	r, err := report()
	var errs []error
	for _, s := range r.Statuses {
		if s.State != vpn.Off && s.State != vpn.Failed {
			errs = append(errs, off(s.Name))
		}
	}
	return errors.Join(append(errs, err)...)
}

func dot(s vpn.State) string {
	switch s {
	case vpn.On:
		return "●"
	case vpn.Off:
		return "○"
	case vpn.Failed:
		return "✗"
	}
	return "◐"
}

func line(s engine.Status) string {
	return strings.TrimSpace(fmt.Sprintf("%s %s %s  %s", dot(s.State), s.Name, s.State, s.Detail))
}

func short(nets []string) string {
	if len(nets) > 3 {
		return strings.Join(nets[:3], " ") + fmt.Sprintf(" +%d", len(nets)-3)
	}
	return strings.Join(nets, " ")
}

func printOverlaps(os []engine.Overlap) {
	for _, l := range overlapLines(os) {
		fmt.Println(l)
	}
}

// overlapLines gives one line per pair of VPNs (or VPN and local network),
// listing every network of each side that clashes, in first-seen order.
func overlapLines(os []engine.Overlap) []string {
	type pair struct {
		a, b string
		live bool
	}
	var order []pair
	nets := map[pair][2][]string{}
	for _, o := range os {
		k := pair{o.A, o.B, o.Live}
		n, seen := nets[k]
		if !seen {
			order = append(order, k)
		}
		if !slices.Contains(n[0], o.ANet) {
			n[0] = append(n[0], o.ANet)
		}
		if !slices.Contains(n[1], o.BNet) {
			n[1] = append(n[1], o.BNet)
		}
		nets[k] = n
	}
	var out []string
	for _, k := range order {
		when := "if both are on"
		if k.live {
			when = "now"
		}
		n := nets[k]
		out = append(out, fmt.Sprintf("⚠ %s %s overlaps %s %s (%s)", k.a, strings.Join(n[0], ", "), k.b, strings.Join(n[1], ", "), when))
	}
	return out
}

func status() error {
	r, err := report()
	if err != nil {
		return err
	}
	if jsonOut {
		return printJSON(r)
	}
	if len(r.Statuses) == 0 {
		fmt.Printf("No VPNs yet. Add one with: %s add <name> ...\n", "ulan")
		return nil
	}
	w := tabwriter.NewWriter(os.Stdout, 0, 0, 3, ' ', 0)
	for _, s := range r.Statuses {
		nets := short(s.Routes)
		if s.RoutesKnown && nets != "" {
			nets = "(last time) " + nets
		}
		fmt.Fprintf(w, "%s %s\t%s\t%s\t%s\t%s\n", dot(s.State), s.Name, s.State, s.Type, nets, s.Detail)
	}
	w.Flush()
	printOverlaps(r.Overlaps)
	return nil
}

func output(name string) error {
	r, err := call(ipc.Request{Cmd: "output", Name: name})
	if err != nil {
		return err
	}
	if jsonOut {
		return printJSON(append([]outlog.Line{}, r.Lines...))
	}
	for _, l := range r.Lines {
		fmt.Printf("%s  %s\n", l.Time.Local().Format("15:04:05"), l.Text)
	}
	return nil
}

func show(name string) error {
	r, err := report()
	if err != nil {
		return err
	}
	i := slices.IndexFunc(r.Statuses, func(s engine.Status) bool { return s.Name == name })
	if i < 0 {
		return fmt.Errorf("no profile named %q", name)
	}
	s := r.Statuses[i]
	p, err := profileNamed(name)
	if err != nil {
		return err
	}
	if jsonOut {
		return printJSON(map[string]any{"profile": p, "status": s})
	}
	fmt.Println(line(s))
	for _, kv := range settings(p) {
		fmt.Printf("  %s: %s\n", kv[0], kv[1])
	}
	if s.Interface != "" {
		fmt.Printf("  interface  %s %s\n", s.Interface, strings.Join(s.Addresses, " "))
	}
	label := "networks"
	if s.RoutesKnown {
		label = "networks (from the last connection)"
	}
	fmt.Printf("  %s:\n", label)
	for _, n := range s.Routes {
		fmt.Println("    " + n)
	}
	if s.FullTunnel {
		fmt.Println("  all traffic goes through this VPN")
	}
	printOverlaps(slices.DeleteFunc(r.Overlaps, func(o engine.Overlap) bool { return o.A != name && o.B != name }))
	return nil
}

// profileNamed reads one saved profile from the engine.
func profileNamed(name string) (vpn.Profile, error) {
	r, err := call(ipc.Request{Cmd: "profiles"})
	if err != nil {
		return vpn.Profile{}, err
	}
	i := slices.IndexFunc(r.Profiles, func(p vpn.Profile) bool { return p.Name == name })
	if i < 0 {
		return vpn.Profile{}, fmt.Errorf("no profile named %q", name)
	}
	return r.Profiles[i], nil
}

// settings lists a profile's fields that are set, in the add flags' terms.
func settings(p vpn.Profile) [][2]string {
	all := [][2]string{
		{"type", p.Type}, {"server", p.Server}, {"config", p.Config}, {"user", p.User},
		{"cert", p.Cert}, {"key", p.Key}, {"gateway", p.Gateway}, {"account", p.Account},
		{"traffic", p.Traffic}, {"domains", strings.Join(p.MatchDomains, ",")},
		{"routes", strings.Join(p.ExtraRoutes, ",")}, {"check", p.Check}, {"server-cert", p.ServerCert},
	}
	if p.KeyLocked {
		all = append(all, [2]string{"key-locked", "yes"})
	}
	return slices.DeleteFunc(all, func(kv [2]string) bool { return kv[1] == "" })
}

// accounts lists what can be chosen as a Tailscale account or NetBird profile.
func accounts(typ string) error {
	r, err := call(ipc.Request{Cmd: "choices", Type: typ})
	if err != nil {
		return err
	}
	if jsonOut {
		return printJSON(append([]vpn.Choice{}, r.Choices...))
	}
	if len(r.Choices) == 0 {
		fmt.Println("none found")
	}
	for _, c := range r.Choices {
		if c.Label != "" && c.Label != c.Value {
			fmt.Printf("%s  (%s)\n", c.Value, c.Label)
		} else {
			fmt.Println(c.Value)
		}
	}
	return nil
}

// edit changes the flags given on a saved profile; -name renames it.
func edit(args []string) error {
	usage := fmt.Errorf("usage: %s edit <name> [options] (the same options as add, and -name to rename)", "ulan")
	if len(args) == 0 || strings.HasPrefix(args[0], "-") {
		return usage
	}
	p, err := profileNamed(args[0])
	if err != nil {
		return err
	}
	old := p.Name
	fs := flag.NewFlagSet("edit", flag.ContinueOnError)
	fs.StringVar(&p.Name, "name", p.Name, "new name")
	finish := profileFlags(fs, &p)
	if err := fs.Parse(args[1:]); err != nil {
		return err
	}
	set := given(fs)
	if len(set) == 0 || fs.NArg() > 0 {
		return usage
	}
	if err := finish(set); err != nil {
		return err
	}
	if _, err := call(ipc.Request{Cmd: "save", Profile: &p, OldName: old}); err != nil {
		return err
	}
	if p.Name != old {
		msg, err := moveSecrets(old, p.Name)
		if err != nil {
			msg = "its saved passwords stayed under " + old + ": " + err.Error()
		}
		say(fmt.Sprintf("Renamed %s to %s; %s.", old, p.Name, msg))
	} else {
		say(fmt.Sprintf("Saved %s.", p.Name))
	}
	return nil
}

func newEngine() *engine.Engine {
	return &engine.Engine{
		Tunnels: map[string]vpn.Tunnel{
			"globalprotect": openconnect.Adapter{Protocol: "gp"},
			"forti":         openconnect.Adapter{Protocol: "fortinet"},
			"openvpn":       openvpn.Adapter{},
		},
		Services: map[string]vpn.Service{"tailscale": tailscale.Adapter{}, "netbird": netbird.Adapter{}},
		Reserved: commands,
	}
}

// profileFlags defines the add/edit flags on fs, with p's current values as
// defaults, so a flag that is not given keeps its value. finish applies the
// derived fields; given names the flags that were set.
func profileFlags(fs *flag.FlagSet, p *vpn.Profile) (finish func(given map[string]bool) error) {
	domains, extra := strings.Join(p.MatchDomains, ","), strings.Join(p.ExtraRoutes, ",")
	var split bool
	fs.StringVar(&p.Type, "type", p.Type, "forti, globalprotect, openvpn, tailscale or netbird")
	fs.StringVar(&p.Server, "server", p.Server, "server address, with :port if it is not 443")
	fs.StringVar(&p.Config, "config", p.Config, "OpenVPN .ovpn file")
	fs.StringVar(&p.User, "user", p.User, "user name, for password login")
	fs.StringVar(&p.Cert, "cert", p.Cert, "client certificate file (.pem or .p12)")
	fs.StringVar(&p.Key, "key", p.Key, "private key file, if it is separate")
	fs.BoolVar(&p.KeyLocked, "key-locked", p.KeyLocked, "the private key has a password")
	fs.StringVar(&p.Gateway, "gateway", p.Gateway, "GlobalProtect gateway or Forti realm")
	fs.StringVar(&p.ServerCert, "server-cert", p.ServerCert, "trusted server fingerprint (pin-sha256:...)")
	fs.StringVar(&p.Check, "check", p.Check, "host:port that must answer once connected")
	fs.StringVar(&domains, "domains", domains, "comma-separated names to look up through the VPN")
	fs.StringVar(&p.Account, "account", p.Account, "Tailscale account or NetBird profile")
	fs.BoolVar(&split, "split", p.Traffic == vpn.Split, "send only office networks through the VPN, even if the server asks for all traffic")
	fs.StringVar(&extra, "routes", extra, "comma-separated extra networks to send through the VPN")
	return func(given map[string]bool) error {
		p.MatchDomains, p.ExtraRoutes = list(domains), list(extra)
		p.Traffic = ""
		if split {
			p.Traffic = vpn.Split
		}
		for _, f := range []struct {
			flag string
			v    *string
		}{{"cert", &p.Cert}, {"key", &p.Key}, {"config", &p.Config}} {
			if !given[f.flag] || *f.v == "" {
				continue
			}
			abs, err := filepath.Abs(*f.v)
			if err != nil {
				return err
			}
			if _, err := os.Stat(abs); err != nil {
				return err
			}
			*f.v = abs
		}
		return nil
	}
}

// list splits a comma-separated flag; empty is none.
func list(s string) []string {
	if s == "" {
		return nil
	}
	return strings.Split(s, ",")
}

// given lists the flags that were set on fs.
func given(fs *flag.FlagSet) map[string]bool {
	m := map[string]bool{}
	fs.Visit(func(f *flag.Flag) { m[f.Name] = true })
	return m
}

func add(args []string) error {
	var p vpn.Profile
	fs := flag.NewFlagSet("add", flag.ContinueOnError)
	finish := profileFlags(fs, &p)
	if len(args) > 0 && !strings.HasPrefix(args[0], "-") {
		p.Name, args = args[0], args[1:]
	}
	if err := fs.Parse(args); err != nil {
		return err
	}
	if p.Name == "" || fs.NArg() > 0 {
		return fmt.Errorf("usage: %s add <name> -type <type> [options]", "ulan")
	}
	if err := finish(given(fs)); err != nil {
		return err
	}
	if _, err := call(ipc.Request{Cmd: "save", Profile: &p}); err != nil {
		return err
	}
	say(fmt.Sprintf("Added %s. Connect with: %s %s", p.Name, "ulan", p.Name))
	return nil
}

func remove(name string) error {
	if _, err := call(ipc.Request{Cmd: "delete", Name: name}); err != nil {
		return err
	}
	msg, err := forgetSecrets(name)
	if err != nil {
		msg = "its saved passwords are still in the Keychain: " + err.Error()
	}
	say(fmt.Sprintf("Removed %s; %s.", name, msg))
	return nil
}

var hookPrefixes = []string{"INTERNAL_IP4_", "CISCO_", "ifconfig_", "route_", "foreign_option_", "dns_"}
var hookKeys = []string{"reason", "TUNDEV", "VPNGATEWAY", "script_type", "dev", "tun_mtu", "trusted_ip", "remote_1", "redirect_gateway"}

// hook is what openconnect and openvpn run as their script.
func hook() error {
	env := map[string]string{}
	for _, kv := range os.Environ() {
		k, v, _ := strings.Cut(kv, "=")
		if slices.Contains(hookKeys, k) || slices.ContainsFunc(hookPrefixes, func(p string) bool { return strings.HasPrefix(k, p) }) {
			env[k] = v
		}
	}
	if env["script_type"] == "down" { // the engine has cleaned up already
		return nil
	}
	_, err := call(ipc.Request{Cmd: "hook", Token: os.Getenv("ULAN_HOOK_TOKEN"), Env: env})
	return err
}

const (
	helperDir = "/Library/PrivilegedHelperTools"
	agentDir  = "/Library/LaunchDaemons"
)

func label() string { return "app.ulan.engine" }

// removeService deletes the engine's files; missing ones are fine.
func removeService() error {
	plist, helper := filepath.Join(agentDir, label()+".plist"), filepath.Join(helperDir, label())
	var errs []error
	for _, p := range []string{plist, helper} {
		if err := os.Remove(p); err != nil && !errors.Is(err, os.ErrNotExist) {
			errs = append(errs, err)
		}
	}
	return errors.Join(errs...)
}

const plist = `<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0">
<dict>
	<key>Label</key><string>%s</string>
	<key>ProgramArguments</key><array><string>%s</string><string>daemon</string><string>-user</string><string>%d</string></array>
	<key>RunAtLoad</key><true/>
	<key>KeepAlive</key><true/>
	<key>StandardOutPath</key><string>%s</string>
	<key>StandardErrorPath</key><string>%s</string>
</dict>
</plist>
`

// installUID is the user the engine works for: -user N (the app passes it,
// since its admin prompt sets no SUDO_UID), else the user who ran sudo.
func installUID(args []string, euid int, sudoUID string) (int, error) {
	if euid != 0 {
		return 0, errors.New("this needs root: sudo ulan install")
	}
	fs := flag.NewFlagSet("install", flag.ContinueOnError)
	user := fs.Int("user", -1, "the user id the engine works for (default: the one running sudo)")
	if err := fs.Parse(args); err != nil {
		return 0, err
	}
	switch {
	case *user == 0:
		return 0, errors.New("give your own user id, not root's")
	case *user > 0:
		return *user, nil
	}
	uid, err := strconv.Atoi(sudoUID)
	if err != nil || uid == 0 {
		return 0, errors.New("run this with sudo from your own account")
	}
	return uid, nil
}

func sudoUID(args []string) (int, error) {
	return installUID(args, os.Geteuid(), os.Getenv("SUDO_UID"))
}

// install copies this program to a root-owned place and starts it with the
// system, so the app works without a terminal.
func install(args []string) error {
	uid, err := sudoUID(args)
	if err != nil {
		return err
	}
	self, err := os.Executable()
	if err != nil {
		return err
	}
	b, err := os.ReadFile(self)
	if err != nil {
		return err
	}
	bin := filepath.Join(helperDir, label())
	if err := os.MkdirAll(helperDir, 0o755); err != nil {
		return err
	}
	if err := config.WriteAtomic(bin, b); err != nil {
		return err
	}
	if err := errors.Join(os.Chmod(bin, 0o755), os.Chown(bin, 0, 0)); err != nil {
		return err
	}
	// The engine writes its own log; only crashes reach launchd's file.
	crashFile := "/var/log/ulan.crash.log"
	path := filepath.Join(agentDir, label()+".plist")
	if err := config.WriteAtomic(path, fmt.Appendf(nil, plist, label(), bin, uid, crashFile, crashFile)); err != nil {
		return err
	}
	if err := os.Chmod(path, 0o644); err != nil {
		return err
	}
	stopService()
	var out []byte
	for range 5 { // launchd can need a moment after the old one stops
		if out, err = exec.Command("/bin/launchctl", "bootstrap", "system", path).CombinedOutput(); err == nil {
			break
		}
		time.Sleep(time.Second)
	}
	if err != nil {
		return fmt.Errorf("launchctl: %w: %s", err, out)
	}
	fmt.Printf("The engine is running and starts with the computer. Log: %s log (file %s)\n", "ulan", logPath())
	return nil
}

// stopService stops the background engine and waits until launchd has let
// go of it; the engine first disconnects every VPN, which takes a moment.
func stopService() {
	_ = exec.Command("/bin/launchctl", "bootout", "system/"+label()).Run()
	for range 30 {
		if exec.Command("/bin/launchctl", "print", "system/"+label()).Run() != nil {
			return
		}
		time.Sleep(500 * time.Millisecond)
	}
}

func uninstall(args []string) error {
	if _, err := sudoUID(args); err != nil {
		return err
	}
	stopService()
	err := removeService()
	if err == nil {
		fmt.Printf("Removed. Your profiles are kept in /var/db/%s.\n", "ulan")
	}
	return err
}

func owner(uidFlag int, dry bool) (*user.User, error) {
	switch {
	case uidFlag > 0:
		return user.LookupId(strconv.Itoa(uidFlag))
	case dry && os.Geteuid() != 0:
		return user.Current()
	}
	id := os.Getenv("SUDO_UID")
	if id == "" || id == "0" {
		return nil, errors.New("run this with sudo from your own account")
	}
	return user.LookupId(id)
}

func daemon(args []string) error {
	fs := flag.NewFlagSet("daemon", flag.ContinueOnError)
	dry := fs.Bool("dry-run", false, "print network changes instead of making them (for development)")
	ocBin := fs.String("openconnect", "", "openconnect program to use (only with -dry-run)")
	uidFlag := fs.Int("user", 0, "user who controls the engine (set by install)")
	if err := fs.Parse(args); err != nil {
		return err
	}
	if *ocBin != "" && !*dry {
		return errors.New("-openconnect needs -dry-run")
	}
	if os.Geteuid() != 0 && !*dry {
		return fmt.Errorf("the engine changes routes and DNS, so it needs root: sudo %s daemon", "ulan")
	}
	u, err := owner(*uidFlag, *dry)
	if err != nil {
		return err
	}
	uid, err1 := strconv.Atoi(u.Uid)
	gid, err2 := strconv.Atoi(u.Gid)
	if err := errors.Join(err1, err2); err != nil {
		return err
	}
	logger := logx.New(os.Stderr, slog.LevelInfo)
	if !*dry {
		f, err := logx.Open(logPath(), logx.MaxBytes, logx.Keep, uid, gid)
		if err != nil {
			logger.Warn("error", "what", "opening the log file; logging to standard error", "error", err.Error())
		} else {
			defer f.Close()
			logger = logx.New(f, slog.LevelInfo)
		}
	}
	slog.SetDefault(logger) // plain log calls become events too
	usr := runas.User{UID: uint32(uid), GID: uint32(gid), Home: u.HomeDir, Log: logger}

	stateDir := "/var/db/ulan"
	if *dry {
		if stateDir, err = os.MkdirTemp("", "ulan"+"-dry-"); err != nil {
			return err
		}
		defer os.RemoveAll(stateDir)
	}
	if err := os.MkdirAll(stateDir, 0o700); err != nil {
		return err
	}
	cfg := filepath.Join(stateDir, "profiles.json")
	if !*dry {
		importOld(config.Path(u.HomeDir), cfg)
	}
	socket := ipc.SocketPath()
	l, err := ipc.Listen(socket, uid)
	if err != nil {
		return err
	}
	defer l.Close()

	self, err := os.Executable()
	if err != nil {
		return err
	}
	e := newEngine()
	e.Tunnels = map[string]vpn.Tunnel{
		"globalprotect": openconnect.Adapter{Protocol: "gp", Bin: *ocBin, Self: self, Socket: socket, Dir: stateDir},
		"forti":         openconnect.Adapter{Protocol: "fortinet", Bin: *ocBin, Self: self, Socket: socket, Dir: stateDir},
		"openvpn":       openvpn.Adapter{Self: self, Socket: socket, Dir: stateDir},
	}
	e.Services = map[string]vpn.Service{"tailscale": tailscale.Adapter{User: usr}, "netbird": netbird.Adapter{User: usr}}
	e.ConfigPath, e.KnownPath = cfg, filepath.Join(stateDir, "known.json")
	e.Output = outlog.New(filepath.Join(stateDir, "output"))
	e.Counters = ifstat.Read
	e.Log, e.Backoff, e.Routes = logger, 3*time.Second, routes.Take
	if e.Net, err = netcfg.New(stateDir, netcfg.Darwin{DryRun: *dry, Log: e.Log}); err != nil {
		if e.Net == nil {
			return err
		}
		logger.Warn("error", "what", "cleanup from last run", "error", err.Error())
	}
	e.Net.Log = logger

	stop := make(chan os.Signal, 1)
	signal.Notify(stop, os.Interrupt, syscall.SIGTERM)
	served := make(chan error, 1)
	go func() { served <- ipc.Serve(l, e) }()
	watch, endWatch := context.WithCancel(context.Background())
	defer endWatch()
	go e.Watch(watch, 30*time.Second)
	logger.Info("engine_ready", "version", ipc.Version, "dry_run", *dry)
	reason := "signal"
	select {
	case <-stop:
	case err = <-served:
		reason = fmt.Sprint("socket: ", err)
	}
	endWatch()
	e.Shutdown() // needs the socket open, for the hook
	logger.Info("engine_stop", "reason", reason)
	return err
}

// importOld moves profiles from the first version's per-user file.
func importOld(old, cfg string) {
	if _, err := os.Stat(cfg); err == nil {
		return
	}
	f, err := config.Load(old)
	if err != nil || len(f.Profiles) == 0 {
		return
	}
	if err := config.Save(cfg, f); err == nil {
		log.Printf("imported %d profiles from %s", len(f.Profiles), old)
	}
}
