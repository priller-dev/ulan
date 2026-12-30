// Package vpn holds the types shared by the engine and the adapters.
package vpn

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"net/netip"
	"regexp"
	"strings"
	"unicode"
)

type State string

const (
	Off          State = "off"
	Connecting   State = "connecting"
	NeedsInput   State = "needs input"
	On           State = "on"
	Reconnecting State = "reconnecting"
	Stopping     State = "stopping"
	Failed       State = "failed"
)

// ErrAuth means the server refused the credentials. It is never retried,
// because repeated attempts can lock an account.
var ErrAuth = errors.New("login refused")

// ErrUnreachable means the server could not be reached, as with Wi-Fi off.
var ErrUnreachable = errors.New("can't reach the server")

// Profile is one entry in the user's list. It never holds secrets.
type Profile struct {
	Name         string   `json:"name"`
	Type         string   `json:"type"`
	Server       string   `json:"server,omitempty"`
	Config       string   `json:"config,omitempty"`      // OpenVPN .ovpn file
	User         string   `json:"user,omitempty"`        // set: ask for a password
	Cert         string   `json:"cert,omitempty"`        // client certificate (.pem or .p12)
	Key          string   `json:"key,omitempty"`         // private key, if separate
	KeyLocked    bool     `json:"key_locked,omitempty"`  // key needs a passphrase
	Gateway      string   `json:"gateway,omitempty"`     // GlobalProtect gateway or Forti realm
	ServerCert   string   `json:"server_cert,omitempty"` // pin-sha256:... for private CAs
	Check        string   `json:"check,omitempty"`       // host:port that must answer once connected
	MatchDomains []string `json:"match_domains,omitempty"`
	Account      string   `json:"account,omitempty"` // Tailscale account or NetBird profile
	Traffic      string   `json:"traffic,omitempty"` // "" as the server asks, or "split": office networks only
	ExtraRoutes  []string `json:"extra_routes,omitempty"`
}

const Split = "split"

var nameRE = regexp.MustCompile(`^[a-z0-9][a-z0-9_-]{0,31}$`)

// Validate checks what is common to all types. Values end up in option files
// read by a root process, so control characters are refused everywhere.
func (p Profile) Validate() error {
	if !nameRE.MatchString(p.Name) {
		return fmt.Errorf("invalid name %q: use lowercase letters, digits, - and _", p.Name)
	}
	fields := append([]string{p.Type, p.Server, p.Config, p.User, p.Cert, p.Key, p.Gateway, p.ServerCert, p.Check, p.Account, p.Traffic}, p.MatchDomains...)
	for _, f := range fields {
		if strings.ContainsFunc(f, unicode.IsControl) {
			return errors.New("values cannot contain control characters")
		}
		if strings.HasPrefix(f, "-") {
			return fmt.Errorf("value %q cannot start with a dash", f)
		}
	}
	for _, d := range p.MatchDomains {
		if !ValidDomain(d) {
			return fmt.Errorf("invalid domain %q", d)
		}
	}
	if p.Traffic != "" && p.Traffic != Split {
		return fmt.Errorf("invalid traffic setting %q", p.Traffic)
	}
	for _, r := range p.ExtraRoutes {
		n, err := netip.ParsePrefix(r)
		if err != nil || !n.Addr().Is4() || n.Bits() == 0 {
			return fmt.Errorf("invalid network %q: use IPv4 like 10.20.0.0/16 or 203.0.113.7/32", r)
		}
	}
	return nil
}

var domainRE = regexp.MustCompile(`^[A-Za-z0-9_]([A-Za-z0-9_.-]{0,251}[A-Za-z0-9_])?$`)

func ValidDomain(d string) bool { return domainRE.MatchString(d) }

type QuestionKind string

const (
	Password    QuestionKind = "password"
	KeyPassword QuestionKind = "key-password"
	// TrustServer asks whether to trust a server certificate. Yes is
	// answered with the fingerprint itself; anything else is no.
	TrustServer QuestionKind = "trust-server"
)

// Question is something only the user can answer. Adapters never draw UI.
type Question struct {
	Kind   QuestionKind `json:"kind"`
	Prompt string       `json:"prompt"`
	// Fingerprint is set for TrustServer.
	Fingerprint string `json:"fingerprint,omitempty"`
}

// Settings is what a VPN server told us to configure.
type Settings struct {
	Interface string
	Address   netip.Addr
	MTU       int
	Server    netip.Addr // must stay reachable outside the tunnel
	Full      bool       // send all traffic through the VPN
	Include   []netip.Prefix
	Exclude   []netip.Prefix
	DNS       []netip.Addr
	Domains   []string
}

// Host is what the engine offers to a running tunnel.
type Host interface {
	Ask(context.Context, Question) (string, error)
	// Hook registers a callback for a helper process and returns its token.
	Hook(func(env map[string]string) error) (token string)
	Apply(Settings) (warnings []string, err error)
	RefreshServerRoute() error
	TrackProcess(pid int, path string) error
	SetState(s State, detail string)
	// Log takes a line of the VPN program's output.
	Log(format string, args ...any)
	// Logger is for structured events about this VPN.
	Logger() *slog.Logger
	// TrustServer saves pin as the profile's trusted server fingerprint.
	TrustServer(pin string) error
}

// Tunnel is a VPN we run ourselves. Run blocks until it ends.
type Tunnel interface {
	Validate(Profile) error
	Run(context.Context, Profile, Host) error
}

// Info is what a VPN service reports about itself.
type Info struct {
	State  State
	Detail string
	Addrs  []netip.Addr // its own addresses, used to find its interface
}

// Choice is an option the user can pick, such as an account.
type Choice struct {
	Value string `json:"value"`
	Label string `json:"label"`
}

// Located is an adapter that runs a program: Tool names it and gives the path
// it would run, or "" when the program is not installed.
type Located interface {
	Tool() (name, path string)
}

// Checked is an adapter that can say whether its installed program works:
// status is "ok", "failed" or "login" (installed but not logged in).
type Checked interface {
	Check(ctx context.Context) (status, detail, fix string)
}

// Service is a VPN with its own background service, which we only control.
type Service interface {
	Validate(Profile) error
	Up(context.Context, Profile) error
	Down(context.Context, Profile) error
	State(context.Context, Profile) (Info, error)
	Choices(context.Context) ([]Choice, error)
}
