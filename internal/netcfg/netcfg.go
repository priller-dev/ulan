// Package netcfg owns every route and DNS change. Each change is written to a
// journal before it is made, so it can be undone even after a crash.
package netcfg

import (
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"net/netip"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"syscall"
	"time"

	"ulan/internal/config"
	"ulan/internal/vpn"
)

const (
	opRoute   = "route"
	opDNS     = "dns"
	opProcess = "process"
)

// op is one undoable change.
type op struct {
	Owner  string `json:"owner"`
	Kind   string `json:"kind"`
	Dst    string `json:"dst,omitempty"`
	Via    string `json:"via,omitempty"`
	Server bool   `json:"server,omitempty"` // route that keeps the VPN server reachable
	Key    string `json:"key,omitempty"`
	PID    int    `json:"pid,omitempty"`
	Path   string `json:"path,omitempty"`
}

var errExists = errors.New("route already exists")

// System is the part that touches the OS.
type System interface {
	DefaultGateway() (via string, err error)
	SetAddress(iface string, addr netip.Addr, mtu int) error
	AddRoute(dst, via string) error
	DeleteRoute(dst, via string) error
	SetDNS(key string, servers []netip.Addr, search, match []string) error
	RemoveDNS(key string) error
	DNSPresent(key string) (bool, error)
	ProcessPath(pid int) string
}

type Manager struct {
	Log  *slog.Logger // nil: changes are not logged
	mu   sync.Mutex
	sys  System
	path string
	ops  []op
}

// New opens the journal in dir and undoes whatever a previous run left behind.
func New(dir string, sys System) (*Manager, error) {
	m := &Manager{sys: sys, path: filepath.Join(dir, "journal.json")}
	b, err := os.ReadFile(m.path)
	if err != nil && !errors.Is(err, os.ErrNotExist) {
		return nil, err
	}
	if len(b) > 0 {
		if err := json.Unmarshal(b, &m.ops); err != nil {
			return nil, fmt.Errorf("%s is damaged: %w", m.path, err)
		}
	}
	if len(m.ops) == 0 {
		return m, nil
	}
	for _, o := range m.ops {
		if o.Kind == opProcess {
			m.stopProcess(o)
		}
	}
	return m, m.undo(func(op) bool { return true })
}

func (m *Manager) stopProcess(o op) {
	// The PID may have been reused, so only stop it if it is still our program.
	same := func() bool { return o.PID > 1 && m.sys.ProcessPath(o.PID) == o.Path }
	if !same() {
		return
	}
	_ = syscall.Kill(o.PID, syscall.SIGTERM)
	for range 30 {
		time.Sleep(100 * time.Millisecond)
		if !same() {
			return
		}
	}
	_ = syscall.Kill(o.PID, syscall.SIGKILL)
}

func (m *Manager) save() error {
	b, err := json.MarshalIndent(m.ops, "", "  ")
	if err != nil {
		return err
	}
	return config.WriteAtomic(m.path, b)
}

// do journals o, then performs it.
func (m *Manager) do(o op, f func() error) error {
	m.ops = append(m.ops, o)
	if err := m.save(); err != nil {
		m.ops = m.ops[:len(m.ops)-1]
		return fmt.Errorf("cannot record change, so not making it: %w", err)
	}
	if err := f(); err != nil {
		m.logOp("net_change", o, err)
		m.ops = m.ops[:len(m.ops)-1]
		return errors.Join(err, m.save())
	}
	m.logOp("net_change", o, nil)
	return nil
}

func (m *Manager) logOp(msg string, o op, err error) {
	if m.Log == nil {
		return
	}
	attrs := []any{"vpn", o.Owner, "kind", o.Kind}
	for _, kv := range [][2]string{{"dst", o.Dst}, {"via", o.Via}, {"key", o.Key}} {
		if kv[1] != "" {
			attrs = append(attrs, kv[0], kv[1])
		}
	}
	if o.PID != 0 {
		attrs = append(attrs, "pid", o.PID)
	}
	if err != nil {
		m.Log.Warn(msg, append(attrs, "error", err.Error())...)
		return
	}
	m.Log.Info(msg, attrs...)
}

func (m *Manager) TrackProcess(owner string, pid int, path string) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	return m.do(op{Owner: owner, Kind: opProcess, PID: pid, Path: path}, func() error { return nil })
}

var fullTunnel = []netip.Prefix{netip.MustParsePrefix("0.0.0.0/1"), netip.MustParsePrefix("128.0.0.0/1")}

// Apply configures a tunnel. On error everything it did is undone.
func (m *Manager) Apply(owner string, s vpn.Settings) (warnings []string, err error) {
	m.mu.Lock()
	defer m.mu.Unlock()

	full := s.Full
	var include []netip.Prefix
	for _, p := range s.Include {
		p = p.Masked()
		if p.Bits() == 0 {
			full = true
		} else if !slices.Contains(include, p) {
			include = append(include, p)
		}
	}
	switch {
	case full && !s.Server.IsValid():
		return nil, errors.New("this VPN wants all traffic, but its server address is unknown, so it could not stay reachable")
	case full:
		include = append(slices.Clone(fullTunnel), include...)
		warnings = append(warnings, "all traffic goes through this VPN, except IPv6")
	case len(include) == 0:
		warnings = append(warnings, "the server sent no networks, so nothing goes through this VPN")
	}
	w, err := m.conflicts(owner, include)
	if err != nil {
		return nil, err
	}
	warnings = append(warnings, w...)

	defer func() {
		if err != nil {
			err = errors.Join(err, m.undo(func(o op) bool { return o.Owner == owner && o.Kind != opProcess }))
		}
	}()
	gw, err := m.sys.DefaultGateway()
	if err != nil {
		return nil, fmt.Errorf("no internet connection: %w", err)
	}
	if s.Server.IsValid() {
		o := op{Owner: owner, Dst: host(s.Server), Via: gw, Server: true}
		err := m.route(o)
		if errors.Is(err, errExists) && !m.serverRouteHeld(o.Dst) {
			// Usually a temporary entry macOS made for the connection to the
			// server, which disappears once the tunnel takes over. Replace it.
			_ = m.sys.DeleteRoute(o.Dst, "")
			err = m.route(o)
		}
		if err != nil && !errors.Is(err, errExists) {
			return nil, fmt.Errorf("cannot keep the VPN server reachable: %w", err)
		}
	}
	if err := m.sys.SetAddress(s.Interface, s.Address, s.MTU); err != nil {
		return nil, err
	}
	for _, p := range s.Exclude {
		if p.Bits() == 0 { // "everything else": already goes outside the VPN
			continue
		}
		if err := m.route(op{Owner: owner, Dst: p.Masked().String(), Via: gw}); err != nil && !errors.Is(err, errExists) {
			return nil, err
		}
	}
	for _, p := range include {
		if err := m.route(op{Owner: owner, Dst: p.String(), Via: s.Interface}); err != nil {
			if errors.Is(err, errExists) {
				err = fmt.Errorf("network %s is already routed through another VPN or app; turn that off first", p)
			}
			return nil, err
		}
	}
	if len(s.DNS) > 0 {
		match := s.Domains
		if full {
			match = nil // nil means every name
		} else if len(match) == 0 {
			return append(warnings, "the server sent DNS servers but no domains; set match_domains in the profile to use them"), nil
		}
		key := "State:/Network/Service/" + s.Interface + "/DNS"
		if err := m.do(op{Owner: owner, Kind: opDNS, Key: key}, func() error {
			return m.sys.SetDNS(key, s.DNS, s.Domains, match)
		}); err != nil {
			return nil, err
		}
	}
	return warnings, nil
}

// serverRouteHeld reports whether another of our VPNs keeps dst reachable.
func (m *Manager) serverRouteHeld(dst string) bool {
	for _, o := range m.ops {
		if o.Kind == opRoute && o.Server && o.Dst == dst {
			return true
		}
	}
	return false
}

func host(a netip.Addr) string { return netip.PrefixFrom(a, a.BitLen()).String() }

func (m *Manager) route(o op) error {
	o.Kind = opRoute
	return m.do(o, func() error { return m.sys.AddRoute(o.Dst, o.Via) })
}

func (m *Manager) conflicts(owner string, include []netip.Prefix) (warnings []string, err error) {
	for _, o := range m.ops {
		if o.Owner == owner || o.Kind != opRoute || o.Server || !strings.HasPrefix(o.Via, "utun") {
			continue
		}
		other, err := netip.ParsePrefix(o.Dst)
		if err != nil {
			continue
		}
		for _, p := range include {
			p = p.Masked()
			switch {
			case p == other && p.Bits() <= 1:
				return nil, fmt.Errorf("%q already sends all traffic through itself; disconnect it first", o.Owner)
			case p == other:
				return nil, fmt.Errorf("network %s is already used by %q; disconnect it first", p, o.Owner)
			case p.Overlaps(other) && p.Bits() > 1 && other.Bits() > 1:
				warnings = append(warnings, fmt.Sprintf("network %s overlaps %s from %q", p, other, o.Owner))
			}
		}
	}
	return warnings, nil
}

// RefreshServerRoute points the server route at the current gateway, which
// changes when the user moves to another network.
func (m *Manager) RefreshServerRoute(owner string) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	for i, o := range m.ops {
		if o.Owner != owner || !o.Server {
			continue
		}
		gw, err := m.sys.DefaultGateway()
		if err != nil {
			return err
		}
		_ = m.sys.DeleteRoute(o.Dst, o.Via) // often already gone with the old network
		m.ops[i].Via = gw
		if err := m.save(); err != nil {
			return err
		}
		if err := m.sys.AddRoute(o.Dst, gw); err != nil && !errors.Is(err, errExists) {
			return err
		}
	}
	return nil
}

// Rollback undoes everything done for owner.
func (m *Manager) Rollback(owner string) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	return m.undo(func(o op) bool { return o.Owner == owner })
}

// undo reverts matching changes, newest first. Changes that could not be
// reverted stay in the journal and are tried again on the next start.
func (m *Manager) undo(match func(op) bool) error {
	var errs []error
	var keep []op
	for i := len(m.ops) - 1; i >= 0; i-- {
		o := m.ops[i]
		var err error
		if match(o) {
			switch o.Kind {
			case opRoute:
				err = m.sys.DeleteRoute(o.Dst, o.Via)
			case opDNS:
				err = m.sys.RemoveDNS(o.Key)
			}
			m.logOp("net_undo", o, err)
			if err == nil {
				continue
			}
			errs = append(errs, err)
		}
		keep = append([]op{o}, keep...)
	}
	m.ops = keep
	return errors.Join(append(errs, m.save())...)
}
