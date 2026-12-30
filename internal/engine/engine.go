// Package engine owns the state of every connection and the profile list.
package engine

import (
	"context"
	"crypto/rand"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"maps"
	"net/netip"
	"os"
	"slices"
	"sync"
	"time"

	"ulan/internal/config"
	"ulan/internal/ifstat"
	"ulan/internal/logx"
	"ulan/internal/netcfg"
	"ulan/internal/outlog"
	"ulan/internal/routes"
	"ulan/internal/vpn"
)

const maxReconnects = 2 // low, so a changed password cannot lock an account

type Status struct {
	Name        string    `json:"name"`
	Type        string    `json:"type"`
	State       vpn.State `json:"state"`
	Detail      string    `json:"detail,omitempty"`
	Interface   string    `json:"interface,omitempty"`
	Addresses   []string  `json:"addresses,omitempty"`
	Routes      []string  `json:"routes,omitempty"`
	RoutesKnown bool      `json:"routes_known,omitempty"` // routes are from the last connection
	FullTunnel  bool      `json:"full_tunnel,omitempty"`
	Attempt     int       `json:"attempt,omitempty"` // tunnels: connects started since the engine started

	// Facts about a running tunnel, for the app. Services have only traffic.
	ServerAddr  string     `json:"server_addr,omitempty"`
	Since       *time.Time `json:"since,omitempty"`
	Reconnects  int        `json:"reconnects,omitempty"` // since local midnight
	DNS         []string   `json:"dns,omitempty"`
	Domains     []string   `json:"domains,omitempty"`
	MTU         int        `json:"mtu,omitempty"`
	KeptOutside []string   `json:"kept_outside,omitempty"`
	RxBytes     uint64     `json:"rx_bytes,omitempty"`
	TxBytes     uint64     `json:"tx_bytes,omitempty"`
	Cipher      string     `json:"cipher,omitempty"`
	TLS         string     `json:"tls,omitempty"`
}

// Overlap is two networks that contain the same addresses. B is either a
// profile or a local network.
type Overlap struct {
	A    string `json:"a"`
	ANet string `json:"a_net"`
	B    string `json:"b"`
	BNet string `json:"b_net"`
	Live bool   `json:"live"` // both sides are connected now
}

type Network struct {
	Interface string   `json:"interface"`
	Subnets   []string `json:"subnets"`
}

type Report struct {
	Statuses []Status  `json:"statuses"`
	Overlaps []Overlap `json:"overlaps"`
	Local    []Network `json:"local"`
}

// Client is whoever asked to connect.
type Client struct {
	Ask    func(context.Context, vpn.Question) (string, error)
	Notify func(Status)
}

type Engine struct {
	Net        *netcfg.Manager
	Tunnels    map[string]vpn.Tunnel
	Services   map[string]vpn.Service
	ConfigPath string
	KnownPath  string // last seen networks of each profile
	Reserved   []string
	Log        *slog.Logger // nil: nothing is logged
	Backoff    time.Duration
	Offline    time.Duration // how long to keep retrying an unreachable server; 0: 5 min
	Routes     func() (routes.Snapshot, error)
	Settle     time.Duration                              // how long a VPN is on before self-checks judge it; 0: 10 s
	Output     *outlog.Store                              // each VPN's recent output; nil: none kept
	Counters   func() (map[string]ifstat.Counters, error) // nil: no traffic shown
	// how long one reading of Counters serves every status; 0: 1 s, < 0: none
	CountersMaxAge time.Duration

	cfgMu    sync.Mutex
	mu       sync.Mutex
	sessions map[string]*session
	last     map[string]Status // why a tunnel is no longer running
	known    map[string][]string
	// when each profile last started reconnecting, for the self-checks
	reconnects map[string][]time.Time
	daily      map[string]dayCount        // reconnects per local day; the self-checks trim `reconnects`
	attempts   map[string]int             // connects started per tunnel
	reported   map[string]bool            // anomalies already logged
	counterErr string                     // last traffic error logged, so it is logged once
	counters   map[string]ifstat.Counters // last reading, reused for CountersMaxAge
	countedAt  time.Time
}

type session struct {
	engine  *Engine
	profile vpn.Profile
	cancel  context.CancelFunc
	done    chan struct{}
	settled chan struct{} // closed on the first On or on the end
	once    sync.Once
	netMu   sync.Mutex // held while applying settings, so none land after cleanup

	mu      sync.Mutex
	status  Status
	client  *Client // nil once connected
	answers map[vpn.QuestionKind]string
	token   string
	hook    func(map[string]string) error
	iface   string
	addr    netip.Addr
	set     vpn.Settings // the settings applied for this connection
	cipher  string
	tls     string
	wasOn   bool
	onSince time.Time
	err     error

	log *slog.Logger
	out *logx.Repeats // the VPN program's output
}

// Logger returns the engine's logger, never nil.
func (e *Engine) Logger() *slog.Logger {
	if e.Log == nil {
		return logx.Discard()
	}
	return e.Log
}

// vpnLogger is the logger for one profile, with the request id from ctx.
func (e *Engine) vpnLogger(ctx context.Context, p vpn.Profile) *slog.Logger {
	l := e.Logger()
	if e.Output != nil {
		l = slog.New(teeHandler{l.Handler(), e, p.Name})
	}
	l = l.With("vpn", p.Name, "type", p.Type)
	if id := logx.Request(ctx); id != "" {
		l = l.With("req", id)
	}
	return l
}

// ReconnectsSince counts how often name started reconnecting since t.
func (e *Engine) ReconnectsSince(name string, t time.Time) int {
	e.mu.Lock()
	defer e.mu.Unlock()
	n := 0
	for _, at := range e.reconnects[name] {
		if !at.Before(t) {
			n++
		}
	}
	return n
}

// noteReconnect records that name started reconnecting at t.
func (e *Engine) noteReconnect(name string, t time.Time) {
	e.mu.Lock()
	defer e.mu.Unlock()
	e.init()
	e.reconnects[name] = append(e.reconnects[name], t)
	day := t.Format(time.DateOnly)
	if d := e.daily[name]; d.day == day {
		e.daily[name] = dayCount{day, d.n + 1}
	} else if d.day < day {
		e.daily[name] = dayCount{day, 1}
	}
}

type dayCount struct {
	day string // YYYY-MM-DD, local time
	n   int
}

// reconnectsToday counts name's reconnects since local midnight. e.mu is held.
func (e *Engine) reconnectsToday(name string, now time.Time) int {
	if d := e.daily[name]; d.day == now.Format(time.DateOnly) {
		return d.n
	}
	return 0
}

func (e *Engine) init() {
	if e.sessions == nil {
		e.sessions, e.last = map[string]*session{}, map[string]Status{}
		e.known, e.reconnects = map[string][]string{}, map[string][]time.Time{}
		e.daily, e.attempts = map[string]dayCount{}, map[string]int{}
		if b, err := os.ReadFile(e.KnownPath); err == nil {
			_ = json.Unmarshal(b, &e.known)
		}
	}
}

func (e *Engine) Validate(p vpn.Profile) error {
	if err := p.Validate(); err != nil {
		return err
	}
	if t, ok := e.Tunnels[p.Type]; ok {
		return t.Validate(p)
	}
	if s, ok := e.Services[p.Type]; ok {
		return s.Validate(p)
	}
	return fmt.Errorf("unknown VPN type %q", p.Type)
}

func (e *Engine) profile(name string) (vpn.Profile, error) {
	f, err := config.Load(e.ConfigPath)
	if err != nil {
		return vpn.Profile{}, err
	}
	p, ok := f.Find(name)
	if !ok {
		return p, fmt.Errorf("no profile named %q", name)
	}
	return p, e.Validate(p)
}

func (e *Engine) Profiles() ([]vpn.Profile, error) {
	f, err := config.Load(e.ConfigPath)
	return f.Profiles, err
}

// SaveProfile adds p, or replaces the profile called old.
func (e *Engine) SaveProfile(p vpn.Profile, old string) error {
	if slices.Contains(e.Reserved, p.Name) {
		return fmt.Errorf("%q is a command name; pick another name", p.Name)
	}
	if err := e.Validate(p); err != nil {
		return err
	}
	e.cfgMu.Lock()
	defer e.cfgMu.Unlock()
	f, err := config.Load(e.ConfigPath)
	if err != nil {
		return err
	}
	_, taken := f.Find(p.Name)
	switch i := slices.IndexFunc(f.Profiles, func(q vpn.Profile) bool { return q.Name == old }); {
	case old == "" && taken:
		return fmt.Errorf("%q already exists", p.Name)
	case old == "":
		f.Profiles = append(f.Profiles, p)
	case i < 0:
		return fmt.Errorf("no profile named %q", old)
	case p.Name != old && taken:
		return fmt.Errorf("%q already exists", p.Name)
	case p.Name != old && e.running(old):
		return fmt.Errorf("disconnect %q before renaming it", old)
	default:
		f.Profiles[i] = p
	}
	if err := config.Save(e.ConfigPath, f); err != nil {
		return err
	}
	if old != "" && old != p.Name {
		if err := e.Output.Rename(old, p.Name); err != nil {
			e.Logger().Warn("error", "what", "output file", "vpn", old, "error", err.Error())
		}
		e.mu.Lock()
		e.init()
		e.known[p.Name] = e.known[old]
		delete(e.known, old)
		e.saveKnown()
		e.mu.Unlock()
	}
	return nil
}

func (e *Engine) DeleteProfile(name string) error {
	if e.running(name) {
		return fmt.Errorf("disconnect %q first", name)
	}
	e.cfgMu.Lock()
	defer e.cfgMu.Unlock()
	f, err := config.Load(e.ConfigPath)
	if err != nil {
		return err
	}
	if _, ok := f.Find(name); !ok {
		return fmt.Errorf("no profile named %q", name)
	}
	f.Profiles = slices.DeleteFunc(f.Profiles, func(p vpn.Profile) bool { return p.Name == name })
	if err := config.Save(e.ConfigPath, f); err != nil {
		return err
	}
	if err := e.Output.Remove(name); err != nil {
		e.Logger().Warn("error", "what", "output file", "vpn", name, "error", err.Error())
	}
	e.mu.Lock()
	e.init()
	delete(e.known, name)
	delete(e.daily, name)
	delete(e.last, name)
	e.saveKnown()
	e.mu.Unlock()
	return nil
}

func (e *Engine) Choices(ctx context.Context, typ string) ([]vpn.Choice, error) {
	if s, ok := e.Services[typ]; ok {
		return s.Choices(logx.Quiet(ctx))
	}
	return nil, nil
}

func (e *Engine) running(name string) bool {
	e.mu.Lock()
	defer e.mu.Unlock()
	return e.sessions[name] != nil
}

// Connect returns once the VPN is on or has failed. If ctx ends first, the
// attempt is cancelled.
func (e *Engine) Connect(ctx context.Context, name string, c Client) error {
	p, err := e.profile(name)
	if err != nil {
		return err
	}
	if svc, ok := e.Services[p.Type]; ok {
		return e.connectService(ctx, svc, p, c)
	}

	e.mu.Lock()
	e.init()
	if e.sessions[name] != nil {
		e.mu.Unlock()
		return fmt.Errorf("%q is already running", name)
	}
	runCtx, cancel := context.WithCancel(context.Background())
	s := &session{
		engine: e, profile: p, cancel: cancel, client: &c,
		done: make(chan struct{}), settled: make(chan struct{}),
		answers: map[vpn.QuestionKind]string{},
		status:  Status{Name: p.Name, Type: p.Type, State: vpn.Connecting, Attempt: e.attempts[name] + 1},
		log:     e.vpnLogger(ctx, p),
	}
	s.out = logx.NewRepeats(
		func(l string) { s.log.Info("output", "line", l) },
		func(l string, n int) { s.log.Info("output_repeated", "line", l, "n", n) },
		time.Minute)
	e.sessions[name] = s
	e.attempts[name]++
	delete(e.last, name)
	e.mu.Unlock()

	go s.run(runCtx, e.Tunnels[p.Type])
	select {
	case <-s.settled:
	case <-ctx.Done():
		cancel()
		<-s.done
		return ctx.Err()
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.err
}

func (e *Engine) connectService(ctx context.Context, svc vpn.Service, p vpn.Profile, c Client) error {
	log := e.vpnLogger(ctx, p)
	ctx = logx.WithVPN(ctx, p.Name) // for the commands it runs
	fail := func(err error) error {
		log.Warn("anomaly", "check", "service_error", "detail", err.Error())
		return err
	}
	log.Info("state", "state", vpn.Connecting)
	c.Notify(Status{Name: p.Name, Type: p.Type, State: vpn.Connecting})
	if err := svc.Up(ctx, p); err != nil {
		return fail(err)
	}
	for range 20 {
		info, err := svc.State(ctx, p)
		if err != nil {
			return fail(err)
		}
		if info.State == vpn.On {
			log.Info("state", "state", info.State, "detail", info.Detail)
			c.Notify(Status{Name: p.Name, Type: p.Type, State: info.State, Detail: info.Detail})
			return nil
		}
		if info.State == vpn.NeedsInput {
			log.Info("state", "state", info.State, "detail", info.Detail)
			return errors.New(info.Detail)
		}
		select {
		case <-ctx.Done():
			return ctx.Err()
		case <-time.After(time.Second):
		}
	}
	return fail(errors.New("did not connect in time"))
}

func (e *Engine) Disconnect(ctx context.Context, name string) error {
	e.mu.Lock()
	e.init()
	s := e.sessions[name]
	delete(e.last, name)
	e.mu.Unlock()
	if s != nil {
		s.SetState(vpn.Stopping, "")
		s.cancel()
		<-s.done
		return nil
	}
	p, err := e.profile(name)
	if err != nil {
		return err
	}
	if svc, ok := e.Services[p.Type]; ok {
		log := e.vpnLogger(ctx, p)
		if err := svc.Down(logx.WithVPN(ctx, p.Name), p); err != nil {
			log.Warn("anomaly", "check", "service_error", "detail", err.Error())
			return err
		}
		log.Info("state", "state", vpn.Off)
	}
	return nil
}

// Shutdown ends the tunnels we run. Services keep their own state.
func (e *Engine) Shutdown() {
	e.mu.Lock()
	var all []*session
	for _, s := range e.sessions {
		all = append(all, s)
	}
	e.mu.Unlock()
	for _, s := range all {
		s.cancel()
	}
	for _, s := range all {
		<-s.done
	}
}

func (e *Engine) Status(ctx context.Context) (Report, error) {
	f, err := config.Load(e.ConfigPath)
	if err != nil {
		return Report{}, err
	}
	snap := routes.Snapshot{}
	if e.Routes != nil {
		if snap, err = e.Routes(); err != nil {
			e.Logger().Warn("error", "what", "routing table", "error", err.Error())
		}
	}
	out := make([]Status, len(f.Profiles))
	addrs := make([][]netip.Addr, len(f.Profiles))
	now := time.Now()
	var wg sync.WaitGroup
	e.mu.Lock()
	e.init()
	for i, p := range f.Profiles {
		out[i] = Status{Name: p.Name, Type: p.Type, State: vpn.Off}
		if svc, ok := e.Services[p.Type]; ok {
			wg.Go(func() {
				ctx, cancel := context.WithTimeout(logx.WithVPN(logx.Quiet(ctx), p.Name), 5*time.Second)
				defer cancel()
				info, err := svc.State(ctx, p)
				if err != nil {
					info.Detail = err.Error()
				}
				out[i].State, out[i].Detail, addrs[i] = info.State, info.Detail, info.Addrs
			})
		} else if s := e.sessions[p.Name]; s != nil {
			s.mu.Lock()
			out[i] = s.status
			out[i].Interface = s.iface
			if s.addr.IsValid() {
				addrs[i] = []netip.Addr{s.addr}
			}
			s.facts(&out[i])
			s.mu.Unlock()
			out[i].Reconnects = e.reconnectsToday(p.Name, now)
		} else if l, ok := e.last[p.Name]; ok {
			out[i] = l
		} else {
			out[i].Attempt = e.attempts[p.Name]
		}
	}
	e.mu.Unlock()
	wg.Wait()

	entries := make([]entry, len(out))
	local := snap.Local()
	e.mu.Lock()
	changed := false
	for i := range out {
		st := &out[i]
		for _, a := range addrs[i] {
			st.Addresses = append(st.Addresses, a.String())
		}
		if st.Interface == "" && len(addrs[i]) > 0 {
			st.Interface = snap.IfaceOf(addrs[i][0])
		}
		var nets []netip.Prefix
		if st.State == vpn.On && st.Interface != "" {
			nets = snap.Via(st.Interface)
			if len(nets) > 0 {
				strs := prefixStrings(nets)
				if !slices.Equal(e.known[st.Name], strs) {
					e.known[st.Name], changed = strs, true
				}
			}
		} else if k := e.known[st.Name]; len(k) > 0 {
			for _, s := range k {
				if p, err := netip.ParsePrefix(s); err == nil {
					nets = append(nets, p)
				}
			}
			st.RoutesKnown = true
		}
		st.Routes = prefixStrings(nets)
		st.FullTunnel = slices.ContainsFunc(nets, func(p netip.Prefix) bool { return p.Bits() <= 1 })
		if st.FullTunnel && st.State == vpn.On {
			for _, iface := range slices.Sorted(maps.Keys(local)) {
				st.KeptOutside = append(st.KeptOutside, prefixStrings(local[iface])...)
			}
		}
		entries[i] = entry{st.Name, nets, st.State == vpn.On}
	}
	if changed {
		e.saveKnown()
	}
	e.mu.Unlock()

	e.addTraffic(out)
	// Lists are never null, so clients can use them without checks.
	r := Report{Statuses: out, Overlaps: findOverlaps(entries, local), Local: []Network{}}
	if r.Overlaps == nil {
		r.Overlaps = []Overlap{}
	}
	for iface, nets := range local {
		r.Local = append(r.Local, Network{iface, prefixStrings(nets)})
	}
	slices.SortFunc(r.Local, func(a, b Network) int { return cmpString(a.Interface, b.Interface) })
	return r, nil
}

func cmpString(a, b string) int {
	switch {
	case a < b:
		return -1
	case a > b:
		return 1
	}
	return 0
}

func prefixStrings(ps []netip.Prefix) []string {
	var out []string
	for _, p := range ps {
		out = append(out, p.String())
	}
	return out
}

// saveKnown is best effort: the list only improves the display.
func (e *Engine) saveKnown() {
	if e.KnownPath == "" {
		return
	}
	b, _ := json.Marshal(e.known)
	if err := config.WriteAtomic(e.KnownPath, b); err != nil {
		e.Logger().Warn("error", "what", "saving known networks", "error", err.Error())
	}
}

type entry struct {
	name string
	nets []netip.Prefix
	live bool
}

// findOverlaps compares the networks of every pair of profiles where at least
// one is connected, and of every profile with the local networks. Routes that
// send all traffic are left out, since they overlap everything by design.
func findOverlaps(entries []entry, local map[string][]netip.Prefix) []Overlap {
	var out []Overlap
	partial := func(p netip.Prefix) bool { return p.Bits() > 1 }
	for i, a := range entries {
		for _, b := range entries[i+1:] {
			if !a.live && !b.live {
				continue
			}
			for _, x := range a.nets {
				for _, y := range b.nets {
					if partial(x) && partial(y) && x.Overlaps(y) {
						out = append(out, Overlap{a.name, x.String(), b.name, y.String(), a.live && b.live})
					}
				}
			}
		}
		ifaces := make([]string, 0, len(local))
		for iface := range local {
			ifaces = append(ifaces, iface)
		}
		slices.Sort(ifaces)
		for _, iface := range ifaces {
			for _, x := range a.nets {
				for _, y := range local[iface] {
					if partial(x) && x.Overlaps(y) {
						out = append(out, Overlap{a.name, x.String(), "local network (" + iface + ")", y.String(), a.live})
					}
				}
			}
		}
	}
	return out
}

// Hook delivers a call from a helper process to the tunnel holding token.
func (e *Engine) Hook(token string, env map[string]string) error {
	e.mu.Lock()
	var f func(map[string]string) error
	var log *slog.Logger
	for _, s := range e.sessions {
		s.mu.Lock()
		if token != "" && s.token == token {
			f, log = s.hook, s.log
		}
		s.mu.Unlock()
	}
	e.mu.Unlock()
	if f == nil {
		e.Logger().Warn("anomaly", "check", "unknown_hook", "detail", "hook call with an unknown token")
		return errors.New("unknown hook token")
	}
	reason := env["reason"] // openconnect
	if reason == "" {
		reason = env["script_type"] // openvpn
	}
	err := f(env) // the environment itself is not logged: it may hold secrets
	if err != nil {
		log.Warn("hook", "reason", reason, "error", err.Error())
	} else {
		log.Info("hook", "reason", reason)
	}
	return err
}

func (s *session) run(ctx context.Context, t vpn.Tunnel) {
	e, name := s.engine, s.profile.Name
	var err error
	var offlineSince time.Time
	for attempt := 0; ; {
		s.mu.Lock()
		p := s.profile // TrustServer may have changed it
		s.mu.Unlock()
		err = t.Run(ctx, p, s)
		s.netMu.Lock()
		s.mu.Lock()
		s.hook, s.token, s.iface, s.addr = nil, "", "", netip.Addr{}
		s.set, s.cipher, s.tls = vpn.Settings{}, "", ""
		if !s.onSince.IsZero() && time.Since(s.onSince) > time.Minute {
			attempt = 0
		}
		s.onSince = time.Time{}
		wasOn := s.wasOn
		s.mu.Unlock()
		if rerr := e.Net.Rollback(name); rerr != nil {
			s.log.Error("net_undo", "error", rerr.Error())
			err = errors.Join(err, fmt.Errorf("cleanup incomplete: %w", rerr))
		}
		s.netMu.Unlock()
		if !errors.Is(err, vpn.ErrUnreachable) {
			offlineSince = time.Time{}
		} else if ctx.Err() == nil && wasOn {
			// The network is down (Wi-Fi off, just woken): wait for it
			// without using up the reconnects meant for real failures.
			if offlineSince.IsZero() {
				offlineSince = time.Now()
			}
			limit := e.Offline
			if limit == 0 {
				limit = 5 * time.Minute
			}
			if time.Since(offlineSince) < limit {
				s.log.Info("waiting_for_network", "error", err.Error())
				s.SetState(vpn.Reconnecting, "waiting for the network")
				select {
				case <-ctx.Done():
				case <-time.After(e.Backoff):
				}
				continue
			}
		}
		if ctx.Err() != nil || !wasOn || errors.Is(err, vpn.ErrAuth) || attempt >= maxReconnects {
			break
		}
		attempt++
		s.log.Warn("reconnect", "attempt", attempt, "max", maxReconnects, "error", fmt.Sprint(err))
		e.noteReconnect(name, time.Now())
		s.SetState(vpn.Reconnecting, "")
		select {
		case <-ctx.Done():
		case <-time.After(time.Duration(attempt) * e.Backoff):
		}
	}

	e.mu.Lock()
	delete(e.sessions, name)
	if ctx.Err() == nil {
		s.log.Warn("state", "state", vpn.Failed, "detail", fmt.Sprint(err))
		e.last[name] = Status{Name: name, Type: s.profile.Type, State: vpn.Failed, Detail: err.Error(), Attempt: s.status.Attempt}
	}
	e.mu.Unlock()
	s.mu.Lock()
	if s.err = err; ctx.Err() != nil {
		s.err = errors.New("cancelled")
	}
	clear(s.answers)
	s.mu.Unlock()
	s.out.Close()
	if ctx.Err() != nil {
		s.log.Info("state", "state", vpn.Off)
	}
	s.cancel()
	close(s.done)
	s.once.Do(func() { close(s.settled) })
}

// The methods below implement vpn.Host.

func (s *session) Ask(ctx context.Context, q vpn.Question) (string, error) {
	// A trust answer is never reused: each certificate needs its own yes.
	trust := q.Kind == vpn.TrustServer
	s.mu.Lock()
	answer, ok := s.answers[q.Kind]
	c := s.client
	changed := s.profile.ServerCert != ""
	s.mu.Unlock()
	if ok && !trust {
		return answer, nil
	}
	if trust {
		s.log.Info("trust_asked", "fingerprint", q.Fingerprint, "changed", changed, "user_present", c != nil)
	}
	if c == nil {
		return "", fmt.Errorf("%w: input needed, connect again", vpn.ErrAuth)
	}
	s.SetState(vpn.NeedsInput, q.Prompt)
	answer, err := c.Ask(ctx, q)
	if err != nil {
		return "", err
	}
	if trust {
		if answer != q.Fingerprint {
			s.log.Info("trust_declined", "fingerprint", q.Fingerprint, "changed", changed)
		}
		return answer, nil
	}
	s.mu.Lock()
	s.answers[q.Kind] = answer
	s.mu.Unlock()
	return answer, nil
}

// TrustServer saves pin as the profile's trusted server fingerprint, for this
// and later connections.
func (s *session) TrustServer(pin string) error {
	p, err := s.engine.profile(s.profile.Name)
	if err != nil {
		return err
	}
	changed := p.ServerCert != ""
	p.ServerCert = pin
	if err := s.engine.SaveProfile(p, p.Name); err != nil {
		return err
	}
	s.mu.Lock()
	s.profile.ServerCert = pin
	s.mu.Unlock()
	s.log.Info("trust_saved", "fingerprint", pin, "changed", changed)
	return nil
}

func (s *session) Hook(f func(map[string]string) error) string {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.token, s.hook = rand.Text(), f
	return s.token
}

func (s *session) Apply(v vpn.Settings) ([]string, error) {
	s.netMu.Lock()
	defer s.netMu.Unlock()
	s.mu.Lock()
	ended := s.token == ""
	s.mu.Unlock()
	if ended {
		return nil, errors.New("the connection has ended")
	}
	w, err := s.engine.Net.Apply(s.profile.Name, v)
	if err == nil {
		s.mu.Lock()
		s.iface, s.addr, s.set = v.Interface, v.Address, v
		s.mu.Unlock()
		s.engine.keep(s.profile.Name, "engine", "info", routesLine(v))
	}
	return w, err
}

func (s *session) RefreshServerRoute() error {
	return s.engine.Net.RefreshServerRoute(s.profile.Name)
}

func (s *session) TrackProcess(pid int, path string) error {
	return s.engine.Net.TrackProcess(s.profile.Name, pid, path)
}

func (s *session) SetState(st vpn.State, detail string) {
	s.mu.Lock()
	if s.status.State == vpn.Stopping { // nothing may follow except the end
		s.mu.Unlock()
		return
	}
	s.status.State, s.status.Detail = st, detail
	status, c := s.status, s.client
	if st == vpn.On {
		s.wasOn, s.client, s.onSince = true, nil, time.Now()
	}
	s.mu.Unlock()
	s.log.Info("state", "state", st, "detail", detail)
	if c != nil {
		c.Notify(status)
	}
	if st == vpn.On {
		s.once.Do(func() { close(s.settled) })
	}
}

// Log takes a line of the VPN program's output.
func (s *session) Log(format string, args ...any) {
	line := fmt.Sprintf(format, args...)
	if cipher, tls := parseCipher(line); cipher != "" || tls != "" {
		s.mu.Lock()
		if cipher != "" && (cipher != "ESP" || s.cipher == "") {
			s.cipher = cipher
		}
		if tls != "" {
			s.tls = tls
		}
		s.mu.Unlock()
	}
	s.out.Line(line)
}

func (s *session) Logger() *slog.Logger { return s.log }
