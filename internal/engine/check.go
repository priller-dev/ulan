package engine

import (
	"context"
	"fmt"
	"net/netip"
	"time"

	"ulan/internal/netcfg"
	"ulan/internal/vpn"
)

const (
	defaultSettle  = 10 * time.Second
	stormWindow    = 10 * time.Minute
	stormReconnect = 3 // more than this many in stormWindow is a storm
)

// Running reports whether the engine runs a tunnel named name.
func (e *Engine) Running(name string) bool { return e.running(name) }

// Check compares what the engine believes with the system, logs each new
// problem as an anomaly and returns all current ones. A problem that stays is
// logged once; if it goes away and comes back, it is logged again.
func (e *Engine) Check(ctx context.Context) []netcfg.Problem {
	settle := e.Settle
	if settle == 0 {
		settle = defaultSettle
	}
	type info struct {
		settled bool
		addr    string
		hasAddr bool
	}
	e.mu.Lock()
	e.init()
	sessions := map[string]info{}
	for name, s := range e.sessions {
		s.mu.Lock()
		on := s.status.State == vpn.On && !s.onSince.IsZero() && time.Since(s.onSince) >= settle
		sessions[name] = info{settled: on, addr: s.addr.String(), hasAddr: s.addr.IsValid()}
		s.mu.Unlock()
	}
	var stormy []string
	cut := time.Now().Add(-stormWindow)
	for name, times := range e.reconnects {
		var keep []time.Time
		for _, t := range times {
			if t.After(cut) {
				keep = append(keep, t)
			}
		}
		if len(keep) == 0 {
			delete(e.reconnects, name)
			continue
		}
		e.reconnects[name] = keep
		if len(keep) > stormReconnect {
			stormy = append(stormy, name)
		}
	}
	e.mu.Unlock()

	var problems []netcfg.Problem
	if e.Routes != nil && e.Net != nil {
		snap, err := e.Routes()
		if err == nil {
			problems = e.Net.Verify(snap, func(owner string) (bool, bool) {
				i, ok := sessions[owner]
				return ok, i.settled
			})
			for name, i := range sessions {
				if i.settled && i.hasAddr {
					if a, err := parseAddr(i.addr); err == nil && snap.IfaceOf(a) == "" {
						problems = append(problems, netcfg.Problem{Check: "no_interface", Owner: name,
							Detail: "no interface holds " + i.addr})
					}
				}
			}
		}
	}
	for _, name := range stormy {
		problems = append(problems, netcfg.Problem{Check: "reconnect_storm", Owner: name,
			Detail: fmt.Sprintf("more than %d reconnects in %s", stormReconnect, stormWindow)})
	}

	seen := map[string]bool{}
	e.mu.Lock()
	for _, p := range problems {
		key := p.Check + "|" + p.Owner + "|" + p.Detail
		seen[key] = true
		if !e.reported[key] {
			e.Logger().WarnContext(ctx, "anomaly", "check", p.Check, "vpn", p.Owner, "detail", p.Detail)
		}
	}
	e.reported = seen
	e.mu.Unlock()
	return problems
}

// Watch runs Check every interval, and again shortly after the computer
// wakes from sleep, until ctx ends.
func (e *Engine) Watch(ctx context.Context, every time.Duration) {
	tick := time.NewTicker(every)
	defer tick.Stop()
	last := time.Now()
	for {
		select {
		case <-ctx.Done():
			return
		case <-tick.C:
		}
		now := time.Now()
		// The monotonic clock stops during sleep; the wall clock does not.
		slept := now.Round(0).Sub(last.Round(0)) - now.Sub(last)
		last = now
		if slept > 15*time.Second {
			e.Logger().Info("wake", "slept_s", int(slept.Seconds()))
			select {
			case <-ctx.Done():
				return
			case <-time.After(5 * time.Second): // let the network come back first
			}
		}
		e.Check(ctx)
	}
}

func parseAddr(s string) (netip.Addr, error) { return netip.ParseAddr(s) }
