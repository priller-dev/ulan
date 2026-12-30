package netcfg

import (
	"errors"
	"fmt"
	"net/netip"
	"slices"
	"syscall"

	"ulan/internal/routes"
)

// Problem is something the system no longer matches.
type Problem struct {
	Check, Owner, Detail string
}

// Verify compares the journal with the system. active says whether an owner
// has a running VPN at all, and whether it has been on long enough to be
// checked; changes of a VPN still connecting are not judged.
func (m *Manager) Verify(snap routes.Snapshot, active func(owner string) (exists, settled bool)) []Problem {
	// Work on a copy, so slow system reads never hold up connecting or
	// disconnecting.
	m.mu.Lock()
	ops := slices.Clone(m.ops)
	m.mu.Unlock()
	var out []Problem
	orphans := map[string]int{}
	var order []string
	for _, o := range ops {
		exists, settled := active(o.Owner)
		if !exists {
			if orphans[o.Owner] == 0 {
				order = append(order, o.Owner)
			}
			orphans[o.Owner]++
			continue
		}
		if !settled {
			continue
		}
		switch o.Kind {
		case opRoute:
			if !hasRoute(snap, o.Dst, o.Via) {
				out = append(out, Problem{"route_missing", o.Owner, fmt.Sprintf("%s via %s", o.Dst, o.Via)})
			}
		case opDNS:
			if ok, err := m.sys.DNSPresent(o.Key); err == nil && !ok {
				out = append(out, Problem{"dns_missing", o.Owner, o.Key})
			}
		case opProcess:
			if err := syscall.Kill(o.PID, 0); errors.Is(err, syscall.ESRCH) {
				out = append(out, Problem{"process_gone", o.Owner, fmt.Sprintf("pid %d (%s)", o.PID, o.Path)})
			}
		}
	}
	for _, owner := range order {
		out = append(out, Problem{"orphan_change", owner, fmt.Sprintf("%d changes kept for a VPN that is not running", orphans[owner])})
	}
	return out
}

// hasRoute: via is our interface, or a gateway address (any interface will do).
func hasRoute(snap routes.Snapshot, dst, via string) bool {
	p, err := netip.ParsePrefix(dst)
	if err != nil {
		return true // nothing to judge
	}
	_, viaGateway := netip.ParseAddr(via)
	for _, r := range snap.Routes {
		if r.Dst == p && (via == "" || viaGateway == nil || r.Iface == via) {
			return true
		}
	}
	return false
}
