// Package routes reads the system routing table, to show which networks each
// VPN reaches and where they overlap.
package routes

import (
	"net"
	"net/netip"
	"slices"
	"strings"
	"syscall"

	"golang.org/x/net/route"
)

type Route struct {
	Dst   netip.Prefix
	Iface string
}

type Snapshot struct {
	Routes []Route
	Addrs  map[string][]netip.Prefix // interface → its IPv4 addresses
}

// Take reads the IPv4 routing table and interface addresses. No root needed.
func Take() (Snapshot, error) {
	s := Snapshot{Addrs: map[string][]netip.Prefix{}}
	ifaces, err := net.Interfaces()
	if err != nil {
		return s, err
	}
	names := map[int]string{}
	for _, ifc := range ifaces {
		names[ifc.Index] = ifc.Name
		if ifc.Flags&net.FlagUp == 0 {
			continue
		}
		addrs, _ := ifc.Addrs()
		for _, a := range addrs {
			if n, ok := a.(*net.IPNet); ok {
				ip, ok := netip.AddrFromSlice(n.IP)
				ones, _ := n.Mask.Size()
				if ok && ip.Unmap().Is4() {
					s.Addrs[ifc.Name] = append(s.Addrs[ifc.Name], netip.PrefixFrom(ip.Unmap(), ones))
				}
			}
		}
	}
	b, err := route.FetchRIB(syscall.AF_INET, route.RIBTypeRoute, 0)
	if err != nil {
		return s, err
	}
	msgs, err := route.ParseRIB(route.RIBTypeRoute, b)
	if err != nil {
		return s, err
	}
	for _, m := range msgs {
		rm, ok := m.(*route.RouteMessage)
		if !ok || rm.Flags&syscall.RTF_UP == 0 || rm.Flags&(syscall.RTF_LLINFO|syscall.RTF_WASCLONED) != 0 {
			continue
		}
		if p, ok := prefix(rm); ok && names[rm.Index] != "" {
			s.Routes = append(s.Routes, Route{p, names[rm.Index]})
		}
	}
	return s, nil
}

func prefix(rm *route.RouteMessage) (netip.Prefix, bool) {
	if len(rm.Addrs) <= syscall.RTAX_DST {
		return netip.Prefix{}, false
	}
	dst, ok := rm.Addrs[syscall.RTAX_DST].(*route.Inet4Addr)
	if !ok {
		return netip.Prefix{}, false
	}
	bits := 32
	if rm.Flags&syscall.RTF_HOST == 0 {
		bits = -1
		if len(rm.Addrs) > syscall.RTAX_NETMASK {
			if nm, ok := rm.Addrs[syscall.RTAX_NETMASK].(*route.Inet4Addr); ok {
				ones, total := net.IPMask(nm.IP[:]).Size()
				if total == 0 {
					return netip.Prefix{}, false
				}
				bits = ones
			}
		}
		if bits < 0 {
			if dst.IP == [4]byte{} {
				bits = 0
			} else {
				bits = 32
			}
		}
	}
	return netip.PrefixFrom(netip.AddrFrom4(dst.IP), bits).Masked(), true
}

// IfaceOf returns the interface holding address a.
func (s Snapshot) IfaceOf(a netip.Addr) string {
	for name, ps := range s.Addrs {
		for _, p := range ps {
			if p.Addr() == a {
				return name
			}
		}
	}
	return ""
}

var (
	multicast = netip.MustParsePrefix("224.0.0.0/4")
	linkLocal = netip.MustParsePrefix("169.254.0.0/16")
	broadcast = netip.MustParsePrefix("255.255.255.255/32")
)

// noise is a route inside a special range. Wider routes that merely contain
// one, such as 128.0.0.0/1, are real.
func noise(p netip.Prefix) bool {
	inside := func(r netip.Prefix) bool { return p.Bits() >= r.Bits() && r.Contains(p.Addr()) }
	return p == broadcast || inside(multicast) || inside(linkLocal)
}

// Via returns the networks reached through iface, without noise or host
// routes already covered by a wider one.
func (s Snapshot) Via(iface string) []netip.Prefix {
	own := map[netip.Addr]bool{}
	for _, a := range s.Addrs[iface] {
		own[a.Addr()] = true
	}
	var all []netip.Prefix
	for _, r := range s.Routes {
		if r.Iface != iface || noise(r.Dst) || (r.Dst.IsSingleIP() && own[r.Dst.Addr()]) {
			continue
		}
		all = append(all, r.Dst)
	}
	return Compact(all)
}

// Compact sorts, removes duplicates, and drops networks inside another one.
func Compact(ps []netip.Prefix) []netip.Prefix {
	slices.SortFunc(ps, func(a, b netip.Prefix) int {
		if c := a.Addr().Compare(b.Addr()); c != 0 {
			return c
		}
		return a.Bits() - b.Bits()
	})
	var out []netip.Prefix
	for _, p := range ps {
		covered := false
		for _, q := range out {
			if q.Bits() <= p.Bits() && q.Contains(p.Addr()) {
				covered = true
				break
			}
		}
		if !covered {
			out = append(out, p)
		}
	}
	return out
}

var notLocal = []string{"utun", "ipsec", "ppp", "lo", "gif", "stf", "awdl", "llw", "anpi"}

// Local returns the networks of physical and virtual-machine interfaces.
func (s Snapshot) Local() map[string][]netip.Prefix {
	out := map[string][]netip.Prefix{}
	for name, ps := range s.Addrs {
		if slices.ContainsFunc(notLocal, func(p string) bool { return strings.HasPrefix(name, p) }) {
			continue
		}
		for _, p := range ps {
			if !linkLocal.Contains(p.Addr()) && p.Bits() < 32 {
				out[name] = append(out[name], p.Masked())
			}
		}
	}
	return out
}
