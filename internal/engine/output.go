package engine

import (
	"context"
	"fmt"
	"log/slog"
	"net/netip"
	"slices"
	"strings"
	"time"

	"ulan/internal/ifstat"
	"ulan/internal/outlog"
	"ulan/internal/vpn"
)

// Lines returns name's kept output after seq `after` (after < 0: the last ones).
func (e *Engine) Lines(name string, after int64) ([]outlog.Line, error) {
	return e.Output.Read(name, after)
}

// keep adds a line to name's output; a failure is logged, never returned.
func (e *Engine) keep(name, kind, level, text string) {
	if err := e.Output.Append(name, kind, level, text); err != nil {
		e.Logger().Warn("error", "what", "output file", "vpn", name, "error", err.Error())
	}
}

// teeHandler copies some events of one VPN into its output file. Only the
// fields named in lineFor are copied, so secrets in other fields never are.
type teeHandler struct {
	slog.Handler
	e    *Engine
	name string
}

func (h teeHandler) Handle(ctx context.Context, r slog.Record) error {
	attrs := map[string]string{}
	r.Attrs(func(a slog.Attr) bool {
		attrs[a.Key] = a.Value.String()
		return true
	})
	if text, kind := lineFor(r.Message, attrs); text != "" {
		level := "info"
		switch {
		case r.Level >= slog.LevelError:
			level = "error"
		case r.Level >= slog.LevelWarn:
			level = "warn"
		}
		h.e.keep(h.name, kind, level, text)
	}
	return h.Handler.Handle(ctx, r)
}

func (h teeHandler) WithAttrs(as []slog.Attr) slog.Handler {
	return teeHandler{h.Handler.WithAttrs(as), h.e, h.name}
}

func (h teeHandler) WithGroup(g string) slog.Handler {
	return teeHandler{h.Handler.WithGroup(g), h.e, h.name}
}

// withError adds ": err" when there is one.
func withError(text, err string) string {
	if err == "" {
		return text
	}
	return text + ": " + err
}

func lineFor(msg string, a map[string]string) (text, kind string) {
	switch msg {
	case "output":
		return a["line"], "program"
	case "output_repeated":
		return fmt.Sprintf("%s (repeated %s times)", a["line"], a["n"]), "program"
	case "state":
		if a["detail"] != "" {
			return "state " + a["state"] + " · " + a["detail"], "engine"
		}
		return "state " + a["state"], "engine"
	case "reconnect":
		return withError(fmt.Sprintf("reconnecting (attempt %s of %s)", a["attempt"], a["max"]), a["error"]), "engine"
	case "waiting_for_network":
		return withError("waiting for the network", a["error"]), "engine"
	case "net_undo":
		return withError("could not undo routes and DNS", a["error"]), "engine"
	case "hook":
		return withError("hook "+a["reason"], a["error"]), "engine"
	case "trust_saved":
		return "server certificate trusted", "engine"
	case "trust_declined":
		return "server certificate declined", "engine"
	}
	return "", ""
}

// routesLine describes settings just applied, for the output panel.
func routesLine(v vpn.Settings) string {
	what := "all traffic"
	if !v.Full {
		var nets []string
		for _, p := range v.Include {
			nets = append(nets, p.String())
		}
		what = strings.Join(nets, ", ")
		if what == "" {
			what = "nothing"
		}
	}
	text := "routes " + what + " via " + v.Interface
	if len(v.DNS) > 0 {
		var dns []string
		for _, d := range v.DNS {
			dns = append(dns, d.String())
		}
		text += " · DNS " + strings.Join(dns, ", ")
		if len(v.Domains) > 0 {
			text += " for " + strings.Join(v.Domains, ", ")
		}
	}
	return text
}

// facts copies what s knows about its connection into st. s.mu is held.
func (s *session) facts(st *Status) {
	v := s.set
	if v.Server.IsValid() {
		st.ServerAddr = v.Server.String()
		st.KeptOutside = append(st.KeptOutside, netip.PrefixFrom(v.Server, v.Server.BitLen()).String())
	}
	st.KeptOutside = append(st.KeptOutside, prefixStrings(v.Exclude)...)
	for _, d := range v.DNS {
		st.DNS = append(st.DNS, d.String())
	}
	st.Domains = slices.Clone(v.Domains)
	st.MTU = v.MTU
	st.Cipher, st.TLS = s.cipher, s.tls
	if !s.onSince.IsZero() {
		t := s.onSince
		st.Since = &t
	}
}

// addTraffic fills in byte counts for the VPNs that are on.
func (e *Engine) addTraffic(out []Status) {
	if e.Counters == nil || !slices.ContainsFunc(out, func(s Status) bool { return s.State == vpn.On && s.Interface != "" }) {
		return
	}
	c, err := e.readCounters()
	if err != nil {
		e.mu.Lock()
		first := e.counterErr != err.Error()
		e.counterErr = err.Error()
		e.mu.Unlock()
		if first {
			e.Logger().Warn("error", "what", "traffic counters", "error", err.Error())
		}
		return
	}
	for i := range out {
		if out[i].State == vpn.On {
			if n, ok := c[out[i].Interface]; ok {
				out[i].RxBytes, out[i].TxBytes = n.Rx, n.Tx
			}
		}
	}
}

// readCounters reads the counters, or reuses a reading younger than
// CountersMaxAge. A success forgets the last error, so it is logged again if
// it comes back.
func (e *Engine) readCounters() (map[string]ifstat.Counters, error) {
	age := e.CountersMaxAge
	if age == 0 {
		age = time.Second
	}
	e.mu.Lock()
	if age > 0 && e.counters != nil && time.Since(e.countedAt) < age {
		c := e.counters
		e.mu.Unlock()
		return c, nil
	}
	e.mu.Unlock()
	c, err := e.Counters()
	e.mu.Lock()
	defer e.mu.Unlock()
	if err != nil {
		e.counters = nil
		return nil, err
	}
	e.counters, e.countedAt, e.counterErr = c, time.Now(), ""
	return c, nil
}
