package main

import (
	"errors"
	"fmt"
	"strings"

	"ulan/internal/engine"
	"ulan/internal/ipc"
)

// errReported ends the program with exit 1 after it printed the reason.
var errReported = errors.New("reported")

// doctor checks the engine and the programs the VPN types run.
func doctor() error {
	r, err := call(ipc.Request{Cmd: "doctor"})
	if err != nil && strings.Contains(err.Error(), "unknown command") {
		// An engine from before this request existed: running, but old.
		r, err = ipc.Reply{Version: "older"}, nil
	}
	if err != nil {
		fix := "sudo ulan install"
		if jsonOut {
			_ = printJSON(map[string]any{"checks": []engine.Check{{Name: "engine", Status: "failed", Detail: "not running", Fix: fix}}})
		} else {
			fmt.Printf("✗ engine  not running  %s\n", fix)
		}
		return errReported
	}
	eng := engine.Check{Name: "engine", Status: "ok", Detail: r.Version}
	if r.Version != ipc.Version {
		eng = engine.Check{Name: "engine", Status: "failed",
			Detail: fmt.Sprintf("the engine is %s than this command (%s)", versionWord(r.Version), ipc.Version),
			Fix:    "sudo ulan install"}
	}
	checks := append([]engine.Check{eng}, r.Checks...)
	failed := false
	for _, c := range checks {
		failed = failed || c.Status == "failed" || (c.Status == "login" && len(c.Needed) > 0)
	}
	if jsonOut {
		if err := printJSON(map[string]any{"checks": checks}); err != nil {
			return err
		}
	} else {
		for _, c := range checks {
			switch c.Status {
			case "ok":
				fmt.Printf("✓ %s  %s\n", c.Name, c.Detail)
			case "missing":
				fmt.Printf("– %s  not installed (no VPN uses it): %s\n", c.Name, c.Fix)
			case "login":
				line := fmt.Sprintf("! %s  not logged in: %s", c.Name, c.Fix)
				if len(c.Needed) > 0 {
					line += " (needed by " + strings.Join(c.Needed, ", ") + ")"
				}
				fmt.Println(line)
			default:
				line := fmt.Sprintf("✗ %s  %s", c.Name, firstOf(c.Detail, "missing"))
				if c.Fix != "" {
					line += ": " + c.Fix
				}
				if len(c.Needed) > 0 {
					line += " (needed by " + strings.Join(c.Needed, ", ") + ")"
				}
				fmt.Println(line)
			}
		}
	}
	if failed {
		return errReported
	}
	return nil
}

func firstOf(a, b string) string {
	if a != "" {
		return a
	}
	return b
}

func versionWord(v string) string {
	if v == "older" {
		return "older"
	}
	return "version " + v + ", different"
}
