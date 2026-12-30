package main

import (
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"slices"
	"time"

	"ulan/internal/engine"
	"ulan/internal/vpn"
)

// Without a terminal nobody can type a password, so the app connects a
// tunnel (it asks in its own dialog) and the command watches the outcome.

var tunnelTypes = []string{"forti", "globalprotect", "openvpn"}

// How often to look, how long the app may take to start the connect, and
// how long the person may take to answer. START_WAIT and ANSWER_WAIT (Go
// durations) override the last two, for tests.
var (
	pollEvery  = 500 * time.Millisecond
	startWait  = waitFrom("START_WAIT", 15*time.Second)
	answerWait = waitFrom("ANSWER_WAIT", 5*time.Minute)
)

func waitFrom(env string, d time.Duration) time.Duration {
	if v, err := time.ParseDuration(os.Getenv("ULAN_" + env)); err == nil {
		return v
	}
	return d
}

func statusNamed(name string) (engine.Status, error) {
	r, err := report()
	if err != nil {
		return engine.Status{}, err
	}
	i := slices.IndexFunc(r.Statuses, func(s engine.Status) bool { return s.Name == name })
	if i < 0 {
		return engine.Status{}, fmt.Errorf("no profile named %q", name)
	}
	return r.Statuses[i], nil
}

// printState prints one state change: a line of text, or a JSON object.
func printState(s engine.Status) {
	if jsonOut {
		b, _ := json.Marshal(s)
		fmt.Println(string(b))
		return
	}
	if s.State == vpn.NeedsInput {
		fmt.Printf("… %s waiting for you to answer in %s\n", s.Name, "Ulan")
		return
	}
	fmt.Println(line(s))
}

// handoff asks the app to connect name and reports how it ends.
func handoff(name string) error {
	cur, err := statusNamed(name)
	if err != nil {
		return err
	}
	if cur.State == vpn.On {
		printState(cur)
		return nil
	}
	base := cur.Attempt
	switch cur.State {
	case vpn.Connecting, vpn.NeedsInput, vpn.Reconnecting:
		base = cur.Attempt - 1 // already connecting: watch that attempt
	case vpn.Stopping:
		return fmt.Errorf("%s is disconnecting; try again in a moment", name)
	default:
		if err := openLink(appLink("connect", name)); err != nil {
			return fmt.Errorf("connecting needs the %s app to ask for passwords; open it, or run `%s %s` in a terminal", "Ulan", "ulan", name)
		}
	}
	start := time.Now()
	var last *engine.Status
	var failingSince time.Time
	for {
		time.Sleep(pollEvery)
		s, err := statusNamed(name)
		if err != nil { // give a restarting engine a moment
			if failingSince.IsZero() {
				failingSince = time.Now()
			}
			if time.Since(failingSince) > 3*time.Second {
				return err
			}
			continue
		}
		failingSince = time.Time{}
		if s.Attempt <= base && last != nil { // attempts start over with the engine
			return fmt.Errorf("the engine restarted while %s was connecting; try again", name)
		}
		if s.Attempt <= base { // the app has not started this connect yet
			if time.Since(start) > startWait {
				return fmt.Errorf("%s didn't start connecting; is it running?", "Ulan")
			}
			continue
		}
		if last == nil || s.State != last.State || s.Detail != last.Detail {
			printState(s)
		}
		last = &s
		switch s.State {
		case vpn.On:
			return nil
		case vpn.Failed:
			return errors.New(s.Detail)
		case vpn.Off:
			return fmt.Errorf("cancelled in %s", "Ulan")
		}
		if time.Since(start) > answerWait {
			return fmt.Errorf("nobody answered in %s", "Ulan")
		}
	}
}
