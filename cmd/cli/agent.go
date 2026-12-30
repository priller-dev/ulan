package main

import (
	"encoding/json"
	"errors"
	"fmt"
	"os"

	"golang.org/x/term"
)

// jsonOut is set by -json anywhere after the command: output is JSON, and so
// are errors (on stdout).
var jsonOut bool

// takeJSON removes -json from the arguments after the command.
func takeJSON(args []string) ([]string, error) {
	if len(args) > 0 && (args[0] == "-json" || args[0] == "--json") {
		jsonOut = true // they want JSON: the refusal is JSON too
		return nil, errors.New("put -json after the command, e.g. ulan status -json")
	}
	out := args[:0:0]
	for i, a := range args {
		if i > 0 && (a == "-json" || a == "--json") {
			jsonOut = true
			continue
		}
		out = append(out, a)
	}
	return out, nil
}

// interactive reports whether a person can answer questions on stdin. The
// TERMINAL variable ("1" or "0") overrides it.
func interactive() bool {
	switch os.Getenv("ULAN_TERMINAL") {
	case "1":
		return true
	case "0":
		return false
	}
	return term.IsTerminal(int(os.Stdin.Fd()))
}

func printJSON(v any) error {
	b, err := json.MarshalIndent(v, "", "  ")
	if err != nil {
		return err
	}
	_, err = fmt.Println(string(b))
	return err
}

// say reports a change that worked: the text, or {"ok":true,"message":...}
// on one line with -json.
func say(msg string) {
	if jsonOut {
		b, _ := json.Marshal(map[string]any{"ok": true, "message": msg})
		fmt.Println(string(b))
		return
	}
	fmt.Println(msg)
}
