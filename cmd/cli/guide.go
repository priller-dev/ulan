package main

import (
	_ "embed"
	"fmt"
)

// guide is the prompt for agents.
//
//go:embed guide.md
var guide string

func agentGuide() error {
	fmt.Print(guide)
	return nil
}
