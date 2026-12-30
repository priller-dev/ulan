package main

import (
	"slices"
	"testing"

	"ulan/internal/engine"
)

func TestOverlapLinesGroupEachPair(t *testing.T) {
	got := overlapLines([]engine.Overlap{
		{A: "office", ANet: "10.0.0.0/8", B: "staging", BNet: "10.0.22.0/24"},
		{A: "office", ANet: "10.0.0.0/8", B: "staging", BNet: "10.20.1.0/24"},
		{A: "office", ANet: "10.0.0.0/8", B: "staging", BNet: "10.20.2.0/24"},
		{A: "lab", ANet: "172.16.0.0/12", B: "local network (en0)", BNet: "172.16.5.0/24", Live: true},
	})
	want := []string{
		"⚠ office 10.0.0.0/8 overlaps staging 10.0.22.0/24, 10.20.1.0/24, 10.20.2.0/24 (if both are on)",
		"⚠ lab 172.16.0.0/12 overlaps local network (en0) 172.16.5.0/24 (now)",
	}
	if !slices.Equal(got, want) {
		t.Fatalf("got\n%q\nwant\n%q", got, want)
	}
}
