package main

import (
	"encoding/json"
	"strings"
	"testing"

	"ulan/internal/engine"
	"ulan/internal/vpn"
)

var work = vpn.Profile{Name: "work", Type: "globalprotect", Server: "vpn.example.com", User: "me"}

func TestJSONStatus(t *testing.T) {
	e := startEngine(t)
	e.save(t, work)
	out, errOut, code := runCLI(t, nil, "status", "-json")
	var r engine.Report
	if code != 0 || json.Unmarshal([]byte(out), &r) != nil {
		t.Fatalf("exit %d, %q %q", code, out, errOut)
	}
	if len(r.Statuses) != 1 || r.Statuses[0].Name != "work" {
		t.Fatalf("%+v", r.Statuses)
	}
}

func TestJSONAfterArgs(t *testing.T) {
	e := startEngine(t)
	e.save(t, work)
	out, _, code := runCLI(t, nil, "show", "work", "-json")
	var r struct {
		Profile vpn.Profile   `json:"profile"`
		Status  engine.Status `json:"status"`
	}
	if code != 0 || json.Unmarshal([]byte(out), &r) != nil || r.Profile.Server != "vpn.example.com" || r.Status.Name != "work" {
		t.Fatalf("exit %d: %q", code, out)
	}
}

func TestJSONErrorOnStdout(t *testing.T) {
	startEngine(t)
	out, _, code := runCLI(t, nil, "show", "nope", "--json")
	var r struct{ Error string }
	if code != 1 || json.Unmarshal([]byte(out), &r) != nil || r.Error == "" {
		t.Fatalf("exit %d: %q", code, out)
	}
}

func TestShowListsSettings(t *testing.T) {
	e := startEngine(t)
	e.save(t, work)
	out, _, code := runCLI(t, nil, "show", "work")
	if code != 0 || !strings.Contains(out, "server: vpn.example.com") || !strings.Contains(out, "user: me") {
		t.Fatalf("exit %d: %q", code, out)
	}
}

func TestJSONOutputIsAList(t *testing.T) {
	e := startEngine(t)
	e.save(t, work)
	out, _, code := runCLI(t, nil, "output", "work", "-json")
	if code != 0 || strings.TrimSpace(out) != "[]" {
		t.Fatalf("exit %d: %q", code, out)
	}
}

func TestEditChangesOnlyGivenFlags(t *testing.T) {
	e := startEngine(t)
	e.save(t, work)
	if out, errOut, code := runCLI(t, nil, "edit", "work", "-server", "new.example.com"); code != 0 {
		t.Fatalf("exit %d: %s %s", code, out, errOut)
	}
	p, _ := e.profile(t, "work")
	if p.Server != "new.example.com" || p.User != "me" || p.Type != "globalprotect" {
		t.Fatalf("%+v", p)
	}
}

func TestEditClearsWithEmptyValue(t *testing.T) {
	e := startEngine(t)
	e.save(t, work)
	runCLI(t, nil, "edit", "work", "-routes", "10.1.0.0/16", "-split")
	if p, _ := e.profile(t, "work"); len(p.ExtraRoutes) != 1 || p.Traffic != vpn.Split {
		t.Fatalf("not set: %+v", p)
	}
	runCLI(t, nil, "edit", "work", "-routes", "", "-split=false")
	if p, _ := e.profile(t, "work"); len(p.ExtraRoutes) != 0 || p.Traffic != "" {
		t.Fatalf("not cleared: %+v", p)
	}
}

func TestEditRenames(t *testing.T) {
	e := startEngine(t)
	e.save(t, work)
	if _, errOut, code := runCLI(t, nil, "edit", "work", "-name", "job"); code != 0 {
		t.Fatalf("exit %d: %s", code, errOut)
	}
	if _, ok := e.profile(t, "work"); ok {
		t.Fatal("old name still there")
	}
	if p, ok := e.profile(t, "job"); !ok || p.Server != "vpn.example.com" {
		t.Fatalf("renamed profile: %+v %v", p, ok)
	}
}

func TestEditWithoutFlagsSavesNothing(t *testing.T) {
	e := startEngine(t)
	e.save(t, work)
	if _, _, code := runCLI(t, nil, "edit", "work"); code != 1 {
		t.Fatalf("exit %d", code)
	}
	if p, _ := e.profile(t, "work"); p.Server != "vpn.example.com" {
		t.Fatalf("%+v", p)
	}
}
