package engine_test

import (
	"slices"
	"testing"

	"ulan/internal/engine"
	"ulan/internal/enginetest"
	"ulan/internal/vpn"
)

// doctorEngine has an openconnect tunnel type "oc" found at /x/openconnect,
// an openvpn type "ovpn" and a netbird type "nb" that are not installed, and
// one saved openvpn VPN, "office".
func doctorEngine(t *testing.T) *engine.Engine {
	t.Helper()
	var log syncBuffer
	e := enginetest.New(t, &log, enginetest.Tunnel{}, enginetest.Service{})
	e.Tunnels["oc"] = enginetest.Tunnel{ToolName: "openconnect", ToolPath: "/x/openconnect"}
	e.Tunnels["oc2"] = enginetest.Tunnel{ToolName: "openconnect", ToolPath: "/x/openconnect"}
	e.Tunnels["ovpn"] = enginetest.Tunnel{ToolName: "openvpn"}
	e.Services["nb"] = enginetest.Service{ToolName: "netbird"}
	if err := e.SaveProfile(vpn.Profile{Name: "office", Type: "ovpn"}, ""); err != nil {
		t.Fatal(err)
	}
	return e
}

func check(t *testing.T, cs []engine.Check, name string) engine.Check {
	t.Helper()
	i := slices.IndexFunc(cs, func(c engine.Check) bool { return c.Name == name })
	if i < 0 {
		t.Fatalf("no %s check in %+v", name, cs)
	}
	return cs[i]
}

func TestDoctorMarksNeededToolsFailed(t *testing.T) {
	cs, err := doctorEngine(t).Doctor()
	if err != nil {
		t.Fatal(err)
	}
	ov := check(t, cs, "openvpn")
	if ov.Status != "failed" || !slices.Equal(ov.Needed, []string{"office"}) || ov.Fix != "brew install openvpn" {
		t.Errorf("openvpn: %+v", ov)
	}
	oc := check(t, cs, "openconnect")
	if oc.Status != "ok" || oc.Detail != "/x/openconnect" {
		t.Errorf("openconnect: %+v", oc)
	}
	n := 0
	for _, c := range cs {
		if c.Name == "openconnect" {
			n++
		}
	}
	if n != 1 {
		t.Errorf("openconnect checked %d times; two types share it", n)
	}
}

func TestDoctorMissingUnusedToolIsNotFailed(t *testing.T) {
	cs, err := doctorEngine(t).Doctor()
	if err != nil {
		t.Fatal(err)
	}
	if nb := check(t, cs, "netbird"); nb.Status != "missing" || nb.Fix != "brew install netbird" {
		t.Errorf("netbird: %+v", nb)
	}
}

func TestDoctorUsesCheck(t *testing.T) {
	e := doctorEngine(t)
	e.Tunnels["oc"] = enginetest.Tunnel{ToolName: "openconnect", ToolPath: "/x/oc", CheckStatus: "failed", CheckDetail: "boom"}
	e.Tunnels["oc2"] = e.Tunnels["oc"]
	cs, err := e.Doctor()
	if err != nil {
		t.Fatal(err)
	}
	if c := check(t, cs, "openconnect"); c.Status != "failed" || c.Detail != "boom" {
		t.Errorf("%+v", c)
	}
}

func TestDoctorListsTypes(t *testing.T) {
	cs, err := doctorEngine(t).Doctor()
	if err != nil {
		t.Fatal(err)
	}
	if c := check(t, cs, "openconnect"); !slices.Equal(c.Types, []string{"oc", "oc2"}) {
		t.Errorf("%+v", c)
	}
}

func TestDoctorLoginNotFailedWithoutVPN(t *testing.T) {
	e := doctorEngine(t)
	e.Services["ts"] = enginetest.Service{ToolName: "tailscale", ToolPath: "/x/ts", CheckStatus: "login", CheckFix: "open Tailscale and log in"}
	cs, err := e.Doctor()
	if err != nil {
		t.Fatal(err)
	}
	if c := check(t, cs, "tailscale"); c.Status != "login" || c.Fix == "" {
		t.Errorf("%+v", c)
	}
}
