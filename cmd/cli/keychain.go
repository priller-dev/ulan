package main

import (
	"errors"
	"fmt"
	"os"
	"os/exec"
	"slices"
	"strings"

	"ulan/internal/ipc"
	"ulan/internal/vpn"
)

// The app saved the passwords, so macOS may stop another program from
// changing them with a prompt. Changes go through the app, by link; without
// the app, the security tool does them, but only for a person at a terminal.

// securityBin is the Keychain tool; tests point it at nothing.
var securityBin = "/usr/bin/security"

var secretKinds = []vpn.QuestionKind{vpn.Password, vpn.KeyPassword}

// appLink is a link the app acts on, e.g. <slug>://forget/work.
func appLink(action string, names ...string) string {
	return "ulan://" + action + "/" + strings.Join(names, "/")
}

// openLink hands a link to the app, starting it in the background if needed.
// It fails when no app takes the link. The OPEN variable names another
// program to run instead of open, for tests.
var openLink = func(url string) error {
	bin, args := "/usr/bin/open", []string{"-g", url}
	if o := os.Getenv("ULAN_OPEN"); o != "" {
		bin, args = o, []string{url}
	}
	return exec.Command(bin, args...).Run()
}

// forgetSecrets removes name's saved passwords.
func forgetSecrets(name string) (string, error) {
	if openLink(appLink("forget", name)) == nil {
		return fmt.Sprintf("asked %s to forget the saved passwords for %s", "Ulan", name), nil
	}
	if !interactive() {
		return "", fmt.Errorf("open %s to forget saved passwords, or run this in a terminal", "Ulan")
	}
	for _, k := range secretKinds {
		_ = exec.Command(securityBin, "delete-generic-password", "-s", "app.ulan", "-a", keychainAccount(name, k)).Run()
	}
	return "removed its saved passwords", nil
}

// moveSecrets moves the saved passwords of a renamed VPN.
func moveSecrets(old, new string) (string, error) {
	if openLink(appLink("move", old, new)) == nil {
		return fmt.Sprintf("asked %s to move its saved passwords", "Ulan"), nil
	}
	if !interactive() {
		return "its saved passwords stayed under " + old, nil
	}
	for _, k := range secretKinds {
		secret, ok := keychain(old, k)
		if !ok {
			continue
		}
		if err := keychainWrite(new, k, secret); err != nil {
			return "", err
		}
		_ = exec.Command(securityBin, "delete-generic-password", "-s", "app.ulan", "-a", keychainAccount(old, k)).Run()
	}
	return "moved its saved passwords", nil
}

// keychainWrite saves a secret through security's own prompt reading stdin,
// so the secret is never on a command line.
func keychainWrite(name string, k vpn.QuestionKind, secret string) error {
	if strings.ContainsAny(secret, "\r\n") { // would end security's command line early
		return errors.New("a saved password with a line break can't be moved; type it again with ulan password " + name)
	}
	q := func(s string) string { return `"` + strings.NewReplacer(`\`, `\\`, `"`, `\"`).Replace(s) + `"` }
	cmd := exec.Command(securityBin, "-i")
	cmd.Stdin = strings.NewReader(fmt.Sprintf("add-generic-password -U -s %s -a %s -w %s\n",
		q("app.ulan"), q(keychainAccount(name, k)), q(secret)))
	if out, err := cmd.CombinedOutput(); err != nil {
		return errors.New(strings.TrimSpace(string(out)))
	}
	return nil
}

func keychainAccount(name string, k vpn.QuestionKind) string { return name + "/" + string(k) }

func keychain(name string, k vpn.QuestionKind) (string, bool) {
	out, err := exec.Command(securityBin, "find-generic-password",
		"-s", "app.ulan", "-a", keychainAccount(name, k), "-w").Output()
	return strings.TrimSuffix(string(out), "\n"), err == nil
}

func savePassword(name string) error {
	if !interactive() {
		return fmt.Errorf("type the password in a terminal: %s password %s, or connect and %s asks for it", "ulan", name, "Ulan")
	}
	r, err := call(ipc.Request{Cmd: "profiles"})
	if err != nil {
		return err
	}
	i := slices.IndexFunc(r.Profiles, func(p vpn.Profile) bool { return p.Name == name })
	if i < 0 {
		return fmt.Errorf("no profile named %q", name)
	}
	kind := vpn.Password
	if r.Profiles[i].User == "" {
		kind = vpn.KeyPassword
	}
	// With -w last, macOS asks for the password itself; we never see it here.
	cmd := exec.Command(securityBin, "add-generic-password", "-U",
		"-s", "app.ulan", "-a", keychainAccount(name, kind), "-w")
	cmd.Stdin, cmd.Stdout, cmd.Stderr = os.Stdin, os.Stdout, os.Stderr
	return cmd.Run()
}
