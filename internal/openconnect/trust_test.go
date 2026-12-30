package openconnect

import (
	"context"
	"errors"
	"log/slog"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"

	"ulan/internal/logx"
	"ulan/internal/vpn"
)

const certRefusal = `echo "Server certificate verify failed: signer not found"
echo "To trust this server in future, perhaps add this to your command line:"
echo "    --servercert pin-sha256:AAAA="
exit 1`

// trustsAfterPin refuses the certificate until the options file has the pin.
const trustsAfterPin = `#!/bin/sh
if grep -q '^servercert=pin-sha256:AAAA=$' "$2"; then echo "Login failed."; exit 1; fi
` + certRefusal + "\n"

const alwaysRefuses = "#!/bin/sh\n" + certRefusal + "\n"

type trustHost struct {
	mu        sync.Mutex
	trustWith string // answer to the trust question
	questions []vpn.Question
	trusted   []string
}

func (h *trustHost) Ask(_ context.Context, q vpn.Question) (string, error) {
	h.mu.Lock()
	defer h.mu.Unlock()
	if q.Kind != vpn.TrustServer {
		return "pw", nil
	}
	h.questions = append(h.questions, q)
	return h.trustWith, nil
}
func (h *trustHost) Hook(func(map[string]string) error) string { return "tok" }
func (h *trustHost) Apply(vpn.Settings) ([]string, error)      { return nil, nil }
func (h *trustHost) RefreshServerRoute() error                 { return nil }
func (h *trustHost) TrackProcess(int, string) error            { return nil }
func (h *trustHost) SetState(vpn.State, string)                {}
func (h *trustHost) Log(string, ...any)                        {}
func (h *trustHost) Logger() *slog.Logger                      { return logx.Discard() }
func (h *trustHost) TrustServer(pin string) error {
	h.mu.Lock()
	defer h.mu.Unlock()
	h.trusted = append(h.trusted, pin)
	return nil
}

func runFake(t *testing.T, script string, p vpn.Profile, h *trustHost) error {
	t.Helper()
	dir := t.TempDir()
	bin := filepath.Join(dir, "openconnect")
	if err := os.WriteFile(bin, []byte(script), 0o755); err != nil {
		t.Fatal(err)
	}
	a := Adapter{Protocol: "fortinet", Bin: bin, Self: "/x", Socket: "/s", Dir: dir}
	return a.Run(context.Background(), p, h)
}

var forti = vpn.Profile{Name: "f", Type: "forti", Server: "vpn.example.org", User: "me"}

func TestTrustAndRetry(t *testing.T) {
	h := &trustHost{trustWith: "pin-sha256:AAAA="}
	err := runFake(t, trustsAfterPin, forti, h)
	if len(h.questions) != 1 || h.questions[0].Fingerprint != "pin-sha256:AAAA=" {
		t.Fatalf("questions: %+v", h.questions)
	}
	if len(h.trusted) != 1 || h.trusted[0] != "pin-sha256:AAAA=" {
		t.Fatalf("trusted: %v", h.trusted)
	}
	if !errors.Is(err, vpn.ErrAuth) {
		t.Fatalf("the second run did not happen: %v", err)
	}
}

func TestTrustDeclined(t *testing.T) {
	h := &trustHost{trustWith: ""}
	err := runFake(t, trustsAfterPin, forti, h)
	if len(h.trusted) != 0 || err == nil || !strings.Contains(err.Error(), "not trusted") {
		t.Fatalf("trusted %v, err %v", h.trusted, err)
	}
}

func TestTrustAnswerMustMatch(t *testing.T) {
	h := &trustHost{trustWith: "yes"}
	if err := runFake(t, trustsAfterPin, forti, h); len(h.trusted) != 0 || err == nil {
		t.Fatalf("trusted %v on a plain yes, err %v", h.trusted, err)
	}
}

func TestTrustChangedWording(t *testing.T) {
	p := forti
	p.ServerCert = "pin-sha256:BBBB="
	h := &trustHost{trustWith: ""}
	_ = runFake(t, trustsAfterPin, p, h)
	if len(h.questions) != 1 || !strings.Contains(h.questions[0].Prompt, "changed") {
		t.Fatalf("questions: %+v", h.questions)
	}
}

func TestTrustNoLoop(t *testing.T) {
	h := &trustHost{trustWith: "pin-sha256:AAAA="}
	err := runFake(t, alwaysRefuses, forti, h)
	if len(h.questions) != 1 || err == nil || !strings.Contains(err.Error(), "not trusted") {
		t.Fatalf("questions %d, err %v", len(h.questions), err)
	}
}

func TestExplainUsesOnlyPin(t *testing.T) {
	err := explain([]string{"Server certificate verify failed", "--servercert pin-sha256:AAAA=; rm -rf /"}, errors.New("exit 1"))
	var u untrusted
	if !errors.As(err, &u) || u.pin != "pin-sha256:AAAA=" {
		t.Fatalf("got %v", err)
	}
}
