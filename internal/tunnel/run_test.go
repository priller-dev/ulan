package tunnel

import (
	"bytes"
	"context"
	"log/slog"
	"strings"
	"testing"

	"ulan/internal/logx"
	"ulan/internal/vpn"
)

type host struct{ log *slog.Logger }

func (host) Ask(context.Context, vpn.Question) (string, error) { return "", nil }
func (host) Hook(func(map[string]string) error) string         { return "tok" }
func (host) Apply(vpn.Settings) ([]string, error)              { return nil, nil }
func (host) RefreshServerRoute() error                         { return nil }
func (host) TrackProcess(int, string) error                    { return nil }
func (host) SetState(vpn.State, string)                        {}
func (host) Log(string, ...any)                                {}
func (host) TrustServer(string) error                          { return nil }
func (h host) Logger() *slog.Logger                            { return h.log }

func TestRunLogsProcess(t *testing.T) {
	var b bytes.Buffer
	h := host{log: logx.New(&b, slog.LevelInfo)}
	tu := Start(context.Background(), vpn.Profile{Name: "x"}, h, nil)
	_ = tu.Run(Cmd{Bin: "/bin/sh", Args: []string{"-c", "exit 2"}, Explain: func(_ []string, err error) error { return err }})
	out := b.String()
	for _, want := range []string{`"msg":"process_start"`, `"pid":`, `"msg":"process_exit"`, `"exit":2`} {
		if !strings.Contains(out, want) {
			t.Fatalf("missing %s in %s", want, out)
		}
	}
}
