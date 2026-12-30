// Package logx is the engine's log: one JSON object per line, with secrets
// hidden and the request id of whatever caused the line.
package logx

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"io"
	"log/slog"
	"strings"
)

// Keys containing one of these words never have their value logged.
var secretWords = []string{"password", "answer", "token", "secret", "stdin"}

func secret(key string) bool {
	k := strings.ToLower(key)
	for _, w := range secretWords {
		if strings.Contains(k, w) {
			return true
		}
	}
	return false
}

// New returns a JSON logger writing to w.
func New(w io.Writer, level slog.Level) *slog.Logger {
	h := slog.NewJSONHandler(w, &slog.HandlerOptions{
		Level: level,
		ReplaceAttr: func(_ []string, a slog.Attr) slog.Attr {
			if secret(a.Key) {
				return slog.String(a.Key, "[hidden]")
			}
			return a
		},
	})
	return slog.New(reqHandler{h})
}

// Discard is a logger that writes nothing.
func Discard() *slog.Logger { return slog.New(slog.DiscardHandler) }

type (
	reqKey   struct{}
	vpnKey   struct{}
	quietKey struct{}
)

// WithVPN marks what ctx causes as being about one VPN.
func WithVPN(ctx context.Context, name string) context.Context {
	return context.WithValue(ctx, vpnKey{}, name)
}

func VPN(ctx context.Context) string {
	v, _ := ctx.Value(vpnKey{}).(string)
	return v
}

// Quiet marks routine reads, such as status polls: their commands are
// logged only when they fail or are slow.
func Quiet(ctx context.Context) context.Context { return context.WithValue(ctx, quietKey{}, true) }

func IsQuiet(ctx context.Context) bool { q, _ := ctx.Value(quietKey{}).(bool); return q }

func WithRequest(ctx context.Context, id string) context.Context {
	return context.WithValue(ctx, reqKey{}, id)
}

// Request returns the request id in ctx, or "".
func Request(ctx context.Context) string {
	id, _ := ctx.Value(reqKey{}).(string)
	return id
}

func NewRequestID() string {
	b := make([]byte, 4)
	_, _ = rand.Read(b)
	return hex.EncodeToString(b)
}

// reqHandler adds the request id from the context to each line.
type reqHandler struct{ slog.Handler }

func (h reqHandler) Handle(ctx context.Context, r slog.Record) error {
	if id := Request(ctx); id != "" {
		r.AddAttrs(slog.String("req", id))
	}
	if v := VPN(ctx); v != "" {
		r.AddAttrs(slog.String("vpn", v))
	}
	return h.Handler.Handle(ctx, r)
}

func (h reqHandler) WithAttrs(as []slog.Attr) slog.Handler {
	return reqHandler{h.Handler.WithAttrs(as)}
}

func (h reqHandler) WithGroup(name string) slog.Handler {
	return reqHandler{h.Handler.WithGroup(name)}
}
