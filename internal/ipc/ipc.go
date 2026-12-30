// Package ipc is the JSON protocol between the engine and its clients, over a
// Unix socket that only the owner and root can open.
package ipc

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"os"
	"sync"
	"time"

	"ulan/internal/engine"
	"ulan/internal/logx"
	"ulan/internal/outlog"
	"ulan/internal/vpn"
)

type Request struct {
	Cmd     string            `json:"cmd"` // connect, disconnect, status, profiles, save, delete, choices, output, doctor, hook, answer
	Name    string            `json:"name,omitempty"`
	Answer  string            `json:"answer,omitempty"`
	Token   string            `json:"token,omitempty"`
	Env     map[string]string `json:"env,omitempty"`
	Profile *vpn.Profile      `json:"profile,omitempty"`
	OldName string            `json:"old_name,omitempty"`
	Type    string            `json:"type,omitempty"`
	After   *int64            `json:"after,omitempty"` // output: lines after this seq; none: the last ones
}

type Reply struct {
	Event    *engine.Status `json:"event,omitempty"`
	Question *vpn.Question  `json:"question,omitempty"`
	Report   *engine.Report `json:"report,omitempty"`
	Profiles []vpn.Profile  `json:"profiles,omitempty"`
	Choices  []vpn.Choice   `json:"choices,omitempty"`
	Lines    []outlog.Line  `json:"lines,omitempty"`
	Checks   []engine.Check `json:"checks,omitempty"`
	Version  string         `json:"version,omitempty"`
	Error    string         `json:"error,omitempty"`
	Done     bool           `json:"done,omitempty"`
}

// Version is the engine's and the command's version; doctor compares them.
// make sets it from the VERSION file.
var Version = "0.0.0-dev"

func SocketPath() string {
	if p := os.Getenv("ULAN_SOCKET"); p != "" {
		return p
	}
	return "/var/run/ulan.sock"
}

// Listen opens the socket and gives it to uid. It refuses to replace a
// socket that another engine is still using.
func Listen(path string, uid int) (net.Listener, error) {
	if c, err := net.Dial("unix", path); err == nil {
		c.Close()
		return nil, errors.New("the engine is already running")
	}
	if fi, err := os.Lstat(path); err == nil {
		if fi.Mode()&os.ModeSocket == 0 {
			return nil, fmt.Errorf("%s exists and is not a socket", path)
		}
		if err := os.Remove(path); err != nil {
			return nil, err
		}
	}
	l, err := net.Listen("unix", path)
	if err != nil {
		return nil, err
	}
	if err := errors.Join(os.Chmod(path, 0o600), os.Chown(path, uid, -1)); err != nil {
		l.Close()
		return nil, err
	}
	return l, nil
}

func Serve(l net.Listener, e *engine.Engine) error {
	for {
		c, err := l.Accept()
		if err != nil {
			return err
		}
		go handle(c, e)
	}
}

func handle(c net.Conn, e *engine.Engine) {
	defer c.Close()
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	requests := make(chan Request)
	go func() {
		defer cancel() // the client is gone
		dec := json.NewDecoder(c)
		for {
			var r Request
			if dec.Decode(&r) != nil {
				return
			}
			select {
			case requests <- r:
			case <-ctx.Done():
				return
			}
		}
	}()
	var mu sync.Mutex
	enc := json.NewEncoder(c)
	send := func(r Reply) {
		mu.Lock()
		defer mu.Unlock()
		_ = c.SetWriteDeadline(time.Now().Add(5 * time.Second))
		_ = enc.Encode(r)
	}

	var req Request
	select {
	case req = <-requests:
	case <-ctx.Done():
		return
	}
	id := logx.NewRequestID()
	ctx = logx.WithRequest(ctx, id)
	log := e.Logger().With("req", id, "cmd", req.Cmd)
	// Reading requests come every few seconds from the app, so they are
	// logged only when they fail. Answers, tokens and environments never are.
	quiet := req.Cmd == "status" || req.Cmd == "profiles" || req.Cmd == "choices" || req.Cmd == "hook" || req.Cmd == "output" || req.Cmd == "doctor"
	if !quiet {
		log.Info("request", "name", requestName(req), "type", req.Type)
	}
	start := time.Now()
	var err error
	reply := Reply{Done: true}
	switch req.Cmd {
	case "status":
		var r engine.Report
		r, err = e.Status(ctx)
		reply.Report = &r
	case "profiles":
		reply.Profiles, err = e.Profiles()
	case "save":
		if req.Profile == nil {
			err = errors.New("no profile given")
		} else {
			err = e.SaveProfile(*req.Profile, req.OldName)
		}
	case "delete":
		err = e.DeleteProfile(req.Name)
	case "choices":
		reply.Choices, err = e.Choices(ctx, req.Type)
	case "connect":
		err = e.Connect(ctx, req.Name, engine.Client{
			Notify: func(s engine.Status) { send(Reply{Event: &s}) },
			Ask: func(ask context.Context, q vpn.Question) (string, error) {
				send(Reply{Question: &q})
				select {
				case r := <-requests:
					return r.Answer, nil
				case <-ask.Done():
					return "", ask.Err()
				case <-ctx.Done():
					return "", ctx.Err()
				}
			},
		})
	case "output":
		after := int64(-1)
		if req.After != nil {
			after = *req.After
		}
		reply.Lines, err = e.Lines(req.Name, after)
	case "doctor":
		reply.Version = Version
		reply.Checks, err = e.Doctor()
	case "disconnect":
		err = e.Disconnect(ctx, req.Name)
	case "hook":
		err = e.Hook(req.Token, req.Env)
	default:
		err = fmt.Errorf("unknown command %q", req.Cmd)
	}
	if err != nil {
		reply.Error = err.Error()
	}
	if !quiet || err != nil {
		attrs := []any{"ms", time.Since(start).Milliseconds()}
		if err != nil {
			attrs = append(attrs, "error", err.Error())
		}
		log.Info("request_done", attrs...)
	}
	send(reply)
}

func requestName(r Request) string {
	if r.Profile != nil {
		return r.Profile.Name
	}
	return r.Name
}

// Call sends one request and returns the final reply.
func Call(path string, r Request, onEvent func(engine.Status), onQuestion func(vpn.Question) (string, error)) (Reply, error) {
	c, err := net.Dial("unix", path)
	if err != nil {
		return Reply{}, fmt.Errorf("the engine is not running; start it with: sudo %s daemon (%w)", "ulan", err)
	}
	defer c.Close()
	enc, dec := json.NewEncoder(c), json.NewDecoder(c)
	if err := enc.Encode(r); err != nil {
		return Reply{}, err
	}
	for {
		var reply Reply
		if err := dec.Decode(&reply); err != nil {
			return reply, fmt.Errorf("lost contact with the engine: %w", err)
		}
		switch {
		case reply.Event != nil && onEvent != nil:
			onEvent(*reply.Event)
		case reply.Question != nil:
			if onQuestion == nil {
				return reply, errors.New("unexpected question")
			}
			a, err := onQuestion(*reply.Question)
			if err != nil {
				return reply, err
			}
			if err := enc.Encode(Request{Cmd: "answer", Answer: a}); err != nil {
				return reply, err
			}
		case reply.Done:
			if reply.Error != "" {
				return reply, errors.New(reply.Error)
			}
			return reply, nil
		}
	}
}
