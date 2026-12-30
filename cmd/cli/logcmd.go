package main

import (
	"bufio"
	"bytes"
	"encoding/json"
	"flag"
	"fmt"
	"io"
	"os"
	"strings"
	"time"
)

func logPath() string { return "/var/log/ulan.log" }

type logOpts struct {
	n         int
	anomalies bool
	vpn       string
}

// logCmd prints the engine's log in a readable form.
func logCmd(args []string) error {
	fs := flag.NewFlagSet("log", flag.ContinueOnError)
	var o logOpts
	fs.IntVar(&o.n, "n", 50, "how many lines to show, from the end")
	fs.BoolVar(&o.anomalies, "anomalies", false, "only problems the self-checks found")
	fs.StringVar(&o.vpn, "vpn", "", "only lines about this VPN")
	path := fs.String("f", logPath(), "log file to read")
	if err := fs.Parse(args); err != nil {
		return err
	}
	f, err := os.Open(*path)
	if err != nil {
		return err
	}
	defer f.Close()
	return printLog(os.Stdout, f, o)
}

func printLog(w io.Writer, r io.Reader, o logOpts) error {
	var out []string
	sc := bufio.NewScanner(r)
	sc.Buffer(make([]byte, 64<<10), 1<<20)
	for sc.Scan() {
		line := sc.Text()
		if strings.TrimSpace(line) == "" {
			continue
		}
		fields, err := orderedFields(line)
		if err != nil { // not ours, such as a crash message
			if !o.anomalies && o.vpn == "" {
				out = append(out, line)
			}
			continue
		}
		if o.anomalies && fields.get("msg") != "anomaly" || o.vpn != "" && fields.get("vpn") != o.vpn {
			continue
		}
		out = append(out, fields.String())
	}
	if err := sc.Err(); err != nil {
		return err
	}
	if o.n > 0 && len(out) > o.n {
		out = out[len(out)-o.n:]
	}
	for _, l := range out {
		fmt.Fprintln(w, l)
	}
	return nil
}

type field struct{ key, val string } // val: plain text for strings, JSON otherwise

type fields []field

func (fs fields) get(k string) string {
	for _, f := range fs {
		if f.key == k {
			return f.val
		}
	}
	return ""
}

// orderedFields reads a JSON object keeping its keys in order.
func orderedFields(line string) (fields, error) {
	dec := json.NewDecoder(strings.NewReader(line))
	if t, err := dec.Token(); err != nil || t != json.Delim('{') {
		return nil, fmt.Errorf("not an object")
	}
	var fs fields
	for dec.More() {
		t, err := dec.Token()
		if err != nil {
			return nil, err
		}
		key, _ := t.(string)
		var raw json.RawMessage
		if err := dec.Decode(&raw); err != nil {
			return nil, err
		}
		val := string(raw)
		var s string
		if json.Unmarshal(raw, &s) == nil {
			val = s
		} else {
			var b bytes.Buffer
			if json.Compact(&b, raw) == nil {
				val = b.String()
			}
		}
		fs = append(fs, field{key, val})
	}
	return fs, nil
}

// String is "15:04:05 LEVEL vpn msg key=value ...".
func (fs fields) String() string {
	when := fs.get("time")
	if t, err := time.Parse(time.RFC3339Nano, when); err == nil {
		when = t.Format("15:04:05")
	}
	parts := []string{when, fs.get("level")}
	if v := fs.get("vpn"); v != "" {
		parts = append(parts, v)
	}
	parts = append(parts, fs.get("msg"))
	for _, f := range fs {
		switch f.key {
		case "time", "level", "vpn", "msg":
			continue
		}
		v := f.val
		if v == "" || strings.ContainsAny(v, " \t\"=") {
			v = fmt.Sprintf("%q", v)
		}
		parts = append(parts, f.key+"="+v)
	}
	return strings.Join(parts, " ")
}
