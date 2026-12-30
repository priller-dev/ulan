// Package ifstat reads how many bytes each network interface has moved.
package ifstat

import (
	"context"
	"os/exec"
	"strconv"
	"strings"
	"time"
)

type Counters struct{ Rx, Tx uint64 }

// Read runs netstat once for every interface.
func Read() (map[string]Counters, error) {
	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
	defer cancel()
	out, err := exec.CommandContext(ctx, "/usr/sbin/netstat", "-ibn").Output()
	if err != nil {
		return nil, err
	}
	return Parse(string(out)), nil
}

// Parse reads `netstat -ibn` output. Only the <Link#N> row of each interface
// is used; counting from the end copes with an empty Address column.
func Parse(out string) map[string]Counters {
	m := map[string]Counters{}
	for _, line := range strings.Split(out, "\n") {
		f := strings.Fields(line)
		if len(f) < 9 || !strings.HasPrefix(f[2], "<Link#") {
			continue
		}
		rx, err1 := strconv.ParseUint(f[len(f)-5], 10, 64)
		tx, err2 := strconv.ParseUint(f[len(f)-2], 10, 64)
		if err1 == nil && err2 == nil {
			m[f[0]] = Counters{Rx: rx, Tx: tx}
		}
	}
	return m
}
