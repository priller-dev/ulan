package engine

import (
	"regexp"
	"strings"
)

var (
	dataCipher   = regexp.MustCompile(`Data Channel: cipher '([^']+)'`)
	controlTLS   = regexp.MustCompile(`Control Channel: TLSv(\d\.\d)`)
	ciphersuite  = regexp.MustCompile(`(?i)ciphersuite \(((?:D?TLS)\d\.\d)\)(?:-\([^)]*\))*-\(([^)]+)\)`)
	espConnected = regexp.MustCompile(`ESP session established`)
)

// parseCipher reads the data cipher and TLS version from a line of VPN
// program output; either is empty when the line does not say.
func parseCipher(line string) (cipher, tls string) {
	if m := dataCipher.FindStringSubmatch(line); m != nil {
		return m[1], ""
	}
	if m := controlTLS.FindStringSubmatch(line); m != nil {
		return "", "TLS " + m[1]
	}
	if m := ciphersuite.FindStringSubmatch(line); m != nil {
		if strings.HasPrefix(m[1], "DTLS") {
			return m[2], ""
		}
		return m[2], "TLS " + strings.TrimPrefix(m[1], "TLS")
	}
	if espConnected.MatchString(line) {
		return "ESP", ""
	}
	return "", ""
}
