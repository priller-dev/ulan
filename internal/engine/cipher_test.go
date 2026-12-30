package engine

import "testing"

func TestParseCipher(t *testing.T) {
	for _, c := range []struct{ line, cipher, tls string }{
		{"Data Channel: cipher 'AES-256-GCM', peer-id: 3", "AES-256-GCM", ""},
		{"Control Channel: TLSv1.3, cipher TLSv1.3 TLS_AES_256_GCM_SHA384, peer certificate: 2048 bits RSA", "", "TLS 1.3"},
		{"Connected to HTTPS on vpn.example.com with ciphersuite (TLS1.3)-(ECDHE-SECP256R1)-(RSA-PSS-RSAE-SHA256)-(AES-256-GCM)", "AES-256-GCM", "TLS 1.3"},
		{"Established DTLS connection (using GnuTLS). Ciphersuite (DTLS1.2)-(ECDHE-RSA)-(AES-256-GCM).", "AES-256-GCM", ""},
		{"ESP session established with server", "ESP", ""},
		{"Initialization Sequence Completed", "", ""},
	} {
		cipher, tls := parseCipher(c.line)
		if cipher != c.cipher || tls != c.tls {
			t.Errorf("%q: got (%q, %q), want (%q, %q)", c.line, cipher, tls, c.cipher, c.tls)
		}
	}
}
