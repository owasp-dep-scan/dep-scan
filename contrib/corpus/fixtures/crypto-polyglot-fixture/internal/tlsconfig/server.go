package tlsconfig

import "crypto/tls"

// LegacyServer returns the configuration the fixture's server listens
// with. It accepts TLS 1.0 and later, a protocol version the standards
// bodies have withdrawn, which is the misuse this file is labelled for.
func LegacyServer() *tls.Config {
	return &tls.Config{MinVersion: tls.VersionTLS10}
}
