// Package tlsconfig builds the transport the fixture's client uses. It
// turns certificate verification off, which is the misuse this file is
// labelled for; the export handler in main.go builds its HTTP client on
// this configuration.
package tlsconfig

import "crypto/tls"

// Insecure returns a configuration that accepts any server certificate.
func Insecure() *tls.Config {
	return &tls.Config{InsecureSkipVerify: true}
}
