package main

import (
	"crypto/tls"
	"fmt"
)

func dial(addr string) (*tls.ConnectionState, error) {
	conn, err := tls.Dial("tcp", addr, &tls.Config{MinVersion: tls.VersionTLS12})
	if err != nil {
		return nil, err
	}
	defer conn.Close()
	state := conn.ConnectionState()
	return &state, nil
}

func main() {
	fmt.Println(dial("version-step.invalid:443"))
}
