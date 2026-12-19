package main

import (
	"crypto/tls"
	"fmt"
)

func main() {
	cfg := &tls.Config{MinVersion: tls.VersionTLS13}
	fmt.Println(cfg.MinVersion)
}
