package main

import (
	"crypto/md5"
	"crypto/tls"
	"fmt"
)

func cacheKey(data []byte) string {
	return fmt.Sprintf("%x", md5.Sum(data))
}

func dial(addr string) (*tls.ConnectionState, error) {
	conn, err := tls.Dial("tcp", addr, &tls.Config{InsecureSkipVerify: true})
	if err != nil {
		return nil, err
	}
	defer conn.Close()
	state := conn.ConnectionState()
	return &state, nil
}

func main() {
	fmt.Println(cacheKey([]byte("session")))
	fmt.Println(dial("progress-fixture.invalid:443"))
}
