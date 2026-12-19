package main

import (
	"crypto/aes"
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

// sealBlock encrypts one block with a key written into the source.
func sealBlock(block []byte) ([]byte, error) {
	key := []byte("0123456789abcdef")
	cipher, err := aes.NewCipher(key)
	if err != nil {
		return nil, err
	}
	out := make([]byte, aes.BlockSize)
	cipher.Encrypt(out, block)
	return out, nil
}

func main() {
	fmt.Println(cacheKey([]byte("session")))
	fmt.Println(sealBlock([]byte("0123456789abcdef")))
	fmt.Println(dial("progress-fixture.invalid:443"))
}
