package main

import (
	"crypto/hmac"
	"crypto/sha256"
	"fmt"
	"os"

	"golang.org/x/crypto/chacha20poly1305"
)

func main() {
	key := make([]byte, 32)
	aead, err := chacha20poly1305.New(key)
	if err != nil {
		panic(err)
	}
	nonce := make([]byte, aead.NonceSize())
	out := aead.Seal(nil, nonce, []byte("hello"), nil)
	mac := hmac.New(sha256.New, key)
	mac.Write(out)
	fmt.Println(len(out), mac.Sum(nil)[:4])
	if len(os.Args) > 1 {
		fmt.Println(os.Args[1])
	}
}
