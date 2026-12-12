// The clean fixture's whole program. Every use is a correct one: the
// digest is SHA-256, the record is authenticated with HMAC-SHA-256, the
// seal is AES-256-GCM with a fresh random nonce, and the client speaks
// TLS 1.3 only. No cryptographic finding may fire anywhere in the tree.
package main

import (
	"crypto/aes"
	"crypto/cipher"
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"crypto/tls"
	"encoding/hex"
	"fmt"
	"io"
	"net/http"
	"os"
)

// Digest returns the SHA-256 of the file at path.
func Digest(path string) (string, error) {
	file, err := os.Open(path)
	if err != nil {
		return "", err
	}
	defer file.Close()
	hasher := sha256.New()
	if _, err := io.Copy(hasher, file); err != nil {
		return "", err
	}
	return hex.EncodeToString(hasher.Sum(nil)), nil
}

// Authenticate returns whether the record matches its HMAC tag.
func Authenticate(key, record, tag []byte) bool {
	mac := hmac.New(sha256.New, key)
	mac.Write(record)
	return hmac.Equal(mac.Sum(nil), tag)
}

// Seal encrypts the record with AES-256-GCM under a fresh random nonce.
func Seal(key, record []byte) ([]byte, error) {
	block, err := aes.NewCipher(key)
	if err != nil {
		return nil, err
	}
	gcm, err := cipher.NewGCM(block)
	if err != nil {
		return nil, err
	}
	nonce := make([]byte, gcm.NonceSize())
	if _, err := rand.Read(nonce); err != nil {
		return nil, err
	}
	return gcm.Seal(nonce, nonce, record, nil), nil
}

// Client returns a transport that speaks TLS 1.3 only.
func Client() *http.Client {
	transport := &http.Transport{
		TLSClientConfig: &tls.Config{MinVersion: tls.VersionTLS13},
	}
	return &http.Client{Transport: transport}
}

func main() {
	digest, err := Digest(os.Args[1])
	if err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(1)
	}
	fmt.Println(digest)
}
