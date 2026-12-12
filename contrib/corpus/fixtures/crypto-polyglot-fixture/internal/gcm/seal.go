// Package gcm is the negative control of the Go sources.
//
// The seal is AES-256-GCM with a nonce drawn from the system's random
// source, exactly the way the standard prescribes. No cryptographic
// finding may fire in this file; a producer that reports one has confused
// a random nonce for a fixed one, or a correct seal for a weak cipher.
package gcm

import (
	"crypto/aes"
	"crypto/cipher"
	"crypto/rand"
)

// Seal encrypts plaintext under key with a fresh random nonce.
func Seal(key, plaintext []byte) ([]byte, error) {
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
	return gcm.Seal(nonce, nonce, plaintext, nil), nil
}
