// Package legacy holds the fixture's retired password check. Nothing in
// the module imports this package, and the function below is unexported
// and never called, so the SHA-1 use is dead code; it is still a weak
// hash over a password, and the label records it with the dead reach
// class.
package legacy

import "crypto/sha1"

func legacyPasswordHash(password string) []byte {
	sum := sha1.Sum([]byte(password))
	return sum[:]
}
