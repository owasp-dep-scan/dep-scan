package legacy

import (
	"crypto/md5"
	"testing"
)

// TestSeedIsStable hashes its seed twice with MD5; this is the only test
// of the module, so the weak hash sits on the test path.
func TestSeedIsStable(t *testing.T) {
	first := md5.Sum([]byte("fixture-seed"))
	second := md5.Sum([]byte("fixture-seed"))
	if first != second {
		t.Fatal("the same seed hashed to two digests")
	}
}
