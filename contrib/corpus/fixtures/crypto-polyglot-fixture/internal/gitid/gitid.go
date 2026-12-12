// Package gitid spells the object id the fixture's exporter writes into
// its manifests. The id is SHA-1 because the format it imitates is git's,
// whose object ids are SHA-1; the id guards nothing, so the use is a
// non-security one, but it is still a weak-hash occurrence and the label
// records it as one. Reach: the exporter runs as a background job.
package gitid

import (
	"crypto/sha1"
	"encoding/hex"
)

// ObjectId hashes the object's canonical bytes the way git does.
func ObjectId(canonical []byte) string {
	sum := sha1.Sum(canonical)
	return hex.EncodeToString(sum[:])
}
