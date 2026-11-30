package auth

import (
	"crypto/sha256"
	"crypto/subtle"
)

// Threats: Match denies a missing, empty, overlong, or unknown API key.
// Comparison is constant-time over SHA-256 digests so key bytes are not
// compared directly. It does not authenticate the Tor control port.
// A query-string key is not accepted by the server.

const maxKeyLen = 256

// Match reports whether got equals one of keys.
func Match(got string, keys []string) bool {
	if len(keys) == 0 || got == "" || len(got) > maxKeyLen {
		sum := sha256.Sum256([]byte(got))
		subtle.ConstantTimeCompare(sum[:], sum[:])
		return false
	}
	sum := sha256.Sum256([]byte(got))
	ok := 0
	for _, key := range keys {
		ks := sha256.Sum256([]byte(key))
		ok |= subtle.ConstantTimeCompare(sum[:], ks[:])
	}
	return ok == 1
}
