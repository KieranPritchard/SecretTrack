package store

import (
	"crypto/sha256"
	"encoding/hex"
)

// Fingerprint returns the SHA-256 digest of the database salt and secret value.
func (store *Store) Fingerprint(secret string) string {
	newHash := sha256.New()
	newHash.Write(store.salt)
	newHash.Write([]byte(secret))
	return hex.EncodeToString(newHash.Sum(nil))
}
