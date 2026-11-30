package store

import (
	"crypto/sha256"
	"encoding/hex"
)

// Fingerprint returns the salted SHA-256 of a secret value.
func (store *Store) Fingerprint(secret string) string {
	newHash := sha256.New()
	newHash.Write(store.salt)
	newHash.Write([]byte(secret))
	return hex.EncodeToString(newHash.Sum(nil))
}
