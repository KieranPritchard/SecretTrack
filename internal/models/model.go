package models

import "time"

// Status values for a secret. Status is about the credential itself,
// not about any single sighting of it.
const (
	StatusUnknown       = "unknown"
	StatusLive          = "live"
	StatusRotated       = "rotated"
	StatusRevoked       = "revoked"
	StatusFalsePositive = "false_positive"
)

// Event kinds recorded in the append-only events table.
const (
	EventDetected = "detected"
)

// Sighting is one occurrence of a secret in a repo/commit/file/line.
// It never carries the plaintext value, only the fingerprint and a hint.
type Sighting struct {
	RuleID      string
	Fingerprint string
	Hint        string
	ExposedAt   time.Time // commit date, not ingest time
	Repo        string
	File        string
	Line        int
	CommitSHA   string
	Author      string
}

// Hint returns a redacted preview that is safe to store. Short secrets
// get no preview at all, since first4+last4 of a short value is too much.
func Hint(secret string) string {
	r := []rune(secret)
	if len(r) < 16 {
		return "[redacted]"
	}
	return string(r[:4]) + "…" + string(r[len(r)-4:])
}