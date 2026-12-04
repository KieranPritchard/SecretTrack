package models

import "time"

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