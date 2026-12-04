package models

import "time"

// Sighting is one occurrence of a secret. It contains only the fingerprint
// and redacted hint, never the plaintext value.
type Sighting struct {
	RuleID      string
	Fingerprint string
	Hint        string
	ExposedAt   time.Time // Commit date, not ingest time.
	Repo        string
	File        string
	Line        int
	CommitSHA   string
	Author      string
}
