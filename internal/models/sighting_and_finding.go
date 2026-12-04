package models

import "time"

// SightingAndFinding combines a secret with one of its findings for listing.
type SightingAndFinding struct {
	FindingID      int64
	SecretID       int64
	RuleID         string
	Fingerprint    string
	Hint           string
	FirstExposedAt time.Time // Earliest commit date, not ingest time.
	LastCheckedAt  time.Time
	Repo           string
	File           string
	Line           int
	CommitSHA      string
	Author         string
	Status         string
}
