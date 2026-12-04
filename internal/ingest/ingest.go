package ingest

import (
	"encoding/json"
	"io"
	"time"
)

// Finding is a secret finding from a Gitleaks JSON report.
type Finding struct {
	RuleID    string `json:"RuleID"`
	Secret    string `json:"Secret"`
	File      string `json:"File"`
	StartLine int    `json:"StartLine"`
	Commit    string `json:"Commit"`
	Author    string `json:"Author"`
	Date      string `json:"Date"`
}

// ExposedAt parses the commit date, returning the zero time when it is invalid.
func (finding Finding) ExposedAt() time.Time {
	exposedAt, err := time.Parse(time.RFC3339, finding.Date)
	if err != nil {
		return time.Time{}
	}
	return exposedAt
}

// ParseReport decodes a Gitleaks JSON report.
func ParseReport(r io.Reader) ([]Finding, error) {
	var findings []Finding
	if err := json.NewDecoder(r).Decode(&findings); err != nil {
		return nil, err
	}
	return findings, nil
}
