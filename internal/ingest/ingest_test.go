package ingest

import (
	"strings"
	"testing"
	"time"
)

func TestParseReport(t *testing.T) {
	report := `[{
		"RuleID": "generic-api-key",
		"Secret": "example-secret-value",
		"File": "app.env",
		"StartLine": 12,
		"Commit": "abc123",
		"Author": "Example User",
		"Date": "2025-01-02T03:04:05Z"
	}]`

	findings, err := ParseReport(strings.NewReader(report))
	if err != nil {
		t.Fatal(err)
	}
	if len(findings) != 1 {
		t.Fatalf("got %d findings, want 1", len(findings))
	}

	finding := findings[0]
	if finding.RuleID != "generic-api-key" || finding.Secret != "example-secret-value" {
		t.Fatalf("unexpected finding data: %#v", finding)
	}
	if finding.File != "app.env" || finding.StartLine != 12 || finding.Commit != "abc123" || finding.Author != "Example User" {
		t.Fatalf("unexpected location data: %#v", finding)
	}
	wantTime := time.Date(2025, time.January, 2, 3, 4, 5, 0, time.UTC)
	if got := finding.ExposedAt(); !got.Equal(wantTime) {
		t.Fatalf("ExposedAt() = %s, want %s", got, wantTime)
	}
}

func TestParseReportRejectsMalformedJSON(t *testing.T) {
	if _, err := ParseReport(strings.NewReader(`[{"RuleID":`)); err == nil {
		t.Fatal("ParseReport accepted malformed JSON")
	}
}
