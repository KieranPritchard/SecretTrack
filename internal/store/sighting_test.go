package store

import (
	"context"
	"path/filepath"
	"testing"
	"time"

	"kpritchard.co.uk/secrettrack/internal/models"
)

func TestRecordSightingsDeduplicatesSecretsAndFindings(t *testing.T) {
	stream, err := Open(filepath.Join(t.TempDir(), "sightings.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer stream.Close()

	ctx := context.Background()
	// Repeated fingerprints share a secret while distinct locations remain findings.
	firstSeen := time.Date(2024, time.January, 10, 0, 0, 0, 0, time.UTC)
	first := models.Sighting{
		RuleID:      "test-rule",
		Fingerprint: "same-fingerprint",
		Hint:        "hint",
		ExposedAt:   firstSeen,
		Repo:        "service",
		File:        ".env",
		Line:        3,
		CommitSHA:   "first-commit",
	}
	result, err := stream.RecordSightings(ctx, []models.Sighting{first})
	if err != nil {
		t.Fatal(err)
	}
	if result != (IngestResult{NewSecrets: 1, NewFindings: 1}) {
		t.Fatalf("first ingest result = %#v", result)
	}

	older := first
	older.ExposedAt = firstSeen.Add(-24 * time.Hour)
	additional := first
	additional.File = "config.yml"
	additional.Line = 9
	additional.CommitSHA = "second-commit"
	result, err = stream.RecordSightings(ctx, []models.Sighting{older, additional})
	if err != nil {
		t.Fatal(err)
	}
	if result != (IngestResult{NewFindings: 1, Duplicates: 1}) {
		t.Fatalf("repeat ingest result = %#v", result)
	}

	sightings, err := stream.ListAll()
	if err != nil {
		t.Fatal(err)
	}
	if len(sightings) != 2 {
		t.Fatalf("got %d findings, want 2", len(sightings))
	}
	if sightings[0].SecretID != sightings[1].SecretID {
		t.Fatalf("same fingerprint produced different secret IDs: %d and %d", sightings[0].SecretID, sightings[1].SecretID)
	}
	if !sightings[0].FirstExposedAt.Equal(older.ExposedAt) || !sightings[1].FirstExposedAt.Equal(older.ExposedAt) {
		t.Fatalf("first exposure was not moved to the earlier commit date: %#v", sightings)
	}

	var eventCount int
	if err := stream.db.QueryRow(`SELECT COUNT(*) FROM events WHERE secret_id = ?`, sightings[0].SecretID).Scan(&eventCount); err != nil {
		t.Fatal(err)
	}
	if eventCount != 1 {
		t.Fatalf("got %d detection events, want 1", eventCount)
	}
}
