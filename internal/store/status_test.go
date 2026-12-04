package store

import (
	"context"
	"encoding/json"
	"path/filepath"
	"testing"
	"time"

	"kpritchard.co.uk/secrettrack/internal/models"
)

func TestSetStatusUpdatesSecretAndRecordsEvent(t *testing.T) {
	ctx := context.Background()
	stream, err := Open(filepath.Join(t.TempDir(), "status.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer stream.Close()

	_, err = stream.RecordSightings(ctx, []models.Sighting{{
		RuleID:      "test-rule",
		Fingerprint: "fingerprint",
		Hint:        "hint",
	}})
	if err != nil {
		t.Fatal(err)
	}

	at := time.Date(2026, time.December, 4, 12, 30, 0, 0, time.FixedZone("test", 2*60*60))
	previous, err := stream.SetStatus(ctx, 1, models.StatusRotated, "Alice", "Replaced in provider console", at)
	if err != nil {
		t.Fatal(err)
	}
	if previous != models.StatusUnknown {
		t.Fatalf("previous status = %q, want %q", previous, models.StatusUnknown)
	}

	sightings, err := stream.ListAll()
	if err != nil {
		t.Fatal(err)
	}
	if len(sightings) != 1 || sightings[0].Status != models.StatusRotated {
		t.Fatalf("listed status = %#v, want one rotated secret", sightings)
	}

	var kind, detail, eventAt string
	if err := stream.db.QueryRow(`SELECT kind, detail, at FROM events WHERE secret_id = 1 ORDER BY id DESC LIMIT 1`).Scan(&kind, &detail, &eventAt); err != nil {
		t.Fatal(err)
	}
	if kind != models.EventRotated {
		t.Fatalf("event kind = %q, want %q", kind, models.EventRotated)
	}

	var event models.StatusChangeEvent
	if err := json.Unmarshal([]byte(detail), &event); err != nil {
		t.Fatal(err)
	}
	if event != (models.StatusChangeEvent{
		From: models.StatusUnknown,
		To:   models.StatusRotated,
		By:   "Alice",
		Note: "Replaced in provider console",
	}) {
		t.Fatalf("event detail = %#v", event)
	}
	if eventAt != at.UTC().Format(timeFmt) {
		t.Fatalf("event time = %q, want %q", eventAt, at.UTC().Format(timeFmt))
	}
}

func TestSetStatusRejectsInvalidStatusWithoutChangingSecret(t *testing.T) {
	ctx := context.Background()
	stream, err := Open(filepath.Join(t.TempDir(), "status.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer stream.Close()

	_, err = stream.RecordSightings(ctx, []models.Sighting{{
		RuleID:      "test-rule",
		Fingerprint: "fingerprint",
	}})
	if err != nil {
		t.Fatal(err)
	}

	if _, err := stream.SetStatus(ctx, 1, models.StatusRotated, "Alice", "   ", time.Time{}); err == nil {
		t.Fatal("SetStatus accepted an empty note")
	}
	if _, err := stream.SetStatus(ctx, 1, "unknown-status", "Alice", "", time.Time{}); err == nil {
		t.Fatal("SetStatus accepted an invalid status")
	}
	sightings, err := stream.ListAll()
	if err != nil {
		t.Fatal(err)
	}
	if sightings[0].Status != models.StatusUnknown {
		t.Fatalf("status after rejected update = %q, want %q", sightings[0].Status, models.StatusUnknown)
	}
}
