package store

import (
	"context"
	"path/filepath"
	"testing"
	"time"

	"kpritchard.co.uk/secrettrack/internal/models"
)

func TestBuildLifecycleReport(t *testing.T) {
	ctx := context.Background()
	stream, err := Open(filepath.Join(t.TempDir(), "report.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer stream.Close()

	// A fixed reference time makes the age buckets and duration statistics deterministic.
	asOf := time.Date(2026, time.January, 1, 0, 0, 0, 0, time.UTC)
	addSecret := func(fingerprint string, exposedAt time.Time, status string, rotatedAt time.Time) {
		t.Helper()
		_, err := stream.RecordSightings(ctx, []models.Sighting{{
			RuleID:      "test-rule",
			Fingerprint: fingerprint,
			ExposedAt:   exposedAt,
		}})
		if err != nil {
			t.Fatal(err)
		}

		var secretID int64
		if err := stream.db.QueryRow(`SELECT id FROM secrets WHERE fingerprint = ?`, fingerprint).Scan(&secretID); err != nil {
			t.Fatal(err)
		}
		if status != models.StatusUnknown {
			if _, err := stream.SetStatus(ctx, secretID, status, "Tester", "Test lifecycle state", asOf.Add(-time.Hour)); err != nil {
				t.Fatal(err)
			}
		}
		if !rotatedAt.IsZero() {
			if _, err := stream.SetStatus(ctx, secretID, models.StatusRotated, "Tester", "Test rotation", rotatedAt); err != nil {
				t.Fatal(err)
			}
		}
	}

	// Include unresolved, inactive-suspected, active, resolved, and undated cases.
	addSecret("under-7", asOf.Add(-3*24*time.Hour), models.StatusUnknown, time.Time{})
	addSecret("under-30", asOf.Add(-10*24*time.Hour), models.StatusSuspectedInactive, time.Time{})
	addSecret("under-90-live", asOf.Add(-45*24*time.Hour), models.StatusLive, time.Time{})
	addSecret("over-90", asOf.Add(-100*24*time.Hour), models.StatusUnknown, time.Time{})
	addSecret("undated", time.Time{}, models.StatusUnknown, time.Time{})
	addSecret("rotated-10-days", asOf.Add(-40*24*time.Hour), models.StatusUnknown, asOf.Add(-30*24*time.Hour))
	addSecret("rotated-20-days", asOf.Add(-50*24*time.Hour), models.StatusUnknown, asOf.Add(-30*24*time.Hour))
	addSecret("undated-rotation", time.Time{}, models.StatusUnknown, asOf.Add(-30*24*time.Hour))
	addSecret("revoked", asOf.Add(-5*24*time.Hour), models.StatusRevoked, time.Time{})
	addSecret("false-positive", asOf.Add(-2*24*time.Hour), models.StatusFalsePositive, time.Time{})

	report, err := stream.BuildLifecycleReport(ctx, asOf, 30*24*time.Hour)
	if err != nil {
		t.Fatal(err)
	}
	if report.OpenByAge != (ExposureAgeCounts{
		Under7Days:  1,
		Under30Days: 1,
		Under90Days: 1,
		Over90Days:  1,
	}) {
		t.Errorf("open exposure age counts = %#v", report.OpenByAge)
	}
	if report.UndatedOpen != 1 {
		t.Errorf("undated open count = %d, want 1", report.UndatedOpen)
	}
	if report.LivePastThreshold != 1 {
		t.Errorf("live past threshold = %d, want 1", report.LivePastThreshold)
	}
	if report.TimeToRotateCount != 2 {
		t.Errorf("time-to-rotate count = %d, want 2", report.TimeToRotateCount)
	}
	if report.UnmeasurableRotations != 1 {
		t.Errorf("unmeasurable rotations = %d, want 1", report.UnmeasurableRotations)
	}
	if want := 15 * 24 * time.Hour; report.AverageTimeToRotate != want {
		t.Errorf("average time to rotate = %s, want %s", report.AverageTimeToRotate, want)
	}
	if want := 15 * 24 * time.Hour; report.MedianTimeToRotate != want {
		t.Errorf("median time to rotate = %s, want %s", report.MedianTimeToRotate, want)
	}
}

func TestBuildLifecycleReportRequiresPositiveThreshold(t *testing.T) {
	stream, err := Open(filepath.Join(t.TempDir(), "report.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer stream.Close()

	if _, err := stream.BuildLifecycleReport(context.Background(), time.Now(), 0); err == nil {
		t.Fatal("BuildLifecycleReport accepted a zero threshold")
	}
}
