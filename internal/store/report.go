package store

import (
	"context"
	"database/sql"
	"fmt"
	"sort"
	"time"

	"kpritchard.co.uk/secrettrack/internal/models"
)

const (
	ageUnder7Days  = 7 * 24 * time.Hour
	ageUnder30Days = 30 * 24 * time.Hour
	ageUnder90Days = 90 * 24 * time.Hour
)

// ExposureAgeCounts groups open secrets by age since first exposure.
type ExposureAgeCounts struct {
	Under7Days  int
	Under30Days int
	Under90Days int
	Over90Days  int
}

// LifecycleReport summarizes open exposure age and confirmed rotation timing.
// Rotation durations exclude secrets without a usable exposure date.
type LifecycleReport struct {
	OpenByAge             ExposureAgeCounts
	UndatedOpen           int
	LivePastThreshold     int
	TimeToRotateCount     int
	AverageTimeToRotate   time.Duration
	MedianTimeToRotate    time.Duration
	UnmeasurableRotations int
}

// BuildLifecycleReport counts open secrets by age and measures time to their
// first recorded rotation. Suspected-inactive secrets remain open.
func (store *Store) BuildLifecycleReport(ctx context.Context, asOf time.Time, liveThreshold time.Duration) (LifecycleReport, error) {
	var report LifecycleReport
	if liveThreshold <= 0 {
		return report, fmt.Errorf("live threshold must be positive")
	}
	if asOf.IsZero() {
		asOf = time.Now().UTC()
	}
	asOf = asOf.UTC()

	rows, err := store.db.QueryContext(ctx, `
		SELECT s.id, s.status, s.first_exposed_at,
		       MIN(CASE WHEN e.kind = ? THEN e.at END)
		  FROM secrets s
		  LEFT JOIN events e ON e.secret_id = s.id
		 GROUP BY s.id
		 ORDER BY s.id`, models.EventRotated)
	if err != nil {
		return report, err
	}
	defer rows.Close()

	rotationTimes := make([]time.Duration, 0)
	cutoff := asOf.Add(-liveThreshold)
	for rows.Next() {
		var (
			secretID      int64
			status        string
			firstExposed  sql.NullString
			firstRotation sql.NullString
		)
		if err := rows.Scan(&secretID, &status, &firstExposed, &firstRotation); err != nil {
			return report, err
		}

		var exposedAt time.Time
		if firstExposed.Valid {
			exposedAt, err = time.Parse(timeFmt, firstExposed.String)
			if err != nil {
				return report, fmt.Errorf("parse first exposure time for secret %d: %w", secretID, err)
			}
		}

		if isOpenStatus(status) {
			if !firstExposed.Valid {
				report.UndatedOpen++
			} else {
				age := asOf.Sub(exposedAt)
				if age < 0 {
					age = 0
				}
				switch {
				case age < ageUnder7Days:
					report.OpenByAge.Under7Days++
				case age < ageUnder30Days:
					report.OpenByAge.Under30Days++
				case age < ageUnder90Days:
					report.OpenByAge.Under90Days++
				default:
					report.OpenByAge.Over90Days++
				}
				if status == models.StatusLive && !exposedAt.After(cutoff) {
					report.LivePastThreshold++
				}
			}
		}

		if firstRotation.Valid {
			rotatedAt, err := time.Parse(timeFmt, firstRotation.String)
			if err != nil {
				return report, fmt.Errorf("parse first rotation time for secret %d: %w", secretID, err)
			}
			if !firstExposed.Valid || rotatedAt.Before(exposedAt) {
				report.UnmeasurableRotations++
				continue
			}
			rotationTimes = append(rotationTimes, rotatedAt.Sub(exposedAt))
		}
	}
	if err := rows.Err(); err != nil {
		return report, err
	}

	report.TimeToRotateCount = len(rotationTimes)
	if len(rotationTimes) == 0 {
		return report, nil
	}

	sort.Slice(rotationTimes, func(i, j int) bool {
		return rotationTimes[i] < rotationTimes[j]
	})
	var totalNanoseconds float64
	for _, duration := range rotationTimes {
		totalNanoseconds += float64(duration)
	}
	report.AverageTimeToRotate = time.Duration(totalNanoseconds / float64(len(rotationTimes)))
	middle := len(rotationTimes) / 2
	if len(rotationTimes)%2 == 1 {
		report.MedianTimeToRotate = rotationTimes[middle]
	} else {
		lower, upper := rotationTimes[middle-1], rotationTimes[middle]
		report.MedianTimeToRotate = lower + (upper-lower)/2
	}
	return report, nil
}

func isOpenStatus(status string) bool {
	switch status {
	case models.StatusUnknown, models.StatusLive, models.StatusSuspectedInactive:
		return true
	default:
		return false
	}
}
