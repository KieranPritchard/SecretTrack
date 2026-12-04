package store

import (
	"context"
	"database/sql"
	"errors"
	_ "modernc.org/sqlite"
	"time"

	"kpritchard.co.uk/secrettrack/internal/models"
)

// RecordSightings stores sightings in one transaction. A secret seen again
// keeps one row; its first_exposed_at moves back if an older commit appears.
func (store *Store) RecordSightings(ctx context.Context, sightings []models.Sighting) (IngestResult, error) {
	var newResult IngestResult

	transaction, err := store.db.BeginTx(ctx, nil)
	if err != nil {
		return newResult, err
	}
	defer transaction.Rollback()

	now := time.Now().UTC().Format(timeFmt)

	for _, sighting := range sightings {
		var secretID int64
		err := transaction.QueryRowContext(ctx, `SELECT id FROM secrets WHERE fingerprint = ?`, sighting.Fingerprint).Scan(&secretID)

		switch {
		case errors.Is(err, sql.ErrNoRows):
			r, err := transaction.ExecContext(ctx,
				`INSERT INTO secrets(fingerprint, rule_id, hint, status, first_exposed_at)
				 VALUES(?, ?, ?, ?, ?)`,
				sighting.Fingerprint, sighting.RuleID, sighting.Hint, models.StatusUnknown, fmtTime(sighting.ExposedAt))
			if err != nil {
				return newResult, err
			}

			secretID, err = r.LastInsertId()
			if err != nil {
				return newResult, err
			}

			if _, err := transaction.ExecContext(ctx,
				`INSERT INTO events(secret_id, kind, detail, at) VALUES(?, ?, ?, ?)`,
				secretID, models.EventDetected, sighting.Repo+" "+sighting.CommitSHA, now); err != nil {
				return newResult, err
			}
			newResult.NewSecrets++
		case err != nil:
			return newResult, err
		default:
			if !sighting.ExposedAt.IsZero() {
				if _, err := transaction.ExecContext(ctx,
					`UPDATE secrets
					    SET first_exposed_at = ?
					  WHERE id = ?
					    AND (first_exposed_at IS NULL OR first_exposed_at > ?)`,
					fmtTime(sighting.ExposedAt), secretID, fmtTime(sighting.ExposedAt)); err != nil {
					return newResult, err
				}
			}
		}

		r, err := transaction.ExecContext(ctx,
			`INSERT OR IGNORE INTO findings(secret_id, repo, file, line, commit_sha, author, committed_at)
			 VALUES(?, ?, ?, ?, ?, ?, ?)`,
			secretID, sighting.Repo, sighting.File, sighting.Line, sighting.CommitSHA, sighting.Author, fmtTime(sighting.ExposedAt))
		if err != nil {
			return newResult, err
		}
		if n, _ := r.RowsAffected(); n > 0 {
			newResult.NewFindings++
		} else {
			newResult.Duplicates++
		}
	}

	return newResult, transaction.Commit()
}
