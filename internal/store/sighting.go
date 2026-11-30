package store

import (
	"context"
	"database/sql"
	"errors"
	"time"
	_ "modernc.org/sqlite"

	"kpritchard.co.uk/secrettrack/internal/models"
)

// RecordSightings stores sightings in one transaction. A secret seen again
// keeps one row; its first_exposed_at moves back if an older commit appears.
func (store *Store) RecordSightings(ctx context.Context, sightings []models.Sighting) (IngestResult, error) {
	// Creates a new result
	var newResult IngestResult
	
	// Begins a new transaction
	transaction, err := store.db.BeginTx(ctx, nil)
	if err != nil {
		return newResult, err
	}
	defer transaction.Rollback()

	// Gets the current time
	now := time.Now().UTC().Format(timeFmt)

	// Iterates over sightings
	for _, sighting := range sightings {
		var secretID int64
		err := transaction.QueryRowContext(ctx, `SELECT id FROM secrets WHERE fingerprint = ?`, sighting.Fingerprint).Scan(&secretID)

		switch {
		case errors.Is(err, sql.ErrNoRows):
			// Enters the secret sighting into the database
			r, err := transaction.ExecContext(ctx,
				`INSERT INTO secrets(fingerprint, rule_id, hint, status, first_exposed_at)
				 VALUES(?, ?, ?, ?, ?)`,
				sighting.Fingerprint, sighting.RuleID, sighting.Hint, models.StatusUnknown, fmtTime(sighting.ExposedAt))
			if err != nil {
				return newResult, err
			}

			// Gets the id of the last entered secret
			secretID, err = r.LastInsertId()
			if err != nil {
				return newResult, err
			}

			// Logs the event
			if _, err := transaction.ExecContext(ctx,
				`INSERT INTO events(secret_id, kind, detail, at) VALUES(?, ?, ?, ?)`,
				secretID, models.EventDetected, sighting.Repo+" "+sighting.CommitSHA, now); err != nil {
				return newResult, err
			}
			newResult.NewSecrets++
		case err != nil:
			return newResult, err
		default:
			// Known secret: pull first_exposed_at back if this sighting is older.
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