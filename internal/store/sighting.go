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
	// Initialize a new IngestResult struct to hold the results of the ingestion process.
	var newResult IngestResult

	// Begin a new database transaction to ensure that all sightings are recorded atomically.
	transaction, err := store.db.BeginTx(ctx, nil)
	if err != nil {
		return newResult, err
	}
	defer transaction.Rollback()

	// Define a variable to hold the current time in UTC format. This timestamp will be used to record the time of each sighting in the database. 
	now := time.Now().UTC().Format(timeFmt)

	// Iterate over the provided sightings and process each one individually.
	for _, sighting := range sightings {
		// Creates the variable to hold the id of each secret.
		var secretID int64

		// Attempt to retrieve the secret ID from the database based on the fingerprint of the sighting. If the secret does not exist, it will be created in the next step.
		err := transaction.QueryRowContext(ctx, `SELECT id FROM secrets WHERE fingerprint = ?`, sighting.Fingerprint).Scan(&secretID)
		if err != nil && !errors.Is(err, sql.ErrNoRows) {
			return newResult, err
		}

		// Handle the case where the secret does not exist in the database (i.e., it is a new secret).
		switch {
		case errors.Is(err, sql.ErrNoRows):
			// Insert a new secret into the database with the provided fingerprint, rule ID, hint, initial status (unknown), and first exposed timestamp.
			result, err := transaction.ExecContext(ctx,
				`INSERT INTO secrets(fingerprint, rule_id, hint, status, first_exposed_at)
				 VALUES(?, ?, ?, ?, ?)`,
				sighting.Fingerprint, sighting.RuleID, sighting.Hint, models.StatusUnknown, fmtTime(sighting.ExposedAt))
			if err != nil {
				return newResult, err
			}

			// Retrieve the ID of the newly inserted secret to use for recording the sighting and any associated events.
			secretID, err = result.LastInsertId()
			if err != nil {
				return newResult, err
			}

			// Record an event indicating that a new secret has been detected, including details about the repository and commit where it was found.
			if _, err := transaction.ExecContext(ctx,
				`INSERT INTO events(secret_id, kind, detail, at) VALUES(?, ?, ?, ?)`,
				secretID, models.EventDetected, sighting.Repo+" "+sighting.CommitSHA, now); err != nil {
				return newResult, err
			}
			newResult.NewSecrets++
		
		// Handle the case where the secret already exists in the database (i.e., it is a known secret).
		case err != nil:
			return newResult, err
		// Handle the case where the secret already exists in the database (i.e., it is a known secret).
		default:
			// Record an event indicating that the known secret has been seen again, including details about the repository and commit where it was found.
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

		// Record the sighting in the findings table, ensuring that duplicates are ignored. If the sighting is new, increment the appropriate counters in the IngestResult struct.
		result, err := transaction.ExecContext(ctx,
			`INSERT OR IGNORE INTO findings(secret_id, repo, file, line, commit_sha, author, committed_at)
			 VALUES(?, ?, ?, ?, ?, ?, ?)`,
			secretID, sighting.Repo, sighting.File, sighting.Line, sighting.CommitSHA, sighting.Author, fmtTime(sighting.ExposedAt))
		if err != nil {
			return newResult, err
		}
		if n, _ := result.RowsAffected(); n > 0 {
			newResult.NewFindings++
		} else {
			newResult.Duplicates++
		}
	}

	// Commit the transaction to persist all changes to the database. 
	return newResult, transaction.Commit()
}
