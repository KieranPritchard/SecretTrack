package store

import (
	"database/sql"
	"time"

	"kpritchard.co.uk/secrettrack/internal/models"
)

// ListAll returns one row for every finding, along with its secret details.
func (store *Store) ListAll() ([]models.SightingAndFinding, error) {
	rows, err := store.db.Query(`
		SELECT f.id, s.id, s.rule_id, s.fingerprint, s.hint,
		       s.first_exposed_at, s.last_checked_at, s.status,
		       f.repo, f.file, f.line, f.commit_sha, f.author, f.committed_at
		  FROM secrets s
		  LEFT JOIN findings f ON f.secret_id = s.id
		  ORDER BY s.id, f.id`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()

	sightings := make([]models.SightingAndFinding, 0)
	for rows.Next() {
		var (
			sighting       models.SightingAndFinding
			findingID      sql.NullInt64
			ruleID         string
			fingerprint    string
			hint           string
			status         string
			firstExposedAt sql.NullString
			lastCheckedAt  sql.NullString
			repo           sql.NullString
			file           sql.NullString
			line           sql.NullInt64
			commitSHA      sql.NullString
			author         sql.NullString
			committedAt    sql.NullString
		)

		if err := rows.Scan(
			&findingID,
			&sighting.SecretID,
			&ruleID,
			&fingerprint,
			&hint,
			&firstExposedAt,
			&lastCheckedAt,
			&status,
			&repo,
			&file,
			&line,
			&commitSHA,
			&author,
			&committedAt,
		); err != nil {
			return nil, err
		}

		sighting.FindingID = findingID.Int64
		sighting.RuleID = ruleID
		sighting.Fingerprint = fingerprint
		sighting.Hint = hint
		sighting.Status = status
		sighting.Repo = repo.String
		sighting.File = file.String
		sighting.Line = int(line.Int64)
		sighting.CommitSHA = commitSHA.String
		sighting.Author = author.String

		if firstExposedAt.Valid {
			sighting.FirstExposedAt, _ = time.Parse(timeFmt, firstExposedAt.String)
		}
		if lastCheckedAt.Valid {
			sighting.LastCheckedAt, _ = time.Parse(timeFmt, lastCheckedAt.String)
		}

		sightings = append(sightings, sighting)
	}

	if err := rows.Err(); err != nil {
		return nil, err
	}
	return sightings, nil
}
