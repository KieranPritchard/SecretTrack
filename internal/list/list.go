package list

import (
	"database/sql"

	_ "modernc.org/sqlite"

	"kpritchard.co.uk/secrettrack/internal/models"
)

type Store struct {
	db *sql.DB
}

// ListAll returns each finding joined with its secret details.
func (store *Store) ListAll() ([]models.SightingAndFinding, error) {
	var sightings []models.SightingAndFinding

	rows, err := store.db.Query(`SELECT * FROM findings RIGHT JOIN main.secrets s on findings.secret_id = s.id`)
	if err != nil {
		return sightings, err
	}
	defer rows.Close()

	for rows.Next() {
		var sighting models.SightingAndFinding

		err := rows.Scan(&sighting.FindingID, &sighting.SecretID, &sighting.Repo, &sighting.CommitSHA, &sighting.FirstExposedAt, &sighting.Fingerprint, &sighting.RuleID, &sighting.Hint, &sighting.Status, &sighting.LastCheckedAt)
		if err != nil {
			return sightings, err
		}
		sightings = append(sightings, sighting)
	}

	if err := rows.Err(); err != nil {
		return sightings, err
	}
	return sightings, nil
}
