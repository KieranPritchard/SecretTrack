package list

import (
	"database/sql"

	_ "modernc.org/sqlite"

	"kpritchard.co.uk/secrettrack/internal/models"
)

type Store struct {
	db *sql.DB
}

// Function to list all of the finds and secrets in the database
func (store *Store) ListAll() ([]models.SightingAndFinding, error) {
	// Creates a slice to hold the sightings
	var sightings []models.SightingAndFinding

	// Queries the database for all sightings
	rows, err := store.db.Query(`SELECT * FROM findings RIGHT JOIN main.secrets s on findings.secret_id = s.id`)
	if err != nil {
		return sightings, err
	}
	defer rows.Close()

	// Loops through the rows and scans them into the sightings slice
	for rows.Next() {
		// Creates a new sighting
		var sighting models.SightingAndFinding

		// Scans the row into the sighting
		err := rows.Scan(&sighting.FindingID, &sighting.SecretID, &sighting.Repo, &sighting.CommitSHA, &sighting.FirstExposedAt, &sighting.Fingerprint, &sighting.RuleID, &sighting.Hint, &sighting.Status, &sighting.LastCheckedAt)
		if err != nil {
			return sightings, err
		}
		// Appends the sighting to the sightings slice
		sightings = append(sightings, sighting)
	}

	// Checks for any errors that occurred during the iteration
	if err := rows.Err(); err != nil {
		return sightings, err
	}

	// Returns the sightings slice and nil error
	return sightings, nil
}
