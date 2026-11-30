package store

import (
	"context"
	"crypto/rand"
	"crypto/sha256"
	"database/sql"
	"encoding/hex"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"time"

	"kpritchard.co.uk/secrettrack/internal/models"
	_ "modernc.org/sqlite"
)

// Defines the store struct
type Store struct {
	db   *sql.DB
	salt []byte
}

// IngestResult summarises what RecordSightings did.
type IngestResult struct {
	NewSecrets  int
	NewFindings int
	Duplicates  int
}

const timeFmt = time.RFC3339 // UTC RFC3339 strings sort chronologically

// Open opens (creating if needed) the database at path, runs migrations
// and loads the per-database salt.
func Open(path string) (*Store, error) {
	// Creates the new database directory
	err := os.MkdirAll(filepath.Dir(path), 0o700)
	if err != nil {
		return nil, fmt.Errorf("Error encountered with db dir: %w", err)
	}

	// Constructs the database connection string
	databaseString := "file:" + path + "?_pragma=foreign_keys(1)&_pragma=journal_mode(WAL)&_pragma=busy_timeout(5000)"

	// Opens the connection to the database
	db, err := sql.Open("sqlite", databaseString)
	if err != nil {
		return nil, err
	}

	// Sets a single writer so that sqlite does not error on me
	db.SetMaxOpenConns(1)

	// Generates a local store for migrations
	localStore := &Store{db: db}
	
	if err := localStore.migrate(); err != nil {
		db.Close()
		return nil, err
	}
	if err := localStore.loadSalt(); err != nil {
		db.Close()
		return nil, err
	}

	// Keeps the database owner only
	_ = os.Chmod(path, 0o600)
	return localStore, nil
}

// Function to close database connection
func (store *Store) Close () error { return store.db.Close() }

// Function to migrate the database schemas
func (store *Store) migrate() error {
	// Stores the version number of the schema
	var version int

	// Gets the version
	err := store.db.QueryRow(`PRAGMA user_version`).Scan(&version)
	if err != nil {
		return err
	}

	// Checks if the schema versions are correct
	if version >= schemaVersion {
		return nil
	}

    // Creates a new transaction
	transaction, err := store.db.Begin()
	if err != nil {
		return err
	}
	defer transaction.Rollback()

	// Checks if the version is valid
	if version < 1 {
		_, err := transaction.Exec(schemaV1)
		if err != nil {
			return fmt.Errorf("apply schema v1: %w", err)
		}
	}
	
	// Updates the schema version
	_, err = transaction.Exec(fmt.Sprintf(`PRAGMA user_version = %d`, schemaVersion))
	if err != nil {
		return err
	}
	return transaction.Commit()
}

// loadSalt reads the salt from meta, generating it on first run. The same
// secret dedupes across reports, but hashes can't be precomputed elsewhere.
func (store *Store) loadSalt() error {
	// Stores the hex salt
	var hexSalt string

	// Extracts the salt from the metata data
	err := store.db.QueryRow(`SELECT value FROM meta WHERE key = 'salt'`).Scan(&hexSalt)
	
	// Tracks if there are errors with the sql
	if errors.Is(err, sql.ErrNoRows) {
		// Creates the bytes variable for the new salt
		bytes := make([]byte, 32)

		// Reads the random bytes
		_, err := rand.Read(bytes)
		if err != nil {
			return err
		}

		// Creates the new salt in a hexadecimal format and stores it
		hexSalt = hex.EncodeToString(bytes)
		if _, err := store.db.Exec(`INSERT INTO meta(key, value) VALUES('salt', ?)`, hexSalt); err != nil {
			return err
		}
	} else if err != nil {
		return err
	}

	// Decodes the salt and checks if it is corupt
	salt, err := hex.DecodeString(hexSalt)
	if err != nil {
		return fmt.Errorf("corrupt salt in meta: %w", err)
	}

	// Stores the salt
	store.salt = salt

	// Returns nothing
	return nil
}

// Fingerprint returns the salted SHA-256 of a secret value.
func (store *Store) Fingerprint(secret string) string {
	newHash := sha256.New()
	newHash.Write(store.salt)
	newHash.Write([]byte(secret))
	return hex.EncodeToString(newHash.Sum(nil))
}

// Stores the time to UTC format
func fmtTime(newTime time.Time) any {
	if newTime.IsZero() {
		return nil
	}
	return newTime.UTC().Format(timeFmt)
}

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