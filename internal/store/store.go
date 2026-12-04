package store

import (
	"crypto/rand"
	"database/sql"
	"encoding/hex"
	"errors"
	"fmt"
	"time"

	_ "modernc.org/sqlite"
)

// Store provides access to the SQLite database and its per-database salt.
type Store struct {
	db   *sql.DB
	salt []byte
}

// IngestResult summarizes the counts returned by RecordSightings.
type IngestResult struct {
	NewSecrets  int
	NewFindings int
	Duplicates  int
}

const timeFmt = time.RFC3339 // UTC RFC3339 strings sort chronologically

func (store *Store) migrate() error {
	var version int

	err := store.db.QueryRow(`PRAGMA user_version`).Scan(&version)
	if err != nil {
		return err
	}

	if version >= schemaVersion {
		return nil
	}

	transaction, err := store.db.Begin()
	if err != nil {
		return err
	}
	defer transaction.Rollback()

	if version < 1 {
		_, err := transaction.Exec(schemaV1)
		if err != nil {
			return fmt.Errorf("apply schema v1: %w", err)
		}
	}

	_, err = transaction.Exec(fmt.Sprintf(`PRAGMA user_version = %d`, schemaVersion))
	if err != nil {
		return err
	}
	return transaction.Commit()
}

// loadSalt reads the database salt, generating and storing one on first use.
func (store *Store) loadSalt() error {
	var hexSalt string

	err := store.db.QueryRow(`SELECT value FROM meta WHERE key = 'salt'`).Scan(&hexSalt)

	if errors.Is(err, sql.ErrNoRows) {
		bytes := make([]byte, 32)

		_, err := rand.Read(bytes)
		if err != nil {
			return err
		}

		hexSalt = hex.EncodeToString(bytes)
		if _, err := store.db.Exec(`INSERT INTO meta(key, value) VALUES('salt', ?)`, hexSalt); err != nil {
			return err
		}
	} else if err != nil {
		return err
	}

	salt, err := hex.DecodeString(hexSalt)
	if err != nil {
		return fmt.Errorf("corrupt salt in meta: %w", err)
	}

	store.salt = salt
	return nil
}

// fmtTime formats non-zero timestamps as UTC RFC3339 values for SQLite.
func fmtTime(newTime time.Time) any {
	if newTime.IsZero() {
		return nil
	}
	return newTime.UTC().Format(timeFmt)
}
