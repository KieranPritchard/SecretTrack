package store

import (
	"crypto/rand"
	"database/sql"
	"encoding/hex"
	"errors"
	"fmt"
	"os"
	"path/filepath"

	_ "modernc.org/sqlite"
)

// Defines the store struct
type Store struct {
	db   *sql.DB
	salt []byte
}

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