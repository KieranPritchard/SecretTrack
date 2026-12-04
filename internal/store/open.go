package store

import (
	"database/sql"
	"fmt"
	_ "modernc.org/sqlite"
	"os"
	"path/filepath"
)

// Open opens or creates the database, applies migrations, and loads its salt.
func Open(path string) (*Store, error) {
	if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
		return nil, fmt.Errorf("create database directory: %w", err)
	}

	databaseString := "file:" + path + "?_pragma=foreign_keys(1)&_pragma=journal_mode(WAL)&_pragma=busy_timeout(5000)"

	db, err := sql.Open("sqlite", databaseString)
	if err != nil {
		return nil, err
	}

	db.SetMaxOpenConns(1)

	localStore := &Store{db: db}

	if err := localStore.migrate(); err != nil {
		db.Close()
		return nil, err
	}
	if err := localStore.loadSalt(); err != nil {
		db.Close()
		return nil, err
	}

	if err := os.Chmod(path, 0o600); err != nil {
		db.Close()
		return nil, fmt.Errorf("restrict database permissions: %w", err)
	}
	return localStore, nil
}
