package store

// Close releases the database connection.
func (store *Store) Close() error {
	return store.db.Close()
}
