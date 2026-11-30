package store

// Function to close database connection
func (store *Store) Close () error { return store.db.Close() }