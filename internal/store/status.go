package store

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"strings"
	"time"

	"kpritchard.co.uk/secrettrack/internal/models"
)

// SetStatus updates a secret's lifecycle status and records the change atomically.
func (store *Store) SetStatus(ctx context.Context, secretID int64, status, changedBy, note string, at time.Time) (string, error) {
	// Validate the input parameters to ensure they meet the required criteria.
	if secretID <= 0 {
		return "", fmt.Errorf("secret ID must be positive")
	}
	if !models.ValidStatus(status) {
		return "", fmt.Errorf("invalid status %q", status)
	}
	if strings.TrimSpace(changedBy) == "" {
		return "", fmt.Errorf("changed by must not be empty")
	}
	if strings.TrimSpace(note) == "" {
		return "", fmt.Errorf("status change note must not be empty")
	}
	if at.IsZero() {
		at = time.Now().UTC()
	}

	// Begin a new database transaction to ensure that the status update and event recording are performed atomically. 
	transaction, err := store.db.BeginTx(ctx, nil)
	if err != nil {
		return "", err
	}
	defer transaction.Rollback()

	// Retrieve the current status of the secret from the database. 
	var previousStatus string
	err = transaction.QueryRowContext(ctx, `SELECT status FROM secrets WHERE id = ?`, secretID).Scan(&previousStatus)
	if errors.Is(err, sql.ErrNoRows) {
		return "", fmt.Errorf("secret %d not found", secretID)
	}
	if err != nil {
		return "", err
	}

	// If the secret already has the desired status, return an error indicating that no change is necessary. 
	if previousStatus == status {
		return "", fmt.Errorf("secret %d already has status %q", secretID, status)
	}

	// Create a status change event to record the transition from the previous status to the new status. 
	event, err := json.Marshal(models.StatusChangeEvent{
		From: previousStatus,
		To:   status,
		By:   changedBy,
		Note: note,
	})
	if err != nil {
		return "", fmt.Errorf("encode status change event: %w", err)
	}

	// Update the secret's status in the database and insert the status change event into the events table. 
	_, err = transaction.ExecContext(ctx, `UPDATE secrets SET status = ? WHERE id = ?`, status, secretID)
	if err != nil {
		return "", err
	}

	// Determine the kind of event to record based on the new status. If the new status is "rotated", the event kind is set to "EventRotated"; otherwise, it is set to "EventStatusChanged".
	eventKind := models.EventStatusChanged
	if status == models.StatusRotated {
		eventKind = models.EventRotated
	}

	// Insert the status change event into the events table, including the secret ID, event kind, serialized event details, and the time of the change. 
	_, err = transaction.ExecContext(ctx, `INSERT INTO events(secret_id, kind, detail, at) VALUES(?, ?, ?, ?)`, secretID, eventKind, string(event), fmtTime(at))
	if err != nil {
		return "", err
	}

	// Commit the transaction to finalize the status update and event recording. If there is an error committing the transaction, it is returned. This ensures that the changes are persisted to the database and that the secret's status and event log remain consistent.
	err = transaction.Commit(); 
	if err != nil {
		return "", err
	}
	return previousStatus, nil
}
