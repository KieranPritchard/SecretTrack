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

	transaction, err := store.db.BeginTx(ctx, nil)
	if err != nil {
		return "", err
	}
	defer transaction.Rollback()

	var previousStatus string
	err = transaction.QueryRowContext(ctx, `SELECT status FROM secrets WHERE id = ?`, secretID).Scan(&previousStatus)
	if errors.Is(err, sql.ErrNoRows) {
		return "", fmt.Errorf("secret %d not found", secretID)
	}
	if err != nil {
		return "", err
	}
	if previousStatus == status {
		return "", fmt.Errorf("secret %d already has status %q", secretID, status)
	}

	event, err := json.Marshal(models.StatusChangeEvent{
		From: previousStatus,
		To:   status,
		By:   changedBy,
		Note: note,
	})
	if err != nil {
		return "", fmt.Errorf("encode status change event: %w", err)
	}

	if _, err := transaction.ExecContext(ctx, `UPDATE secrets SET status = ? WHERE id = ?`, status, secretID); err != nil {
		return "", err
	}

	eventKind := models.EventStatusChanged
	if status == models.StatusRotated {
		eventKind = models.EventRotated
	}
	if _, err := transaction.ExecContext(ctx,
		`INSERT INTO events(secret_id, kind, detail, at) VALUES(?, ?, ?, ?)`,
		secretID, eventKind, string(event), fmtTime(at)); err != nil {
		return "", err
	}

	if err := transaction.Commit(); err != nil {
		return "", err
	}
	return previousStatus, nil
}
