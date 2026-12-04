package status

import (
	"fmt"
	"strconv"
	"time"

	"github.com/spf13/cobra"

	"kpritchard.co.uk/secrettrack/internal/store"
)

// ChangeSecretStatus validates CLI input and records a secret's status change.
func ChangeSecretStatus(cmd *cobra.Command, secretStore *store.Store, idArg, status, changedBy, note, atArg string) error {
	secretID, err := strconv.ParseInt(idArg, 10, 64)
	if err != nil || secretID <= 0 {
		return fmt.Errorf("invalid secret ID %q: must be a positive integer", idArg)
	}

	var at time.Time
	if atArg != "" {
		at, err = time.Parse(time.RFC3339, atArg)
		if err != nil {
			return fmt.Errorf("invalid time %q: use RFC3339 format", atArg)
		}
	}

	previousStatus, err := secretStore.SetStatus(cmd.Context(), secretID, status, changedBy, note, at)
	if err != nil {
		return err
	}
	fmt.Fprintf(cmd.OutOrStdout(), "Secret %d status updated: %s -> %s\n", secretID, previousStatus, status)
	return nil
}
