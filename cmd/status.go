package cmd

import (
	"fmt"
	"strconv"
	"time"

	"github.com/spf13/cobra"

	"kpritchard.co.uk/secrettrack/internal/models"
)

var (
	statusChangedBy string
	statusNote      string
	statusAt        string
	rotateChangedBy string
	rotateNote      string
	rotateAt        string
)

var statusCmd = &cobra.Command{
	Use:   "status <secret-id> <status>",
	Short: "Change a secret's lifecycle status",
	Long: `Change a secret's status to unknown, live, rotated, revoked, or false_positive.
Each change is recorded with its time, actor, and note.`,
	Args: cobra.ExactArgs(2),
	RunE: func(cmd *cobra.Command, args []string) error {
		return changeSecretStatus(cmd, args[0], args[1], statusChangedBy, statusNote, statusAt)
	},
}

var rotateCmd = &cobra.Command{
	Use:   "rotate <secret-id>",
	Short: "Record that a secret has been rotated",
	Long:  `Mark a secret as rotated and record who rotated it, when, and a note.`,
	Args:  cobra.ExactArgs(1),
	RunE: func(cmd *cobra.Command, args []string) error {
		return changeSecretStatus(cmd, args[0], models.StatusRotated, rotateChangedBy, rotateNote, rotateAt)
	},
}

func changeSecretStatus(cmd *cobra.Command, idArg, status, changedBy, note, atArg string) error {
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

	previousStatus, err := stream.SetStatus(cmd.Context(), secretID, status, changedBy, note, at)
	if err != nil {
		return err
	}
	fmt.Fprintf(cmd.OutOrStdout(), "Secret %d status updated: %s -> %s\n", secretID, previousStatus, status)
	return nil
}

func init() {
	statusCmd.Flags().StringVar(&statusChangedBy, "by", "", "person who made the change")
	statusCmd.Flags().StringVar(&statusNote, "note", "", "evidence or note for the change")
	statusCmd.Flags().StringVar(&statusAt, "at", "", "time of the change in RFC3339 format (defaults to now)")
	_ = statusCmd.MarkFlagRequired("by")
	_ = statusCmd.MarkFlagRequired("note")
	rootCmd.AddCommand(statusCmd)

	rotateCmd.Flags().StringVar(&rotateChangedBy, "by", "", "person who made the change")
	rotateCmd.Flags().StringVar(&rotateNote, "note", "", "evidence or note for the change")
	rotateCmd.Flags().StringVar(&rotateAt, "at", "", "time of the change in RFC3339 format (defaults to now)")
	_ = rotateCmd.MarkFlagRequired("by")
	_ = rotateCmd.MarkFlagRequired("note")
	rootCmd.AddCommand(rotateCmd)
}
