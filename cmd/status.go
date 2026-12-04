package cmd

import (
	"github.com/spf13/cobra"

	"kpritchard.co.uk/secrettrack/internal/status"
)

// Defines the status command, which allows users to change a secret's lifecycle status to unknown, live, rotated, revoked, or false_positive. Each change is recorded with its time, actor, and note.
var (
	statusChangedBy string
	statusNote      string
	statusAt        string
	rotateChangedBy string
	rotateNote      string
	rotateAt        string
)

// Initializes the status command by adding flags for the person who made the change, a note, and the time of the change. It also marks the "by" and "note" flags as required and adds the status command to the root command.
var statusCmd = &cobra.Command{
	Use:   "status <secret-id> <status>",
	Short: "Change a secret's lifecycle status",
	Long: `Change a secret's status to unknown, live, rotated, revoked, or false_positive.
Each change is recorded with its time, actor, and note.`,
	Args: cobra.ExactArgs(2),
	RunE: func(cmd *cobra.Command, args []string) error {
		return status.ChangeSecretStatus(cmd, stream, args[0], args[1], statusChangedBy, statusNote, statusAt)
	},
}

// Initializes the rotate command by adding flags for the person who made the change, a note, and the time of the change. It also marks the "by" and "note" flags as required and adds the rotate command to the root command.
func init() {
	statusCmd.Flags().StringVar(&statusChangedBy, "by", "", "person who made the change")
	statusCmd.Flags().StringVar(&statusNote, "note", "", "evidence or note for the change")
	statusCmd.Flags().StringVar(&statusAt, "at", "", "time of the change in RFC3339 format (defaults to now)")
	_ = statusCmd.MarkFlagRequired("by")
	_ = statusCmd.MarkFlagRequired("note")
	rootCmd.AddCommand(statusCmd)
}
