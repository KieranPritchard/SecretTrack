package cmd

import (
	"github.com/spf13/cobra"

	"kpritchard.co.uk/secrettrack/internal/status"
)

// Defines the variables to store the details of the status change, including the person who made the change, a note or evidence for the change, and the time of the change. These values can be set via command-line flags.
var (
	statusChangedBy string
	statusNote      string
	statusAt        string
	rotateChangedBy string
	rotateNote      string
	rotateAt        string
)

// statusCmd changes a secret's lifecycle status.
var statusCmd = &cobra.Command{
	Use:   "status <secret-id> <status>",
	Short: "Change a secret's lifecycle status",
	Long: `Change a secret's status to unknown, live, suspected_inactive, rotated, revoked, or false_positive.
Each change is recorded with its time, actor, and note. suspected_inactive means
a check suggests the credential is unavailable; it is not confirmation of rotation.`,
	Args: cobra.ExactArgs(2),
	RunE: func(cmd *cobra.Command, args []string) error {
		return status.ChangeSecretStatus(cmd, stream, args[0], args[1], statusChangedBy, statusNote, statusAt)
	},
}

// init function initializes the status command by defining the required flags and adding the command to the root command. The flags allow users to specify the person making the change, a note or evidence for the change, and the time of the change.
func init() {
	statusCmd.Flags().StringVar(&statusChangedBy, "by", "", "person who made the change")
	statusCmd.Flags().StringVar(&statusNote, "note", "", "evidence or note for the change")
	statusCmd.Flags().StringVar(&statusAt, "at", "", "time of the change in RFC3339 format (defaults to now)")
	_ = statusCmd.MarkFlagRequired("by")
	_ = statusCmd.MarkFlagRequired("note")
	rootCmd.AddCommand(statusCmd)
}
