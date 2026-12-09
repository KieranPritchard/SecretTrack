package cmd

import (
	"github.com/spf13/cobra"

	"kpritchard.co.uk/secrettrack/internal/models"
	"kpritchard.co.uk/secrettrack/internal/status"
)

// rotateCmd marks a secret as rotated and records the actor and note.
var rotateCmd = &cobra.Command{
	Use:   "rotate <secret-id>",
	Short: "Record that a secret has been rotated",
	Long:  `Mark a secret as rotated and record who rotated it, when, and a note.`,
	Args:  cobra.ExactArgs(1),
	RunE: func(cmd *cobra.Command, args []string) error {
		return status.ChangeSecretStatus(cmd, stream, args[0], models.StatusRotated, rotateChangedBy, rotateNote, rotateAt)
	},
}

// Defines the variables to store the details of the rotation, including the person who made the change, a note or evidence for the change, and the time of the change. These values can be set via command-line flags.
func init() {
	rotateCmd.Flags().StringVar(&rotateChangedBy, "by", "", "person who made the change")
	rotateCmd.Flags().StringVar(&rotateNote, "note", "", "evidence or note for the change")
	rotateCmd.Flags().StringVar(&rotateAt, "at", "", "time of the change in RFC3339 format (defaults to now)")
	_ = rotateCmd.MarkFlagRequired("by")
	_ = rotateCmd.MarkFlagRequired("note")
	rootCmd.AddCommand(rotateCmd)
}
