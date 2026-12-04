package cmd

import (
	"github.com/spf13/cobra"

	"kpritchard.co.uk/secrettrack/internal/models"
	"kpritchard.co.uk/secrettrack/internal/status"
)

// Defines the rotate command, which is a subcommand of the status command. It allows users to mark a secret as rotated and record who rotated it, when, and a note.
var rotateCmd = &cobra.Command{
	Use:   "rotate <secret-id>",
	Short: "Record that a secret has been rotated",
	Long:  `Mark a secret as rotated and record who rotated it, when, and a note.`,
	Args:  cobra.ExactArgs(1),
	RunE: func(cmd *cobra.Command, args []string) error {
		return status.ChangeSecretStatus(cmd, stream, args[0], models.StatusRotated, rotateChangedBy, rotateNote, rotateAt)
	},
}

// Initializes the rotate command by adding flags for the person who made the change, a note, and the time of the change. It also marks the "by" and "note" flags as required and adds the rotate command to the root command.
func init() {
	rotateCmd.Flags().StringVar(&rotateChangedBy, "by", "", "person who made the change")
	rotateCmd.Flags().StringVar(&rotateNote, "note", "", "evidence or note for the change")
	rotateCmd.Flags().StringVar(&rotateAt, "at", "", "time of the change in RFC3339 format (defaults to now)")
	_ = rotateCmd.MarkFlagRequired("by")
	_ = rotateCmd.MarkFlagRequired("note")
	rootCmd.AddCommand(rotateCmd)
}
