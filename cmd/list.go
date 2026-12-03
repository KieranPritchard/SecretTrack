package cmd

import (
	"github.com/spf13/cobra"
)

// Creates the list command to list all secrets and findings in the database
var listCmd = &cobra.Command{
	Use:   "list",
	Short: "List all secrets and findings in the database",
	Long:  `List all secrets and findings in the database.`,
	RunE: func(cmd *cobra.Command, args []string) error {
		
	},
}

func init() {
	rootCmd.AddCommand(listCmd)
}