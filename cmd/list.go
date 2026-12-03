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
		// Calls the ListAll function to get all sightings and findings
		sightings, err := stream.ListAll()
		if err != nil {
			return err
		}

		// Prints each sighting to the command line
		for _, sighting := range sightings {
			cmd.Println(sighting)
		}

		// Returns nil to indicate successful execution
		return nil
	},
}

func init() {
	rootCmd.AddCommand(listCmd)
}