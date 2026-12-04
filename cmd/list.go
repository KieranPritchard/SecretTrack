package cmd

import (
	"fmt"
	"text/tabwriter"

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

		// Creates a new tab writer to format the output in a tabular format
		writer := tabwriter.NewWriter(cmd.OutOrStdout(), 0, 0, 3, ' ', 0)

		// Prints the header for the table
		fmt.Fprintln(writer, "Secret ID\tStatus\tRepo\tFile\tLine\tSecret\tFingerprint")

		// Loops through the sightings and prints each one in a tabular format
		for _, sighting := range sightings {
			fmt.Fprintf(writer, "%d\t%s\t%s\t%s\t%d\t%s\t%s\n", sighting.SecretID, sighting.Status, sighting.Repo, sighting.File, sighting.Line, sighting.Hint, sighting.Fingerprint)
		}

		// Flushes the tab writer to ensure all table rows are written
		return writer.Flush()
	},
}

func init() {
	rootCmd.AddCommand(listCmd)
}
