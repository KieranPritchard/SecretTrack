package cmd

import (
	"fmt"
	"text/tabwriter"

	"github.com/spf13/cobra"
)

// listCmd displays findings with their secrets' current lifecycle statuses.
var listCmd = &cobra.Command{
	Use:   "list",
	Short: "List all secrets and findings in the database",
	Long:  `List all secrets and findings in the database.`,
	RunE: func(cmd *cobra.Command, args []string) error {
		// Retrieve all sightings from the database using the stream package. This will return a slice of sightings and any error encountered during retrieval.
		sightings, err := stream.ListAll()
		if err != nil {
			return err
		}

		// Create a tab writer to format the output in a tabular format. The writer will write to standard output, and the columns will be separated by tabs.
		writer := tabwriter.NewWriter(cmd.OutOrStdout(), 0, 0, 3, ' ', 0)

		// Print the header row for the table, which includes column names for Secret ID, Status, Repo, File, Line, Secret, and Fingerprint.
		fmt.Fprintln(writer, "Secret ID\tStatus\tRepo\tFile\tLine\tSecret\tFingerprint")

		// Iterate over the retrieved sightings and print each sighting's details in a tabular format.
		for _, sighting := range sightings {
			fmt.Fprintf(writer, "%d\t%s\t%s\t%s\t%d\t%s\t%s\n", sighting.SecretID, sighting.Status, sighting.Repo, sighting.File, sighting.Line, sighting.Hint, sighting.Fingerprint)
		}

		// Flush the tab writer to ensure that all buffered data is written to standard output. This will display the formatted table of sightings.
		return writer.Flush()
	},
}

// init function initializes the list command by adding it to the root command. This allows users to invoke the "list" command from the command line.
func init() {
	rootCmd.AddCommand(listCmd)
}
