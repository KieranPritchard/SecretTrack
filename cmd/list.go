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
		sightings, err := stream.ListAll()
		if err != nil {
			return err
		}

		writer := tabwriter.NewWriter(cmd.OutOrStdout(), 0, 0, 3, ' ', 0)

		fmt.Fprintln(writer, "Secret ID\tStatus\tRepo\tFile\tLine\tSecret\tFingerprint")

		for _, sighting := range sightings {
			fmt.Fprintf(writer, "%d\t%s\t%s\t%s\t%d\t%s\t%s\n", sighting.SecretID, sighting.Status, sighting.Repo, sighting.File, sighting.Line, sighting.Hint, sighting.Fingerprint)
		}

		return writer.Flush()
	},
}

func init() {
	rootCmd.AddCommand(listCmd)
}
