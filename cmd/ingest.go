package cmd

import (
	"fmt"
	"io"
	"os"

	"github.com/spf13/cobra"

	"kpritchard.co.uk/secrettrack/internal/ingest"
	"kpritchard.co.uk/secrettrack/internal/models"
)

// Defines the repo flag for the ingest command, which is used to label the repository the report came from
var ingestRepo string

// Creates the ingest command to import a gitleaks JSON report
var ingestCmd = &cobra.Command{
	Use:   "ingest <report.json | ->",
	Short: "Import a gitleaks JSON report",
	Long: `Import a gitleaks JSON report (use - to read stdin).

Secret values are hashed on the way in. Only a salted fingerprint and a
redacted hint are stored. The report file itself still contains plaintext,
so delete it once imported.

Example:
  gitleaks detect -r report.json --report-format json
  secrettrack ingest report.json --repo my-service`,
	Args: cobra.ExactArgs(1),
	RunE: func(cmd *cobra.Command, args []string) error {
		// Creates an io.Reader to read the report file or stdin based on the argument provided
		var reader io.Reader
		
		// Checks if the argument is "-", indicating that the report should be read from stdin
		if args[0] == "-" {
			reader = cmd.InOrStdin()
		} else {
			// Opens the report file specified in the argument and assigns it to the reader
			file, err := os.Open(args[0])
			if err != nil {
				return err
			}
			defer file.Close()

			// Assigns the opened file to the reader
			reader = file
		}

		// Parses the report using the ingest package and stores the findings in the leaks variable
		leaks, err := ingest.ParseReport(reader)
		if err != nil {
			return err
		}

		// Creates a slice to hold the sightings, with an initial capacity equal to the number of leaks
		sightings := make([]models.Sighting, 0, len(leaks))

		// Loops through the leaks and creates a Sighting for each one, skipping any leaks with an empty secret
		for _, leak := range leaks {
			if leak.Secret == "" {
				continue // nothing to fingerprint (e.g. report run with --redact)
			}
			sightings = append(sightings, models.Sighting{
				RuleID:      leak.RuleID,
				Fingerprint: stream.Fingerprint(leak.Secret),
				Hint:        models.Hint(leak.Secret),
				ExposedAt:   leak.ExposedAt(),
				Repo:        ingestRepo,
				File:        leak.File,
				Line:        leak.StartLine,
				CommitSHA:   leak.Commit,
				Author:      leak.Author,
			})
		}

		// Calculates the number of skipped leaks (those with an empty secret) and records the sightings in the database
		skipped := len(leaks) - len(sightings)

		// Records the sightings in the database using the RecordSightings method of the stream object
		res, err := stream.RecordSightings(cmd.Context(), sightings)
		if err != nil {
			return err
		}

		// Prints the results of the ingestion process, including the number of findings read, new secrets, new sightings, and already known sightings
		fmt.Fprintf(cmd.OutOrStdout(),
			"Read %d findings: %d new secrets, %d new sightings, %d already known",
			len(leaks), res.NewSecrets, res.NewFindings, res.Duplicates)
		
		// Prints a message if any leaks were skipped
		if skipped > 0 {
			fmt.Fprintf(cmd.OutOrStdout(), ", %d skipped (no secret value; was the report redacted?)", skipped)
		}

		// Prints a newline for better formatting
		fmt.Fprintln(cmd.OutOrStdout())
		return nil
	},
}

// Initializes the ingest command by defining the repo flag and adding the command to the root command
func init() {
	ingestCmd.Flags().StringVar(&ingestRepo, "repo", "", "label for the repository this report came from")
	rootCmd.AddCommand(ingestCmd)
}
