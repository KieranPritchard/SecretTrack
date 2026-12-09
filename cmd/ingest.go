package cmd

import (
	"fmt"
	"io"
	"os"

	"github.com/spf13/cobra"

	"kpritchard.co.uk/secrettrack/internal/ingest"
	"kpritchard.co.uk/secrettrack/internal/input"
	"kpritchard.co.uk/secrettrack/internal/models"
)

// Defines the variable to store the ingest repository label passed as a flag. This will be used to label the repository from which the report was ingested.
var ingestRepo string

// ingestCmd represents the ingest command, which is used to import a gitleaks JSON report. It reads the report from a file or standard input, processes the findings, and records sightings of secrets in the system.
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
		// Create a reader to read the input report. If the argument is "-", read from standard input; otherwise, open the specified file.
		var reader io.Reader

		// Check if the argument is "-", indicating that the report should be read from standard input.
		if ingestRepo == "-" {
			reader = cmd.InOrStdin()
		} else {
			// Checks if the file path is valid
			path, err := input.PrepareFilePath(ingestRepo)
			if err != nil {
				return err
			}

			// Open the specified file for reading. If there is an error opening the file, return the error.
			file, err := os.Open(path)
			if err != nil {
				return err
			}
			defer file.Close()

			// Set the reader to the opened file.
			reader = file
		}

		// Parse the gitleaks report using the ingest package. This will return a slice of leaks and any error encountered during parsing.
		leaks, err := ingest.ParseReport(reader)
		if err != nil {
			return err
		}

		// Create a slice to hold the sightings of secrets. The capacity is set to the number of leaks to optimize memory allocation.
		sightings := make([]models.Sighting, 0, len(leaks))

		// Iterate over the parsed leaks and create sightings for each leak that has a non-empty secret value.
		for _, leak := range leaks {
			// Skip any leaks that do not have a secret value, as they cannot be recorded as sightings.
			if leak.Secret == "" {
				continue
			}

			// Append a new sighting to the sightings slice with the relevant information extracted from the leak.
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

		// Calculate the number of leaks that were skipped due to having no secret value. This is the difference between the total number of leaks and the number of sightings created.
		skipped := len(leaks) - len(sightings)

		// Record the sightings in the system using the stream package. This will return a result containing counts of new secrets, new findings, and duplicates, as well as any error encountered during recording.
		res, err := stream.RecordSightings(cmd.Context(), sightings)
		if err != nil {
			return err
		}

		// Print a summary of the ingestion results to standard output, including the total number of findings read, the number of new secrets, new sightings, and already known secrets.
		fmt.Fprintf(cmd.OutOrStdout(),
			"Read %d findings: %d new secrets, %d new sightings, %d already known",
			len(leaks), res.NewSecrets, res.NewFindings, res.Duplicates)

		// If any leaks were skipped, print the number of skipped findings and a note about potential redaction.
		if skipped > 0 {
			fmt.Fprintf(cmd.OutOrStdout(), ", %d skipped (no secret value; was the report redacted?)", skipped)
		}

		// Print a newline to standard output for better formatting.
		fmt.Fprintln(cmd.OutOrStdout())
		return nil
	},
}

// The "repo" flag allows users to specify a label for the repository from which the report was ingested.
func init() {
	ingestCmd.Flags().StringVar(&ingestRepo, "repo", "", "label for the repository this report came from")
	rootCmd.AddCommand(ingestCmd)
}
