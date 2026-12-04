package cmd

import (
	"fmt"
	"io"
	"os"

	"github.com/spf13/cobra"

	"kpritchard.co.uk/secrettrack/internal/ingest"
	"kpritchard.co.uk/secrettrack/internal/models"
)

var ingestRepo string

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
		var reader io.Reader

		if args[0] == "-" {
			reader = cmd.InOrStdin()
		} else {
			file, err := os.Open(args[0])
			if err != nil {
				return err
			}
			defer file.Close()

			reader = file
		}

		leaks, err := ingest.ParseReport(reader)
		if err != nil {
			return err
		}

		sightings := make([]models.Sighting, 0, len(leaks))

		for _, leak := range leaks {
			if leak.Secret == "" {
				continue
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

		skipped := len(leaks) - len(sightings)

		res, err := stream.RecordSightings(cmd.Context(), sightings)
		if err != nil {
			return err
		}

		fmt.Fprintf(cmd.OutOrStdout(),
			"Read %d findings: %d new secrets, %d new sightings, %d already known",
			len(leaks), res.NewSecrets, res.NewFindings, res.Duplicates)

		if skipped > 0 {
			fmt.Fprintf(cmd.OutOrStdout(), ", %d skipped (no secret value; was the report redacted?)", skipped)
		}

		fmt.Fprintln(cmd.OutOrStdout())
		return nil
	},
}

func init() {
	ingestCmd.Flags().StringVar(&ingestRepo, "repo", "", "label for the repository this report came from")
	rootCmd.AddCommand(ingestCmd)
}
