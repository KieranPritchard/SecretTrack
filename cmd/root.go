package cmd

import (
	"fmt"
	"os"
	"path/filepath"

	"github.com/spf13/cobra"

	"kpritchard.co.uk/secrettrack/internal/store"
)

var (
	dbPath string
	stream *store.Store
)

var rootCmd = &cobra.Command{
	Use:   "secrettrack",
	Short: "Track whether leaked secrets were rotated after exposure",
	Long: `secrettrack is a companion to gitleaks. It imports leak findings and
		records each secret's lifecycle, so you can answer "was it rotated?" and not
		only "did it leak?".`,
	SilenceUsage: true,
	PersistentPreRunE: func(cmd *cobra.Command, args []string) error {
		if cmd.Name() == "help" || cmd.Name() == "completion" {
			return nil
		}

		dataStream, err := store.Open(dbPath)
		if err != nil {
			return fmt.Errorf("open database: %w", err)
		}
		stream = dataStream

		return nil
	},
	PersistentPostRunE: func(cmd *cobra.Command, args []string) error {
		if stream == nil {
			return nil
		}
		err := stream.Close()
		stream = nil
		return err
	},
}

// Execute runs the root command and exits with a non-zero status on failure.
func Execute() {
	err := rootCmd.Execute()
	if err != nil {
		os.Exit(1)
	}
}

func init() {
	rootCmd.PersistentFlags().StringVar(&dbPath, "db", defaultDBPath(), "path to the SQLite database")
}

// defaultDBPath returns the default location of the SQLite database.
func defaultDBPath() string {
	home, err := os.UserHomeDir()
	if err != nil {
		return "secrettrack.db"
	}
	return filepath.Join(home, ".secrettrack", "secrettrack.db")
}
