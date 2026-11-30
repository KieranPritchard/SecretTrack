package cmd

import (
	"fmt"
	"os"
	"path/filepath"

	"github.com/spf13/cobra"

	"kpritchard.co.uk/secrettrack/internal/store"
)

// Stores the path of the database file and the db path
var (
	dbPath string
	stream *store.Store
)

// Defines the root command of the tool
var rootCmd = &cobra.Command{
	Use:   "secrettrack",
	Short: "Track whether leaked secrets were rotated after exposure",
	Long: `secrettrack is a companion to gitleaks. It imports leak findings and
		records each secret's lifecycle, so you can answer "was it rotated?" and not
		only "did it leak?".`,
	SilenceUsage: true,
	PersistentPreRunE: func(cmd *cobra.Command, args []string) error {
		// Let help/completion run without touching the database.
		if cmd.Name() == "help" || cmd.Name() == "completion" {
			return nil
		}

		// Opens the data stream and stops if there is an error
		dataStream, err := store.Open(dbPath)
		if err != nil {
			return fmt.Errorf("open database: %w", err)
		}
		stream = dataStream

		return nil
	},
	// Closes the data stream when finished
	PersistentPostRunE: func(cmd *cobra.Command, args []string) error {
		if stream != nil {
			return stream.Close()
		}
		return nil
	},
}

// Runs the root command when called
func Execute() {
	err := rootCmd.Execute()
	if err != nil {
		os.Exit(1)
	}
}

// Runs the init command to create the database
func init() {
	rootCmd.PersistentFlags().StringVar(&dbPath, "db", defaultDBPath(), "path to the SQLite database")
}

// Creates the default db path
func defaultDBPath() string {
	home, err := os.UserHomeDir()
	if err != nil {
		return "secrettrack.db"
	}
	return filepath.Join(home, ".secrettrack", "secrettrack.db")
}