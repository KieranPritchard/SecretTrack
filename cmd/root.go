package cmd

import (
	"fmt"
	"os"
	"path/filepath"

	"github.com/spf13/cobra"

	"kpritchard.co.uk/secrettrack/internal/store"
)

// Defines the variable to store the path to the SQLite database. This value can be set via a command-line flag.
var (
	dbPath string
	stream *store.Store
)

// rootCmd represents the base command when called without any subcommands.
var rootCmd = &cobra.Command{
	Use:   "secrettrack",
	Short: "Track whether leaked secrets were rotated after exposure",
	Long: `secrettrack is a companion to gitleaks. It imports leak findings and
		records each secret's lifecycle, so you can answer "was it rotated?" and not
		only "did it leak?".`,
	SilenceUsage: true,
	PersistentPreRunE: func(cmd *cobra.Command, args []string) error {
		// If the command being executed is "help" or "completion", skip the database initialization and return nil.
		if cmd.Name() == "help" || cmd.Name() == "completion" {
			return nil
		}

		// Open the SQLite database using the specified dbPath. If there is an error opening the database, return an error indicating that the database could not be opened.
		dataStream, err := store.Open(dbPath)
		if err != nil {
			return fmt.Errorf("open database: %w", err)
		}

		// Assign the opened database connection to the global variable "stream" for use by other commands.
		stream = dataStream

		return nil
	},
	PersistentPostRunE: func(cmd *cobra.Command, args []string) error {
		// If the command being executed is "help" or "completion", skip the database closure and return nil.
		if stream == nil {
			return nil
		}
		// Close the database connection after the command has finished executing. 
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
