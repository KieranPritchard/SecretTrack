package cmd

import (
	"bytes"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestCLIIngestRotateStatusAndList(t *testing.T) {
	db := filepath.Join(t.TempDir(), "secrettrack.db")
	report := `[{
		"RuleID": "generic-api-key",
		"Secret": "example-secret-value",
		"File": "app.env",
		"StartLine": 12,
		"Commit": "abc123",
		"Author": "Example User",
		"Date": "2025-01-02T03:04:05Z"
	}]`

	t.Cleanup(func() {
		if stream != nil {
			if err := stream.Close(); err != nil {
				t.Errorf("close database after test: %v", err)
			}
			stream = nil
		}
		rootCmd.SetArgs(nil)
		rootCmd.SetIn(os.Stdin)
		rootCmd.SetOut(os.Stdout)
		rootCmd.SetErr(os.Stderr)
		dbPath = defaultDBPath()
		statusChangedBy, statusNote, statusAt = "", "", ""
		rotateChangedBy, rotateNote, rotateAt = "", "", ""
	})

	output := executeCLI(t, report, "--db", db, "ingest", "-", "--repo", "sample-service")
	if !strings.Contains(output, "1 new secrets, 1 new sightings") {
		t.Fatalf("ingest output = %q", output)
	}

	output = executeCLI(t, "", "--db", db, "list")
	if !strings.Contains(output, "Secret ID") || !strings.Contains(output, "unknown") {
		t.Fatalf("list output did not show the new secret and status: %q", output)
	}

	output = executeCLI(t, "", "--db", db, "rotate", "1",
		"--by", "Example User",
		"--note", "Replaced in provider console",
		"--at", "2026-12-04T20:00:00Z",
	)
	if !strings.Contains(output, "unknown -> rotated") {
		t.Fatalf("rotate output = %q", output)
	}

	output = executeCLI(t, "", "--db", db, "status", "1", "revoked",
		"--by", "Example User",
		"--note", "Disabled in provider console",
	)
	if !strings.Contains(output, "rotated -> revoked") {
		t.Fatalf("status output = %q", output)
	}

	output = executeCLI(t, "", "--db", db, "list")
	if !strings.Contains(output, "revoked") {
		t.Fatalf("list output did not show the updated status: %q", output)
	}
}

func executeCLI(t *testing.T, input string, args ...string) string {
	t.Helper()

	var output bytes.Buffer
	rootCmd.SetArgs(args)
	rootCmd.SetIn(strings.NewReader(input))
	rootCmd.SetOut(&output)
	rootCmd.SetErr(&output)
	if err := rootCmd.Execute(); err != nil {
		t.Fatalf("command %q failed: %v\n%s", strings.Join(args, " "), err, output.String())
	}
	return output.String()
}
