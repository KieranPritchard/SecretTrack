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
	// This fixture intentionally contains a harmless example value, not a credential.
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
		// Reset package-level Cobra state so other command tests remain isolated.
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

	// Exercise ingestion from stdin, matching the CLI's streaming input mode.
	output := executeCLI(t, report, "--db", db, "ingest", "-", "--repo", "sample-service")
	if !strings.Contains(output, "1 new secrets, 1 new sightings") {
		t.Fatalf("ingest output = %q", output)
	}

	output = executeCLI(t, "", "--db", db, "list")
	if !strings.Contains(output, "Secret ID") || !strings.Contains(output, "unknown") || !strings.Contains(output, "sample-service") {
		t.Fatalf("list output did not show the new secret and status: %q", output)
	}

	// An inconclusive check stays open and must not count as a confirmed rotation.
	output = executeCLI(t, "", "--db", db, "status", "1", "suspected_inactive",
		"--by", "Example User",
		"--note", "Manual check could not confirm token activity",
	)
	if !strings.Contains(output, "unknown -> suspected_inactive") {
		t.Fatalf("suspected inactive status output = %q", output)
	}
	output = executeCLI(t, "", "--db", db, "report")
	if !strings.Contains(output, "90+ days:") || !strings.Contains(output, "Undated:") {
		t.Fatalf("report output did not include exposure age buckets: %q", output)
	}
	if !strings.Contains(output, "No measurable rotations") {
		t.Fatalf("suspected inactive status was counted as a rotation: %q", output)
	}

	// Only the explicit rotation command creates a rotation event for the report.
	output = executeCLI(t, "", "--db", db, "rotate", "1",
		"--by", "Example User",
		"--note", "Replaced in provider console",
		"--at", "2026-12-04T20:00:00Z",
	)
	if !strings.Contains(output, "suspected_inactive -> rotated") {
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
	output = executeCLI(t, "", "--db", db, "report", "--live-after-days", "30")
	if !strings.Contains(output, "Secrets measured: 1") || !strings.Contains(output, "Secrets marked live for at least 30 days: 0") {
		t.Fatalf("report output did not include rotation and live metrics: %q", output)
	}
}

// executeCLI runs one command through the shared Cobra root with isolated I/O.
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
