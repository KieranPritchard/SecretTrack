package cmd

import (
	"fmt"
	"time"

	"github.com/spf13/cobra"
)

// Defines the variable to store the number of days after which secrets are considered "live" for reporting purposes. This value can be set via a command-line flag.
var liveAfterDays int

// reportCmd summarizes open exposure age and confirmed rotation timing.
var reportCmd = &cobra.Command{
	Use:   "report",
	Short: "Summarize exposure age and rotation timing",
	Long: `Summarize currently open exposure age, time from first exposure to a
recorded rotation, and secrets currently marked live beyond the selected age.`,
	Args: cobra.NoArgs,
	RunE: func(cmd *cobra.Command, args []string) error {
		// Validate that the liveAfterDays value is a positive number. If it is not, return an error indicating that the value must be positive.
		if liveAfterDays <= 0 {
			return fmt.Errorf("--live-after-days must be a positive number")
		}

		// Build a lifecycle report using the stream package. This report will summarize open exposures by age, time to confirmed rotation, and secrets marked live beyond the specified threshold.
		report, err := stream.BuildLifecycleReport(
			cmd.Context(),
			time.Now().UTC(),
			time.Duration(liveAfterDays)*24*time.Hour,
		)
		if err != nil {
			return err
		}

		// Output the report to standard output, including details about open exposures by age, time to confirmed rotation, and the count of secrets marked live for at least the specified number of days.
		out := cmd.OutOrStdout()
		fmt.Fprintln(out, "Open exposures by age:")
		fmt.Fprintf(out, "  Under 7 days:   %d\n", report.OpenByAge.Under7Days)
		fmt.Fprintf(out, "  7 to 30 days:   %d\n", report.OpenByAge.Under30Days)
		fmt.Fprintf(out, "  30 to 90 days:  %d\n", report.OpenByAge.Under90Days)
		fmt.Fprintf(out, "  90+ days:       %d\n", report.OpenByAge.Over90Days)
		fmt.Fprintf(out, "  Undated:        %d\n", report.UndatedOpen)

		// Output the time to confirmed rotation statistics, including the number of secrets measured, average time to rotate, median time to rotate, and any unmeasurable rotations. 
		fmt.Fprintln(out, "Time to confirmed rotation:")

		// If there are no measurable rotations, indicate that as well.
		if report.TimeToRotateCount == 0 {
			fmt.Fprintln(out, "  No measurable rotations")
		} else {
			fmt.Fprintf(out, "  Secrets measured: %d\n", report.TimeToRotateCount)
			fmt.Fprintf(out, "  Average:          %s\n", formatDays(report.AverageTimeToRotate))
			fmt.Fprintf(out, "  Median:           %s\n", formatDays(report.MedianTimeToRotate))
		}

		// If there are any unmeasurable rotations, display the count of those as well.
		if report.UnmeasurableRotations > 0 {
			fmt.Fprintf(out, "  Rotations without a usable exposure date: %d\n", report.UnmeasurableRotations)
		}

		// Display the count of secrets marked live for at least the specified number of days.
		fmt.Fprintf(out, "Secrets marked live for at least %d days: %d\n", liveAfterDays, report.LivePastThreshold)
		return nil
	},
}

// formatDays formats a time.Duration into a string representing the number of days, rounded to one decimal place.
func formatDays(duration time.Duration) string {
	return fmt.Sprintf("%.1f days", duration.Hours()/24)
}

// init function initializes the report command by defining the "live-after-days" flag and adding the command to the root command.
func init() {
	reportCmd.Flags().IntVar(&liveAfterDays, "live-after-days", 30, "count secrets still marked live after this many days")
	rootCmd.AddCommand(reportCmd)
}
