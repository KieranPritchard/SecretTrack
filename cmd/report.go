package cmd

import (
	"fmt"
	"time"

	"github.com/spf13/cobra"
)

var liveAfterDays int

// reportCmd summarizes open exposure age and confirmed rotation timing.
var reportCmd = &cobra.Command{
	Use:   "report",
	Short: "Summarize exposure age and rotation timing",
	Long: `Summarize currently open exposure age, time from first exposure to a
recorded rotation, and secrets currently marked live beyond the selected age.`,
	Args: cobra.NoArgs,
	RunE: func(cmd *cobra.Command, args []string) error {
		if liveAfterDays <= 0 {
			return fmt.Errorf("--live-after-days must be a positive number")
		}

		report, err := stream.BuildLifecycleReport(
			cmd.Context(),
			time.Now().UTC(),
			time.Duration(liveAfterDays)*24*time.Hour,
		)
		if err != nil {
			return err
		}

		out := cmd.OutOrStdout()
		fmt.Fprintln(out, "Open exposures by age:")
		fmt.Fprintf(out, "  Under 7 days:   %d\n", report.OpenByAge.Under7Days)
		fmt.Fprintf(out, "  7 to 30 days:   %d\n", report.OpenByAge.Under30Days)
		fmt.Fprintf(out, "  30 to 90 days:  %d\n", report.OpenByAge.Under90Days)
		fmt.Fprintf(out, "  90+ days:       %d\n", report.OpenByAge.Over90Days)
		fmt.Fprintf(out, "  Undated:        %d\n", report.UndatedOpen)

		fmt.Fprintln(out, "Time to confirmed rotation:")
		if report.TimeToRotateCount == 0 {
			fmt.Fprintln(out, "  No measurable rotations")
		} else {
			fmt.Fprintf(out, "  Secrets measured: %d\n", report.TimeToRotateCount)
			fmt.Fprintf(out, "  Average:          %s\n", formatDays(report.AverageTimeToRotate))
			fmt.Fprintf(out, "  Median:           %s\n", formatDays(report.MedianTimeToRotate))
		}
		if report.UnmeasurableRotations > 0 {
			fmt.Fprintf(out, "  Rotations without a usable exposure date: %d\n", report.UnmeasurableRotations)
		}
		fmt.Fprintf(out, "Secrets marked live for at least %d days: %d\n", liveAfterDays, report.LivePastThreshold)
		return nil
	},
}

func formatDays(duration time.Duration) string {
	return fmt.Sprintf("%.1f days", duration.Hours()/24)
}

func init() {
	reportCmd.Flags().IntVar(&liveAfterDays, "live-after-days", 30, "count secrets still marked live after this many days")
	rootCmd.AddCommand(reportCmd)
}
