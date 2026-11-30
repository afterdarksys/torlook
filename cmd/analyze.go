package cmd

import (
	"fmt"
	"strings"
	"time"

	"github.com/spf13/cobra"

	"github.com/afterdarksys/torlook/internal/analyze"
	"github.com/afterdarksys/torlook/internal/tor"
)

func init() {
	rootCmd.AddCommand(analyzeCmd)
	analyzeCmd.AddCommand(circuitsCmd, streamsCmd, guardsCmd, configCmd, statusCmd)
	circuitsCmd.Flags().BoolP("verbose", "v", false, "print every hop")
	streamsCmd.Flags().BoolP("verbose", "v", false, "print stream fields")
}

var analyzeCmd = &cobra.Command{
	Use:   "analyze",
	Short: "Report findings from the local Tor",
	RunE: func(cmd *cobra.Command, args []string) error {
		ctrl, err := connect()
		if err != nil {
			return err
		}
		defer ctrl.Close()
		snap, err := analyze.Collect(ctrl)
		if err != nil {
			return err
		}
		printReport(analyze.Inspect(snap, time.Now()))
		return nil
	},
}

var circuitsCmd = &cobra.Command{
	Use:   "circuits",
	Short: "List circuits",
	RunE: func(cmd *cobra.Command, args []string) error {
		ctrl, err := connect()
		if err != nil {
			return err
		}
		defer ctrl.Close()
		circuits, err := ctrl.GetCircuits()
		if err != nil {
			return err
		}
		verbose, _ := cmd.Flags().GetBool("verbose")
		if len(circuits) == 0 {
			fmt.Println("no circuits")
			return nil
		}
		fmt.Printf("%d circuits\n", len(circuits))
		now := time.Now()
		for _, c := range circuits {
			hops := len(c.Hops)
			fmt.Printf("%s %s purpose=%s hops=%d\n", c.ID, c.Status, empty(c.Purpose), hops)
			if verbose {
				for i, h := range c.Hops {
					fmt.Printf("  %d %s %s\n", i+1, h.Fingerprint, h.Nickname)
				}
			}
			for _, n := range analyze.CircuitNotes(c, now) {
				fmt.Printf("  %s %s\n", n.Severity, n.Detail)
			}
		}
		return nil
	},
}

var streamsCmd = &cobra.Command{
	Use:   "streams",
	Short: "List streams",
	RunE: func(cmd *cobra.Command, args []string) error {
		ctrl, err := connect()
		if err != nil {
			return err
		}
		defer ctrl.Close()
		streams, err := ctrl.GetStreams()
		if err != nil {
			return err
		}
		verbose, _ := cmd.Flags().GetBool("verbose")
		if len(streams) == 0 {
			fmt.Println("no streams")
			return nil
		}
		fmt.Printf("%d streams\n", len(streams))
		for _, s := range streams {
			fmt.Printf("%s %s circuit=%s %s:%s purpose=%s\n", s.ID, s.Status, empty(s.CircuitID), empty(s.Target), empty(s.TargetPort), empty(s.Purpose))
			if verbose && s.SourceAddr != "" {
				fmt.Printf("  source %s\n", s.SourceAddr)
			}
			for _, n := range analyze.StreamNotes(s) {
				fmt.Printf("  %s %s\n", n.Severity, n.Detail)
			}
		}
		return nil
	},
}

var guardsCmd = &cobra.Command{
	Use:   "guards",
	Short: "List entry guards",
	RunE: func(cmd *cobra.Command, args []string) error {
		ctrl, err := connect()
		if err != nil {
			return err
		}
		defer ctrl.Close()
		snap, err := analyze.Collect(ctrl)
		if err != nil {
			return err
		}
		if len(snap.Guards) == 0 {
			fmt.Println("no guards")
			return nil
		}
		fmt.Printf("%d guards\n", len(snap.Guards))
		for _, g := range snap.Guards {
			fmt.Printf("%s %s consensus=%s flags=%s status=%s\n",
				empty(g.Fingerprint), empty(g.Nickname), empty(g.Consensus),
				strings.Join(g.Flags, ","), strings.Join(g.Status, ","))
		}
		return nil
	},
}

var configCmd = &cobra.Command{
	Use:   "config",
	Short: "Show allowlisted Tor config",
	RunE: func(cmd *cobra.Command, args []string) error {
		ctrl, err := connect()
		if err != nil {
			return err
		}
		defer ctrl.Close()
		for _, key := range tor.StandardConf {
			val, err := ctrl.Conf(key)
			if err != nil {
				fmt.Printf("%s error: %v\n", key, err)
				continue
			}
			if val == "" {
				fmt.Printf("%s=\n", key)
				continue
			}
			fmt.Printf("%s=%s\n", key, strings.ReplaceAll(val, "\n", "\n  "))
		}
		return nil
	},
}

var statusCmd = &cobra.Command{
	Use:   "status",
	Short: "Show version, bootstrap, and traffic",
	RunE: func(cmd *cobra.Command, args []string) error {
		ctrl, err := connect()
		if err != nil {
			return err
		}
		defer ctrl.Close()
		version, err := ctrl.GetVersion()
		if err != nil {
			return err
		}
		progress, tag, summary, err := ctrl.Bootstrap()
		if err != nil {
			return err
		}
		read, written, uptime, dormant, err := ctrl.Traffic()
		if err != nil {
			return err
		}
		fmt.Printf("version %s\n", version)
		fmt.Printf("auth %s\n", empty(ctrl.AuthMethod()))
		fmt.Printf("bootstrap %d %s %s\n", progress, tag, summary)
		fmt.Printf("read %d written %d uptime %ds dormant %t\n", read, written, uptime, dormant)
		return nil
	},
}

func printReport(rep analyze.Report) {
	fmt.Printf("level %s  score %d  circuits %d  streams %d  guards %d  bootstrap %d\n",
		rep.Level, rep.Score, rep.Circuits, rep.Streams, rep.Guards, rep.Bootstrap)
	if len(rep.Findings) == 0 {
		fmt.Println("no findings")
		return
	}
	for _, f := range rep.Findings {
		fmt.Printf("%-6s %-22s %s\n", f.Severity, f.ID, f.Subject)
		fmt.Printf("  %s\n", f.Detail)
	}
}

func empty(s string) string {
	if s == "" {
		return "-"
	}
	return s
}
