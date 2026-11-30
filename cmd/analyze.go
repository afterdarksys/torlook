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
		analyze.AnnotateExits(ctrl, circuits)
		fmt.Printf("%d circuits\n", len(circuits))
		now := time.Now()
		for _, c := range circuits {
			hops := len(c.Hops)
			fmt.Printf("%s %s purpose=%s hops=%d%s\n", c.ID, c.Status, empty(c.Purpose), hops, circuitExtra(c))
			if verbose {
				for i, h := range c.Hops {
					fmt.Printf("  %d %s %s\n", i+1, h.Fingerprint, h.Nickname)
				}
			}
			if c.Exit != nil {
				fmt.Printf("  exit %s %s consensus=%s\n", empty(c.Exit.Fingerprint), empty(c.Exit.Nickname), empty(c.Exit.Consensus))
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
			fmt.Printf("%s %s circuit=%s %s:%s purpose=%s%s\n", s.ID, s.Status, empty(s.CircuitID), empty(s.Target), empty(s.TargetPort), empty(s.Purpose), streamExtra(s))
			if verbose && s.SourceAddr != "" {
				fmt.Printf("  source %s\n", s.SourceAddr)
			}
			if verbose {
				if s.ISOFields != "" {
					fmt.Printf("  iso %s\n", s.ISOFields)
				}
				if s.SessionGroup != "" {
					fmt.Printf("  session %s\n", s.SessionGroup)
				}
				if s.NymEpoch != "" {
					fmt.Printf("  epoch %s\n", s.NymEpoch)
				}
				if s.ClientProtocol != "" {
					fmt.Printf("  client %s\n", s.ClientProtocol)
				}
				if s.SocksUser {
					fmt.Println("  socks-user")
				}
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
		started := time.Now()
		version, err := ctrl.GetVersion()
		rtt := time.Since(started).Milliseconds()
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
		fmt.Printf("control_rtt_ms %d\n", rtt)
		fmt.Printf("auth %s\n", empty(ctrl.AuthMethod()))
		fmt.Printf("bootstrap %d %s %s\n", progress, tag, summary)
		fmt.Printf("read %d written %d uptime %ds dormant %t\n", read, written, uptime, dormant)
		return nil
	},
}

func printReport(rep analyze.Report) {
	fmt.Printf("level %s  score %d  circuits %d  streams %d  guards %d  bootstrap %d\n",
		rep.Level, rep.Score, rep.Circuits, rep.Streams, rep.Guards, rep.Bootstrap)
	if rep.VersionStatus != "" {
		fmt.Printf("version_status %s\n", rep.VersionStatus)
	}
	if rep.NetworkLiveness != "" {
		fmt.Printf("network_liveness %s\n", rep.NetworkLiveness)
	}
	if rep.Consensus != nil {
		fmt.Printf("consensus valid_after=%s fresh_until=%s valid_until=%s\n",
			empty(rep.Consensus.ValidAfter), empty(rep.Consensus.FreshUntil), empty(rep.Consensus.ValidUntil))
	}
	if rep.CircuitMix != nil {
		fmt.Printf("circuit_mix %s\n", mixLine(*rep.CircuitMix))
	}
	if rep.StreamMix != nil {
		fmt.Printf("stream_mix %s\n", mixLine(*rep.StreamMix))
	}
	for _, r := range rep.Reasons {
		remote := ""
		if r.RemoteReason != "" {
			remote = " remote=" + r.RemoteReason
		}
		fmt.Printf("reason %s purpose=%s %s%s %d\n", r.Kind, empty(r.Purpose), r.Reason, remote, r.Count)
	}
	for _, e := range rep.Exits {
		fmt.Printf("exit %s %s consensus=%s circuits=%d\n", e.Fingerprint, empty(e.Nickname), empty(e.Consensus), e.Circuits)
	}
	for _, set := range rep.Conflux {
		fmt.Printf("conflux %s %s\n", set.ID, strings.Join(set.Circuits, ","))
	}
	if rep.Services != nil {
		sv := rep.Services
		fmt.Printf("services use_bridges=%t bridges=%d transports=%d digests=%d or_connected=%d or_other=%d hs_dirs=%d\n",
			sv.UseBridges, sv.Bridges, sv.Transports, sv.BridgeDigests, sv.ORConnected, sv.OROther, sv.HiddenServiceDirs)
		for _, addr := range sv.OnionCurrent {
			fmt.Printf("  onion %s\n", addr)
		}
		for _, addr := range sv.OnionDetached {
			fmt.Printf("  onion-detached %s\n", addr)
		}
	}
	if len(rep.Findings) == 0 {
		fmt.Println("no findings")
		return
	}
	for _, f := range rep.Findings {
		fmt.Printf("%-6s %-22s %s\n", f.Severity, f.ID, f.Subject)
		fmt.Printf("  %s\n", f.Detail)
	}
}

func circuitExtra(c tor.CircuitInfo) string {
	var b strings.Builder
	if c.Reason != "" {
		b.WriteString(" reason=" + c.Reason)
	}
	if c.RemoteReason != "" {
		b.WriteString(" remote=" + c.RemoteReason)
	}
	if c.ConfluxID != "" {
		b.WriteString(" conflux=" + c.ConfluxID)
	}
	return b.String()
}

func streamExtra(s tor.StreamInfo) string {
	var b strings.Builder
	if s.Reason != "" {
		b.WriteString(" reason=" + s.Reason)
	}
	if s.RemoteReason != "" {
		b.WriteString(" remote=" + s.RemoteReason)
	}
	return b.String()
}

func mixLine(m analyze.PurposeMix) string {
	return fmt.Sprintf("user=%d dns=%d directory=%d onion_client=%d onion_service=%d other=%d",
		m.User, m.DNS, m.Directory, m.OnionClient, m.OnionService, m.Other)
}

func empty(s string) string {
	if s == "" {
		return "-"
	}
	return s
}
