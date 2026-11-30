package cmd

import (
	"encoding/json"
	"fmt"
	"strings"
	"time"

	"github.com/spf13/cobra"

	"github.com/afterdarksys/torlook/internal/tor"
)

func init() {
	rootCmd.AddCommand(debugCmd)
	debugCmd.AddCommand(eventsCmd, infoCmd, confCmd, bootstrapCmd, listenersCmd, orconnsCmd, mappingsCmd, signalCmd, namesCmd, cbtCmd)
	eventsCmd.Flags().Int("seconds", 5, "how long to listen, from 1 to 60")
	eventsCmd.Flags().String("types", "NOTICE,WARN,ERR", "comma-separated event names, at most 8")
	eventsCmd.Flags().Bool("json", false, "print one JSON object per event")
	cbtCmd.Flags().Int("seconds", 3, "how long to listen, from 1 to 15")
}

var debugCmd = &cobra.Command{
	Use:   "debug",
	Short: "Read the control port",
}

var eventsCmd = &cobra.Command{
	Use:   "events",
	Short: "Print control events until the time limit",
	RunE: func(cmd *cobra.Command, args []string) error {
		seconds, _ := cmd.Flags().GetInt("seconds")
		raw, _ := cmd.Flags().GetString("types")
		ctrl, err := connect()
		if err != nil {
			return err
		}
		defer ctrl.Close()
		lines, err := ctrl.ReadEvents(splitCSV(raw), time.Duration(seconds)*time.Second)
		if err != nil {
			return err
		}
		if len(lines) == 0 {
			fmt.Println("no events")
			return nil
		}
		asJSON, _ := cmd.Flags().GetBool("json")
		for _, line := range lines {
			if asJSON {
				raw, err := json.Marshal(tor.ParseEvent(line))
				if err != nil {
					return err
				}
				fmt.Println(string(raw))
				continue
			}
			fmt.Println(tor.RedactLine(line))
		}
		return nil
	},
}

var infoCmd = &cobra.Command{
	Use:   "info <key>",
	Short: "GETINFO one allowlisted key",
	Args:  cobra.ExactArgs(1),
	RunE: func(cmd *cobra.Command, args []string) error {
		if !tor.InfoAllowed(args[0]) {
			return fmt.Errorf("refusing info key %q", args[0])
		}
		ctrl, err := connect()
		if err != nil {
			return err
		}
		defer ctrl.Close()
		val, err := ctrl.Info(args[0])
		if err != nil {
			return err
		}
		fmt.Println(val)
		return nil
	},
}

var confCmd = &cobra.Command{
	Use:   "conf [key...]",
	Short: "GETCONF allowlisted keys",
	RunE: func(cmd *cobra.Command, args []string) error {
		keys := args
		if len(keys) == 0 {
			keys = tor.StandardConf
		}
		for _, key := range keys {
			if !tor.ConfAllowed(key) {
				return fmt.Errorf("refusing config key %q", key)
			}
		}
		ctrl, err := connect()
		if err != nil {
			return err
		}
		defer ctrl.Close()
		for _, key := range keys {
			val, err := ctrl.Conf(key)
			if err != nil {
				fmt.Printf("%s error: %v\n", key, err)
				continue
			}
			fmt.Printf("%s=%s\n", key, strings.ReplaceAll(val, "\n", "\n  "))
		}
		return nil
	},
}

var bootstrapCmd = &cobra.Command{
	Use:   "bootstrap",
	Short: "Show bootstrap progress",
	RunE: func(cmd *cobra.Command, args []string) error {
		ctrl, err := connect()
		if err != nil {
			return err
		}
		defer ctrl.Close()
		progress, tag, summary, err := ctrl.Bootstrap()
		if err != nil {
			return err
		}
		fmt.Printf("%d %s %s\n", progress, tag, summary)
		return nil
	},
}

var listenersCmd = &cobra.Command{
	Use:   "listeners",
	Short: "Show Tor listeners",
	RunE: func(cmd *cobra.Command, args []string) error {
		ctrl, err := connect()
		if err != nil {
			return err
		}
		defer ctrl.Close()
		groups, err := ctrl.Listeners()
		if err != nil {
			return err
		}
		if len(groups) == 0 {
			fmt.Println("no listeners")
			return nil
		}
		for _, name := range []string{"socks", "control", "dns", "trans", "natd", "or", "dir"} {
			addrs := groups[name]
			if len(addrs) == 0 {
				continue
			}
			fmt.Printf("%s %s\n", name, strings.Join(addrs, " "))
		}
		return nil
	},
}

var orconnsCmd = &cobra.Command{
	Use:   "orconns",
	Short: "Show OR connections",
	RunE: func(cmd *cobra.Command, args []string) error {
		ctrl, err := connect()
		if err != nil {
			return err
		}
		defer ctrl.Close()
		conns, err := ctrl.ORConns()
		if err != nil {
			return err
		}
		if len(conns) == 0 {
			fmt.Println("no or connections")
			return nil
		}
		for _, conn := range conns {
			fmt.Printf("%s %s %s\n", empty(conn.ID), conn.Target, conn.Status)
		}
		return nil
	},
}

var mappingsCmd = &cobra.Command{
	Use:   "mappings",
	Short: "Show address mappings, capped at 200",
	RunE: func(cmd *cobra.Command, args []string) error {
		ctrl, err := connect()
		if err != nil {
			return err
		}
		defer ctrl.Close()
		lines, err := ctrl.Mappings()
		if err != nil {
			return err
		}
		if len(lines) == 0 {
			fmt.Println("no mappings")
			return nil
		}
		for _, line := range lines {
			fmt.Println(line)
		}
		return nil
	},
}

var signalCmd = &cobra.Command{
	Use:   "signal <NEWNYM|RELOAD|CLEARDNSCACHE>",
	Short: "Send one allowlisted signal",
	Args:  cobra.ExactArgs(1),
	RunE: func(cmd *cobra.Command, args []string) error {
		if !tor.SignalAllowed(args[0]) {
			return fmt.Errorf("refusing signal %q", args[0])
		}
		ctrl, err := connect()
		if err != nil {
			return err
		}
		defer ctrl.Close()
		if err := ctrl.Signal(args[0]); err != nil {
			return err
		}
		fmt.Println("ok")
		return nil
	},
}

var namesCmd = &cobra.Command{
	Use:   "names",
	Short: "List info, event, and config names",
	RunE: func(cmd *cobra.Command, args []string) error {
		ctrl, err := connect()
		if err != nil {
			return err
		}
		defer ctrl.Close()
		info, events, config, err := ctrl.Names()
		if err != nil {
			return err
		}
		printNameSection("info", info)
		printNameSection("events", events)
		printNameSection("config", config)
		return nil
	},
}

var cbtCmd = &cobra.Command{
	Use:   "cbt",
	Short: "Listen for one circuit build timeout event",
	RunE: func(cmd *cobra.Command, args []string) error {
		seconds, _ := cmd.Flags().GetInt("seconds")
		ctrl, err := connect()
		if err != nil {
			return err
		}
		defer ctrl.Close()
		bt, ok, err := ctrl.ReadBuildTimeout(time.Duration(seconds) * time.Second)
		if err != nil {
			return err
		}
		if !ok {
			fmt.Println("subscribing does not replay the current value")
			return nil
		}
		fmt.Printf("timeout_ms %d\nclose_ms %d\ncutoff_quantile %s\n", bt.TimeoutMS, bt.CloseMS, empty(bt.Quantile))
		return nil
	},
}

func printNameSection(title string, lines []string) {
	fmt.Println(title)
	if len(lines) == 0 {
		fmt.Println("  (none)")
		return
	}
	for _, line := range lines {
		fmt.Printf("  %s\n", line)
	}
}

func splitCSV(s string) []string {
	var out []string
	for _, part := range strings.Split(s, ",") {
		part = strings.TrimSpace(part)
		if part != "" {
			out = append(out, part)
		}
	}
	return out
}
