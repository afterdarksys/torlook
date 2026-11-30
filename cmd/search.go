package cmd

import (
	"fmt"

	"github.com/spf13/cobra"
)

func init() {
	rootCmd.AddCommand(searchCmd)
}

var searchCmd = &cobra.Command{
	Use:   "search <nickname-or-fingerprint>",
	Short: "Look up one relay in the local consensus cache",
	Args:  cobra.ExactArgs(1),
	RunE: func(cmd *cobra.Command, args []string) error {
		ctrl, err := connect()
		if err != nil {
			return err
		}
		defer ctrl.Close()
		relay, err := ctrl.SearchRelay(args[0])
		if err != nil {
			return err
		}
		fmt.Printf("nickname %s\n", relay.Nickname)
		fmt.Printf("fingerprint %s\n", relay.Fingerprint)
		fmt.Printf("address %s:%d\n", relay.Address, relay.ORPort)
		fmt.Printf("dirport %d\n", relay.DirPort)
		fmt.Printf("flags %s\n", join(relay.Flags))
		fmt.Printf("published %s\n", relay.Published)
		fmt.Printf("bandwidth %s\n", relay.Bandwidth)
		if relay.Raw != "" {
			fmt.Println(relay.Raw)
		}
		return nil
	},
}

func join(parts []string) string {
	if len(parts) == 0 {
		return "-"
	}
	out := parts[0]
	for _, p := range parts[1:] {
		out += " " + p
	}
	return out
}
