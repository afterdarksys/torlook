package cmd

import (
	"encoding/json"
	"fmt"
	"os"

	"github.com/spf13/cobra"
	"github.com/afterdarksys/torlook/internal/config"
	"github.com/afterdarksys/torlook/internal/tor"
)

var analyzeCmd = &cobra.Command{
	Use:   "analyze",
	Short: "Analyze Tor configuration for security issues",
	Long: `Analyze the running Tor instance for potential security vulnerabilities,
configuration issues, and suspicious patterns.`,
}

var circuitsCmd = &cobra.Command{
	Use:   "circuits",
	Short: "Analyze active Tor circuits",
	Run:   analyzeCircuits,
}

var guardsCmd = &cobra.Command{
	Use:   "guards",
	Short: "Analyze guard nodes",
	Run:   analyzeGuards,
}

var statusCmd = &cobra.Command{
	Use:   "status",
	Short: "Check Tor status",
	Run:   checkStatus,
}

func init() {
	rootCmd.AddCommand(analyzeCmd)

	analyzeCmd.AddCommand(circuitsCmd)
	analyzeCmd.AddCommand(guardsCmd)
	analyzeCmd.AddCommand(statusCmd)

	circuitsCmd.Flags().BoolP("verbose", "v", false, "Verbose output")
	guardsCmd.Flags().BoolP("verbose", "v", false, "Verbose output")
}

func analyzeCircuits(cmd *cobra.Command, args []string) {
	cfg, err := config.ResolveConfig()
	if err != nil {
		fmt.Fprintf(os.Stderr, "Error loading config: %v\n", err)
		os.Exit(1)
	}

	ctrl := tor.New(cfg.Tor.ControlHost, cfg.Tor.ControlPort, cfg.Tor.Password)
	if err := ctrl.Connect(); err != nil {
		fmt.Fprintf(os.Stderr, "Failed to connect to Tor: %v\n", err)
		os.Exit(1)
	}
	defer ctrl.Close()

	circuits, err := ctrl.GetCircuits()
	if err != nil {
		fmt.Fprintf(os.Stderr, "Failed to get circuits: %v\n", err)
		os.Exit(1)
	}

	verbose, _ := cmd.Flags().GetBool("verbose")

	if len(circuits) == 0 {
		fmt.Println("No active circuits found")
		return
	}

	fmt.Printf("Found %d active circuit(s)\n\n", len(circuits))

	for i, circuit := range circuits {
		fmt.Printf("Circuit %d:\n", i+1)
		fmt.Printf("  ID:       %s\n", circuit.ID)
		fmt.Printf("  Status:   %s\n", circuit.Status)
		fmt.Printf("  Hops:     %d\n", len(circuit.Path))

		if verbose {
			fmt.Printf("  Path:\n")
			for j, node := range circuit.Path {
				fmt.Printf("    [%d] %s\n", j+1, node)
			}
		}

		// Security analysis
		if len(circuit.Path) < 3 {
			fmt.Printf("  ⚠️  WARNING: Circuit has less than 3 hops (current: %d)\n", len(circuit.Path))
		}

		fmt.Println()
	}
}

func analyzeGuards(cmd *cobra.Command, args []string) {
	cfg, err := config.ResolveConfig()
	if err != nil {
		fmt.Fprintf(os.Stderr, "Error loading config: %v\n", err)
		os.Exit(1)
	}

	ctrl := tor.New(cfg.Tor.ControlHost, cfg.Tor.ControlPort, cfg.Tor.Password)
	if err := ctrl.Connect(); err != nil {
		fmt.Fprintf(os.Stderr, "Failed to connect to Tor: %v\n", err)
		os.Exit(1)
	}
	defer ctrl.Close()

	guards, err := ctrl.GetGuards()
	if err != nil {
		fmt.Fprintf(os.Stderr, "Failed to get guards: %v\n", err)
		os.Exit(1)
	}

	verbose, _ := cmd.Flags().GetBool("verbose")

	if len(guards) == 0 {
		fmt.Println("No guard nodes found")
		return
	}

	fmt.Printf("Found %d guard node(s)\n\n", len(guards))

	for i, guard := range guards {
		fmt.Printf("Guard %d:\n", i+1)
		fmt.Printf("  Fingerprint: %s\n", guard.Fingerprint)
		fmt.Printf("  Nickname:    %s\n", guard.Nickname)

		if verbose && len(guard.Status) > 0 {
			fmt.Printf("  Status:\n")
			for _, status := range guard.Status {
				fmt.Printf("    - %s\n", status)
			}
		}

		// Security analysis
		for _, status := range guard.Status {
			if status == "Retired" || status == "Unmaintained" {
				fmt.Printf("  ⚠️  WARNING: Guard is %s\n", status)
			}
		}

		fmt.Println()
	}

	// Summary analysis
	fmt.Println("Guard Analysis Summary:")
	fmt.Printf("  Total guards: %d\n", len(guards))
}

func checkStatus(cmd *cobra.Command, args []string) {
	cfg, err := config.ResolveConfig()
	if err != nil {
		fmt.Fprintf(os.Stderr, "Error loading config: %v\n", err)
		os.Exit(1)
	}

	ctrl := tor.New(cfg.Tor.ControlHost, cfg.Tor.ControlPort, cfg.Tor.Password)
	if err := ctrl.Connect(); err != nil {
		fmt.Fprintf(os.Stderr, "Failed to connect to Tor: %v\n", err)
		os.Exit(1)
	}
	defer ctrl.Close()

	status, err := ctrl.GetStatus()
	if err != nil {
		fmt.Fprintf(os.Stderr, "Failed to get status: %v\n", err)
		os.Exit(1)
	}

	version, _ := ctrl.GetVersion()

	fmt.Println("Tor Status:")
	fmt.Printf("  Version: %s\n", version)
	fmt.Println()

	// Pretty print status
	statusJSON, _ := json.MarshalIndent(status, "  ", "  ")
	fmt.Println("  Status Details:")
	fmt.Println(string(statusJSON))
}