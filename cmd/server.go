package cmd

import (
	"fmt"
	"os"

	"github.com/spf13/cobra"
	"github.com/spf13/viper"
	"github.com/afterdarksys/torlook/internal/config"
	"github.com/afterdarksys/torlook/internal/server"
)

var serverCmd = &cobra.Command{
	Use:   "server",
	Short: "Start the TorLook HTTP API server",
	Long: `Start the HTTP API server that provides REST endpoints for
visualizing Tor circuit data, security analysis, and debugging
information. The server serves both API endpoints and a web interface.

Configure Tor connection settings and API authentication through
configuration files or environment variables.`,
	Run: startServer,
}

func init() {
	rootCmd.AddCommand(serverCmd)

	serverCmd.Flags().String("host", "127.0.0.1", "Server host to bind to")
	serverCmd.Flags().Int("port", 8080, "Server port to bind to")
	serverCmd.Flags().String("api-key", "", "API key for authentication (can be a comma-separated list of keys)")

	viper.BindPFlag("server.host", serverCmd.Flags().Lookup("host"))
	viper.BindPFlag("server.port", serverCmd.Flags().Lookup("port"))
	viper.BindPFlag("auth.api_keys", serverCmd.Flags().Lookup("api-key"))
}

func startServer(cmd *cobra.Command, args []string) {
	// Load configuration
	cfg, err := config.ResolveConfig()
	if err != nil {
		fmt.Fprintf(os.Stderr, "Error loading config: %v\n", err)
		os.Exit(1)
	}

	fmt.Printf("Starting TorLook server on http://%s:%d\n", cfg.Server.Host, cfg.Server.Port)
	fmt.Printf("API documentation will be available at http://%s:%d/api\n", cfg.Server.Host, cfg.Server.Port)

	// Create and start server
	srv := server.New(cfg)
	if err := srv.Start(); err != nil {
		fmt.Fprintf(os.Stderr, "Error starting server: %v\n", err)
		os.Exit(1)
	}

	// Wait for interrupt signal
	srv.WaitForShutdown()
}