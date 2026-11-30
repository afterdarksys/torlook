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
	Short: "Serve the local HTTP console",
	Run:   startServer,
}

func init() {
	rootCmd.AddCommand(serverCmd)
	serverCmd.Flags().String("host", "127.0.0.1", "address to listen on")
	serverCmd.Flags().Int("port", 8080, "port to listen on")
	serverCmd.Flags().String("api-key", "", "API key, or a comma-separated list")
}

func startServer(cmd *cobra.Command, args []string) {
	if cmd.Flags().Changed("host") {
		v, _ := cmd.Flags().GetString("host")
		viper.Set("server.host", v)
	}
	if cmd.Flags().Changed("port") {
		v, _ := cmd.Flags().GetInt("port")
		viper.Set("server.port", v)
	}
	if cmd.Flags().Changed("api-key") {
		v, _ := cmd.Flags().GetString("api-key")
		viper.Set("auth.api_keys", v)
	}

	cfg, err := config.ResolveConfig()
	if err != nil {
		fmt.Fprintf(os.Stderr, "%v\n", err)
		os.Exit(1)
	}
	if err := cfg.ValidateForServer(); err != nil {
		fmt.Fprintf(os.Stderr, "%v\n", err)
		os.Exit(1)
	}

	fmt.Printf("listening on http://%s:%d\n", cfg.Server.Host, cfg.Server.Port)
	srv := server.New(cfg)
	if err := srv.Start(); err != nil {
		fmt.Fprintf(os.Stderr, "%v\n", err)
		os.Exit(1)
	}
	srv.WaitForShutdown()
}
