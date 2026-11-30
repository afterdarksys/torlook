package cmd

import (
	"fmt"
	"os"
	"path/filepath"
	"strings"

	"github.com/spf13/cobra"
	"github.com/spf13/viper"
)

var cfgFile string

var rootCmd = &cobra.Command{
	Use:   "torlook",
	Short: "Inspect a local Tor control port",
	Long: `torlook reads a Tor control port on this machine.

It shows circuits, streams, guards, bootstrap state, listeners, and
configuration that is unsafe for a local Tor. Search looks up one relay
in the consensus cache Tor already has. Debug reads allowlisted control
commands. It does not download a consensus or contact the Tor network itself.`,
	Version: "0.2.0",
}

func Execute() {
	if err := rootCmd.Execute(); err != nil {
		fmt.Fprintf(os.Stderr, "Error: %v\n", err)
		os.Exit(1)
	}
}

func init() {
	cobra.OnInitialize(initConfig)
	rootCmd.PersistentFlags().StringVar(&cfgFile, "config", "", "config file")
}

func initConfig() {
	viper.SetDefault("server.host", "127.0.0.1")
	viper.SetDefault("server.port", 8080)
	viper.SetDefault("tor.control_host", "127.0.0.1")
	viper.SetDefault("tor.control_port", 9051)
	viper.SetDefault("tor.socks_port", 9050)
	viper.SetDefault("tor.connect_timeout", 10)

	viper.SetEnvPrefix("TORLOOK")
	viper.SetEnvKeyReplacer(strings.NewReplacer(".", "_"))
	viper.AutomaticEnv()
	for _, key := range []string{
		"server.host", "server.port",
		"tor.control_host", "tor.control_port", "tor.password",
		"tor.cookie_file", "tor.data_directory", "tor.connect_timeout",
		"auth.api_keys",
	} {
		_ = viper.BindEnv(key)
	}

	if cfgFile != "" {
		viper.SetConfigFile(cfgFile)
		if err := viper.ReadInConfig(); err != nil {
			fmt.Fprintf(os.Stderr, "config: %v\n", err)
			os.Exit(1)
		}
		return
	}

	home, err := os.UserHomeDir()
	if err != nil {
		return
	}
	candidates := []string{
		"torlook.yaml",
		filepath.Join("config", "torlook.yaml"),
		filepath.Join(home, ".torlook.yaml"),
		filepath.Join(home, ".config", "torlook", "config.yaml"),
		"/etc/torlook.yaml",
	}
	for _, path := range candidates {
		st, err := os.Stat(path)
		if err != nil || st.IsDir() {
			continue
		}
		viper.SetConfigFile(path)
		if err := viper.ReadInConfig(); err == nil {
			fmt.Fprintf(os.Stderr, "config: %s\n", path)
			return
		}
	}
}
