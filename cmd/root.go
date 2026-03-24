package cmd

import (
	"fmt"
	"os"

	"github.com/spf13/cobra"
	"github.com/spf13/viper"
)

var (
	cfgFile string
	apiKey  string
	host    string
	port    int
)

var rootCmd = &cobra.Command{
	Use:   "torlook",
	Short: "TorLook - Tor ecosystem debugging and security analysis tool",
	Long: `TorLook is a comprehensive CLI and HTTP API tool for debugging, analyzing, 
and finding security problems within the Tor ecosystem.

It provides insights into circuit behavior, guard nodes, timing patterns, 
and potential vulnerabilities.`,
	Version: "0.1.0",
}

func Execute() {
	if err := rootCmd.Execute(); err != nil {
		fmt.Fprintf(os.Stderr, "Error: %v\n", err)
		os.Exit(1)
	}
}

func init() {
	cobra.OnInitialize(initConfig)

	rootCmd.PersistentFlags().StringVar(&cfgFile, "config", "", "config file (default is ~/.torlook.yaml)")
	rootCmd.PersistentFlags().StringVar(&apiKey, "api-key", "", "API key for server operations")
	rootCmd.PersistentFlags().StringVar(&host, "host", "127.0.0.1", "API server host")
	rootCmd.PersistentFlags().IntVar(&port, "port", 8080, "API server port")

	viper.BindPFlag("api_key", rootCmd.PersistentFlags().Lookup("api-key"))
	viper.BindPFlag("host", rootCmd.PersistentFlags().Lookup("host"))
	viper.BindPFlag("port", rootCmd.PersistentFlags().Lookup("port"))
}

func initConfig() {
	if cfgFile != "" {
		viper.SetConfigFile(cfgFile)
	} else {
		home, err := os.UserHomeDir()
		if err != nil {
			fmt.Fprintf(os.Stderr, "Error: %v\n", err)
			os.Exit(1)
		}

		viper.AddConfigPath(home)
		viper.AddConfigPath(".")
		viper.SetConfigName("torlook")
		viper.SetConfigType("yaml")
	}

	viper.AutomaticEnv()
	viper.SetEnvPrefix("TORLOOK")

	if err := viper.ReadInConfig(); err == nil {
		fmt.Println("Using config file:", viper.ConfigFileUsed())
	}
}