package config

import (
	"fmt"
	"strings"

	"github.com/spf13/viper"
)

// ResolveConfig loads and returns the configuration with special handling for viper values
func ResolveConfig() (*Config, error) {
	// Handle comma-separated API keys from CLI
	if viper.IsSet("auth.api_keys") {
		keysStr := viper.GetString("auth.api_keys")
		if strings.Contains(keysStr, ",") {
			keys := strings.Split(keysStr, ",")
			trimmedKeys := make([]string, 0, len(keys))
			
			for _, key := range keys {
				trimmed := strings.TrimSpace(key)
				if trimmed != "" {
					trimmedKeys = append(trimmedKeys, trimmed)
				}
			}
			
			if len(trimmedKeys) > 0 {
				viper.Set("auth.api_keys", trimmedKeys)
			}
		}
	}

	// Load the configuration
	var cfg Config
	if err := viper.Unmarshal(&cfg); err != nil {
		return nil, fmt.Errorf("failed to unmarshal config: %w", err)
	}

	// Validate the configuration
	if err := cfg.Validate(); err != nil {
		return nil, fmt.Errorf("invalid config: %w", err)
	}

	return &cfg, nil
}