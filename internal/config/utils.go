package config

import (
	"fmt"
	"strings"

	"github.com/spf13/viper"
)

// ResolveConfig loads and returns the configuration with special handling for viper values
func ResolveConfig() (*Config, error) {
	// A flag or env var arrives as one string. A YAML list is left alone.
	switch v := viper.Get("auth.api_keys").(type) {
	case string:
		viper.Set("auth.api_keys", splitKeys(v))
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

func splitKeys(s string) []string {
	parts := strings.Split(s, ",")
	out := make([]string, 0, len(parts))
	for _, part := range parts {
		part = strings.TrimSpace(part)
		if part != "" {
			out = append(out, part)
		}
	}
	return out
}
