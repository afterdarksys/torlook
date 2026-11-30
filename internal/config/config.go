package config

import (
	"fmt"
	"os"
	"path/filepath"
	"strings"

	"github.com/spf13/viper"
	"gopkg.in/yaml.v3"
)

type Config struct {
	Server   ServerConfig   `mapstructure:"server" yaml:"server"`
	Tor      TorConfig      `mapstructure:"tor" yaml:"tor"`
	Auth     AuthConfig     `mapstructure:"auth" yaml:"auth"`
	Database DatabaseConfig `mapstructure:"database" yaml:"database"`
}

type ServerConfig struct {
	Host string `mapstructure:"host" yaml:"host"`
	Port int    `mapstructure:"port" yaml:"port"`
}

type TorConfig struct {
	ControlHost    string `mapstructure:"control_host" yaml:"control_host"`
	ControlPort    int    `mapstructure:"control_port" yaml:"control_port"`
	Password       string `mapstructure:"password" yaml:"password"`
	CookieFile     string `mapstructure:"cookie_file" yaml:"cookie_file"`
	SocksPort      int    `mapstructure:"socks_port" yaml:"socks_port"`
	DataDirectory  string `mapstructure:"data_directory" yaml:"data_directory"`
	ConnectTimeout int    `mapstructure:"connect_timeout" yaml:"connect_timeout"`
}

type AuthConfig struct {
	APIKeys []string `mapstructure:"api_keys" yaml:"api_keys"`
}

type DatabaseConfig struct {
	Path string `mapstructure:"path" yaml:"path"`
}

// Load loads configuration from file and environment variables
func Load(configFile string) (*Config, error) {
	// Set defaults
	viper.SetDefault("server.host", "127.0.0.1")
	viper.SetDefault("server.port", 8080)
	viper.SetDefault("tor.control_host", "127.0.0.1")
	viper.SetDefault("tor.control_port", 9051)
	viper.SetDefault("tor.socks_port", 9050)
	viper.SetDefault("tor.connect_timeout", 30)
	viper.SetDefault("database.path", "./torlook.db")

	// Bind environment variables
	viper.AutomaticEnv()
	viper.SetEnvPrefix("TORLOOK")

	// If config file is specified, load it
	if configFile != "" {
		viper.SetConfigFile(configFile)
		if err := viper.ReadInConfig(); err != nil {
			return nil, fmt.Errorf("failed to read config file: %w", err)
		}
	} else {
		// Try to find config file in default locations
		home, err := os.UserHomeDir()
		if err != nil {
			return nil, fmt.Errorf("failed to get home directory: %w", err)
		}

		// Search for config file in standard locations
		configPaths := []string{
			"./torlook.yaml",
			"./config/torlook.yaml",
			filepath.Join(home, ".torlook.yaml"),
			filepath.Join(home, ".config", "torlook", "config.yaml"),
			"/etc/torlook.yaml",
		}

		for _, configPath := range configPaths {
			viper.SetConfigFile(configPath)
			if err := viper.ReadInConfig(); err == nil {
				break
			}
		}
	}

	var config Config
	if err := viper.Unmarshal(&config); err != nil {
		return nil, fmt.Errorf("failed to unmarshal config: %w", err)
	}

	if err := config.Validate(); err != nil {
		return nil, fmt.Errorf("invalid config: %w", err)
	}

	return &config, nil
}

// CookiePath is the control-auth cookie to use when no password is set.
// A configured cookie file is returned as given. Otherwise, when
// DataDirectory is set, the path is DataDirectory/control_auth_cookie.
// Nothing else on disk is searched.
func (t TorConfig) CookiePath() string {
	if t.Password != "" {
		return ""
	}
	if t.CookieFile != "" {
		return t.CookieFile
	}
	if t.DataDirectory != "" {
		return filepath.Join(t.DataDirectory, "control_auth_cookie")
	}
	return ""
}

// Validate checks ports and rejects a password or path that contains a newline.
// It does not require an API key. The server calls ValidateForServer.
func (c *Config) Validate() error {
	if c.Tor.ControlPort <= 0 || c.Tor.ControlPort > 65535 {
		return fmt.Errorf("invalid tor control port: %d", c.Tor.ControlPort)
	}
	if c.Server.Port <= 0 || c.Server.Port > 65535 {
		return fmt.Errorf("invalid server port: %d", c.Server.Port)
	}
	if strings.ContainsAny(c.Tor.Password, "\r\n") {
		return fmt.Errorf("tor control password contains a newline")
	}
	if strings.ContainsAny(c.Tor.CookieFile, "\r\n") || strings.ContainsAny(c.Tor.DataDirectory, "\r\n") {
		return fmt.Errorf("tor path contains a newline")
	}
	return nil
}

// ValidateForServer requires at least one non-empty API key.
func (c *Config) ValidateForServer() error {
	if err := c.Validate(); err != nil {
		return err
	}
	for _, key := range c.Auth.APIKeys {
		if strings.TrimSpace(key) != "" {
			return nil
		}
	}
	return fmt.Errorf("at least one API key is required")
}

// Save saves the configuration to a YAML file
func (c *Config) Save(configFile string) error {
	data, err := yaml.Marshal(c)
	if err != nil {
		return fmt.Errorf("failed to marshal config: %w", err)
	}

	if err := os.WriteFile(configFile, data, 0600); err != nil {
		return fmt.Errorf("failed to write config file: %w", err)
	}

	return nil
}
