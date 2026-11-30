package config

import "testing"

func TestCookiePath(t *testing.T) {
	if got := (TorConfig{Password: "secret", CookieFile: "/tmp/cookie"}).CookiePath(); got != "" {
		t.Fatalf("password hides cookie: %q", got)
	}
	if got := (TorConfig{CookieFile: "/tmp/cookie"}).CookiePath(); got != "/tmp/cookie" {
		t.Fatalf("cookie file: %q", got)
	}
	if got := (TorConfig{DataDirectory: "/var/lib/tor"}).CookiePath(); got != "/var/lib/tor/control_auth_cookie" {
		t.Fatalf("data directory: %q", got)
	}
	if got := (TorConfig{}).CookiePath(); got != "" {
		t.Fatalf("empty: %q", got)
	}
}

func TestValidateDoesNotRequireAPIKey(t *testing.T) {
	cfg := &Config{
		Server: ServerConfig{Host: "127.0.0.1", Port: 8080},
		Tor:    TorConfig{ControlPort: 9051},
	}
	if err := cfg.Validate(); err != nil {
		t.Fatal(err)
	}
	if err := cfg.ValidateForServer(); err == nil {
		t.Fatal("server accepted no API key")
	}
	cfg.Auth.APIKeys = []string{"  ", ""}
	if err := cfg.ValidateForServer(); err == nil {
		t.Fatal("server accepted blank API keys")
	}
	cfg.Auth.APIKeys = []string{"k"}
	if err := cfg.ValidateForServer(); err != nil {
		t.Fatal(err)
	}
}

func TestValidateRejectsNewlines(t *testing.T) {
	cfg := &Config{
		Server: ServerConfig{Port: 8080},
		Tor:    TorConfig{ControlPort: 9051, Password: "a\nb"},
	}
	if err := cfg.Validate(); err == nil {
		t.Fatal("newline password accepted")
	}
	cfg.Tor.Password = ""
	cfg.Tor.CookieFile = "/tmp/a\r"
	if err := cfg.Validate(); err == nil {
		t.Fatal("newline cookie path accepted")
	}
}
