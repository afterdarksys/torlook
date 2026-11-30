package cmd

import (
	"time"

	"github.com/afterdarksys/torlook/internal/config"
	"github.com/afterdarksys/torlook/internal/tor"
)

func connect() (*tor.Controller, error) {
	cfg, err := config.ResolveConfig()
	if err != nil {
		return nil, err
	}
	ctrl := tor.New(tor.Options{
		Host:        cfg.Tor.ControlHost,
		Port:        cfg.Tor.ControlPort,
		Password:    cfg.Tor.Password,
		CookieFile:  cfg.Tor.CookiePath(),
		DialTimeout: time.Duration(cfg.Tor.ConnectTimeout) * time.Second,
	})
	if err := ctrl.Connect(); err != nil {
		return nil, err
	}
	return ctrl, nil
}
