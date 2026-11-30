package server

import (
	"context"
	"fmt"
	"net/http"
	"os"
	"os/signal"
	"path/filepath"
	"strings"
	"time"

	"github.com/gin-gonic/gin"

	"github.com/afterdarksys/torlook/internal/api"
	"github.com/afterdarksys/torlook/internal/auth"
	"github.com/afterdarksys/torlook/internal/config"
	"github.com/afterdarksys/torlook/internal/tor"
)

// Threats: the HTTP listener rejects a missing, empty, or unknown API key.
// Comparison is auth.Match. A query-string key is ignored. The only
// unauthenticated routes are GET /health, GET /, and GET /static/*.
// This middleware does not authenticate the Tor control port.

type Server struct {
	httpAddr string
	tor      tor.Options
	apiKeys  []string
	webDir   string
	router   *gin.Engine
	server   *http.Server
}

func New(cfg *config.Config) *Server {
	gin.SetMode(gin.ReleaseMode)
	router := gin.New()
	router.Use(gin.Recovery())

	timeout := time.Duration(cfg.Tor.ConnectTimeout) * time.Second
	s := &Server{
		httpAddr: fmt.Sprintf("%s:%d", cfg.Server.Host, cfg.Server.Port),
		tor: tor.Options{
			Host:        cfg.Tor.ControlHost,
			Port:        cfg.Tor.ControlPort,
			Password:    cfg.Tor.Password,
			CookieFile:  cfg.Tor.CookiePath(),
			DialTimeout: timeout,
		},
		apiKeys: cfg.Auth.APIKeys,
		webDir:  webDir(),
		router:  router,
	}
	s.router.Use(s.authMiddleware())
	s.setupRoutes()
	return s
}

func (s *Server) authMiddleware() gin.HandlerFunc {
	return func(c *gin.Context) {
		if c.Request.Method == http.MethodGet && publicPath(c.Request.URL.Path) {
			c.Next()
			return
		}
		if !auth.Match(c.GetHeader("X-API-Key"), s.apiKeys) {
			c.JSON(http.StatusUnauthorized, api.ErrorResponse{Error: "unauthorized"})
			c.Abort()
			return
		}
		c.Next()
	}
}

func publicPath(path string) bool {
	return path == "/health" || path == "/" || path == "/static" || strings.HasPrefix(path, "/static/")
}

func (s *Server) setupRoutes() {
	s.router.GET("/health", s.healthCheck)
	s.router.StaticFile("/", filepath.Join(s.webDir, "index.html"))
	s.router.Static("/static", filepath.Join(s.webDir, "static"))

	v1 := s.router.Group("/api/v1")
	v1.GET("/circuits", s.getCircuits)
	v1.GET("/streams", s.getStreams)
	v1.GET("/guards", s.getGuards)
	v1.GET("/status", s.getStatus)
	v1.GET("/version", s.getVersion)
	v1.GET("/analyze", s.analyze)
	v1.GET("/findings", s.analyze)
	v1.GET("/search", s.search)
	v1.GET("/bootstrap", s.bootstrap)
	v1.GET("/listeners", s.listeners)
	v1.GET("/orconns", s.orconns)
	v1.GET("/traffic", s.traffic)
	v1.GET("/mappings", s.mappings)
	v1.GET("/config", s.getConfig)
	v1.GET("/info", s.getInfo)
	v1.GET("/events", s.events)
	v1.GET("/capabilities", s.capabilities)
	v1.POST("/reload", s.reload)
	v1.POST("/rotate", s.rotate)
	v1.POST("/signal", s.signal)
	v1.POST("/circuits/:id/close", s.closeCircuit)
}

func (s *Server) Start() error {
	s.server = &http.Server{
		Addr:              s.httpAddr,
		Handler:           s.router,
		ReadHeaderTimeout: 5 * time.Second,
		ReadTimeout:       10 * time.Second,
		WriteTimeout:      70 * time.Second,
		IdleTimeout:       60 * time.Second,
	}
	go func() {
		ctrl := tor.New(s.tor)
		if err := ctrl.Connect(); err != nil {
			fmt.Printf("tor control: %v\n", err)
		} else {
			fmt.Printf("tor control: %s via %s\n", netAddr(s.tor), ctrl.AuthMethod())
			ctrl.Close()
		}
		if err := s.server.ListenAndServe(); err != nil && err != http.ErrServerClosed {
			fmt.Printf("http: %v\n", err)
		}
	}()
	return nil
}

func (s *Server) Shutdown(ctx context.Context) error {
	if s.server == nil {
		return nil
	}
	return s.server.Shutdown(ctx)
}

func (s *Server) WaitForShutdown() {
	quit := make(chan os.Signal, 1)
	signal.Notify(quit, os.Interrupt)
	<-quit
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	if err := s.Shutdown(ctx); err != nil {
		fmt.Printf("shutdown: %v\n", err)
	}
}

func netAddr(opts tor.Options) string {
	host := opts.Host
	if host == "" {
		host = "127.0.0.1"
	}
	return fmt.Sprintf("%s:%d", host, opts.Port)
}

func webDir() string {
	if st, err := os.Stat("web/index.html"); err == nil && !st.IsDir() {
		return "web"
	}
	exe, err := os.Executable()
	if err == nil {
		dir := filepath.Join(filepath.Dir(exe), "web")
		if st, err := os.Stat(filepath.Join(dir, "index.html")); err == nil && !st.IsDir() {
			return dir
		}
	}
	return "web"
}
