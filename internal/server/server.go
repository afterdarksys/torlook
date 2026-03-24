package server

import (
	"context"
	"fmt"
	"net/http"
	"os"
	"os/signal"
	"time"

	"github.com/gin-gonic/gin"
	"github.com/afterdarksys/torlook/internal/api"
	"github.com/afterdarksys/torlook/internal/config"
	"github.com/afterdarksys/torlook/internal/tor"
)

type Server struct {
	httpAddr string
	torHost  string
	torPort  int
	torPass  string
	apiKeys  []string
	router   *gin.Engine
	server   *http.Server
	torCtrl  *tor.Controller
}

func New(cfg *config.Config) *Server {
	gin.SetMode(gin.ReleaseMode)
	router := gin.New()
	router.Use(gin.Recovery())

	s := &Server{
		httpAddr: fmt.Sprintf("%s:%d", cfg.Server.Host, cfg.Server.Port),
		torHost:  cfg.Tor.ControlHost,
		torPort:  cfg.Tor.ControlPort,
		torPass:  cfg.Tor.Password,
		apiKeys:  cfg.Auth.APIKeys,
		router:   router,
		torCtrl:  tor.New(cfg.Tor.ControlHost, cfg.Tor.ControlPort, cfg.Tor.Password),
	}

	s.setupMiddleware()
	s.setupRoutes()

	return s
}

// setupMiddleware configures the middleware for the server
func (s *Server) setupMiddleware() {
	// API key authentication middleware
	s.router.Use(s.authMiddleware())
	
	// CORS middleware (for browser interface)
	s.router.Use(s.corsMiddleware())
}

// authMiddleware validates API keys
func (s *Server) authMiddleware() gin.HandlerFunc {
	return func(c *gin.Context) {
		// Allow OPTIONS for preflight requests
		if c.Request.Method == "OPTIONS" {
			c.AbortWithStatus(http.StatusNoContent)
			return
		}

		// Check for API key in header
		apiKey := c.GetHeader("X-API-Key")
		if apiKey == "" {
			// Check for API key in query parameter
			apiKey = c.Query("api_key")
		}

		if apiKey == "" {
			c.JSON(http.StatusUnauthorized, api.ErrorResponse{
				Success: false,
				Error:   "API key required",
				Code:    "AUTH_REQUIRED",
			})
			c.Abort()
			return
		}

		// Validate API key
		valid := false
		for _, validKey := range s.apiKeys {
			if apiKey == validKey {
				valid = true
				break
			}
		}

		if !valid {
			c.JSON(http.StatusUnauthorized, api.ErrorResponse{
				Success: false,
				Error:   "Invalid API key",
				Code:    "AUTH_INVALID",
			})
			c.Abort()
			return
		}

		c.Next()
	}
}

// corsMiddleware handles CORS for web interface
func (s *Server) corsMiddleware() gin.HandlerFunc {
	return func(c *gin.Context) {
		origin := c.Request.Header.Get("Origin")
		
		// Allow all origins in development, restrict in production
		c.Header("Access-Control-Allow-Origin", "*")
		c.Header("Access-Control-Allow-Methods", "GET, POST, PUT, DELETE, OPTIONS")
		c.Header("Access-Control-Allow-Headers", "Content-Type, Authorization, X-API-Key")
		c.Header("Access-Control-Max-Age", "86400")

		if origin != "" {
			c.Set("origin", origin)
		}

		c.Next()
	}
}

// setupRoutes configures API routes
func (s *Server) setupRoutes() {
	v1 := s.router.Group("/api/v1")
	{
		// Health check (no auth required for health check)
		s.router.GET("/health", s.healthCheck)
		
		// Tor endpoints
		v1.GET("/circuits", s.getCircuits)
		v1.GET("/streams", s.getStreams)
		v1.GET("/guards", s.getGuards)
		v1.GET("/status", s.getStatus)
		v1.GET("/version", s.getVersion)
		
		// Analysis endpoints
		v1.GET("/analyze", s.analyze)
		
		// Management endpoints
		v1.POST("/reload", s.reloadConfig)
		v1.POST("/rotate", s.rotateIdentity)
		v1.POST("/circuits/:id/close", s.closeCircuit)
	}

	// Root endpoint that serves a simple web UI
	s.router.StaticFile("/", "./web/index.html")
	s.router.Static("/static", "./web/static")
}

// Start starts the HTTP server
func (s *Server) Start() error {
	// Create server
	s.server = &http.Server{
		Addr:    s.httpAddr,
		Handler: s.router,
	}

	// Start server in goroutine
	go func() {
		// Test Tor connection on startup
		if err := s.testTorConnection(); err != nil {
			fmt.Printf("Warning: Could not connect to Tor: %v\n", err)
		} else {
			fmt.Println("Successfully connected to Tor")
		}

		fmt.Printf("Starting TorLook API server on %s\n", s.httpAddr)
		if err := s.server.ListenAndServe(); err != nil && err != http.ErrServerClosed {
			fmt.Printf("Error starting server: %v\n", err)
		}
	}()

	return nil
}

// Shutdown gracefully shuts down the server
func (s *Server) Shutdown(ctx context.Context) error {
	fmt.Println("Shutting down server...")
	
	// Close Tor connection
	if s.torCtrl != nil {
		s.torCtrl.Close()
	}

	// Shutdown HTTP server
	return s.server.Shutdown(ctx)
}

// WaitForShutdown waits for interrupt signal
func (s *Server) WaitForShutdown() {
	quit := make(chan os.Signal, 1)
	signal.Notify(quit, os.Interrupt)
	<-quit

	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()

	if err := s.Shutdown(ctx); err != nil {
		fmt.Printf("Error during shutdown: %v\n", err)
	}

	fmt.Println("Server shutdown complete")
}

// testTorConnection tests connection to Tor
func (s *Server) testTorConnection() error {
	if err := s.torCtrl.Connect(); err != nil {
		return err
	}
	defer s.torCtrl.Close()
	
	_, err := s.torCtrl.GetVersion()
	return err
}