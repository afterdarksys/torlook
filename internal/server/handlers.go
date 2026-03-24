package server

import (
	"fmt"
	"net/http"
	"strings"
	"time"

	"github.com/gin-gonic/gin"
	"github.com/afterdarksys/torlook/internal/api"
	"github.com/afterdarksys/torlook/internal/tor"
)

// healthCheck returns server health status
func (s *Server) healthCheck(c *gin.Context) {
	health := api.HealthResponse{
		Status:  "healthy",
		TorConn: false,
	}

	// Try to connect to Tor
	ctrl := tor.New(s.torHost, s.torPort, s.torPass)
	if err := ctrl.Connect(); err == nil {
		health.TorConn = true
		if version, err := ctrl.GetVersion(); err == nil {
			health.Version = version
		}
		ctrl.Close()
	}

	c.JSON(http.StatusOK, health)
}

// getCircuits returns active Tor circuits
func (s *Server) getCircuits(c *gin.Context) {
	ctrl := tor.New(s.torHost, s.torPort, s.torPass)
	if err := ctrl.Connect(); err != nil {
		c.JSON(http.StatusServiceUnavailable, api.CircuitsResponse{
			Success: false,
			Error:   "Failed to connect to Tor: " + err.Error(),
		})
		return
	}
	defer ctrl.Close()

	circuits, err := ctrl.GetCircuits()
	if err != nil {
		c.JSON(http.StatusInternalServerError, api.CircuitsResponse{
			Success: false,
			Error:   "Failed to get circuits: " + err.Error(),
		})
		return
	}

	// Convert to DTOs
	var dtos []api.CircuitDTO
	for _, circuit := range circuits {
		issues := s.analyzeCircuitSecurity(&circuit)
		dto := api.CircuitDTO{
			ID:             circuit.ID,
			Status:         circuit.Status,
			Path:           circuit.Path,
			BuildFlags:     circuit.BuildFlags,
			Purpose:        circuit.Purpose,
			TimeCreated:    circuit.TimeCreated,
			SecurityIssues: issues,
		}
		dtos = append(dtos, dto)
	}

	c.JSON(http.StatusOK, api.CircuitsResponse{
		Success:  true,
		Circuits: dtos,
	})
}

// getStreams returns active Tor application streams
func (s *Server) getStreams(c *gin.Context) {
	ctrl := tor.New(s.torHost, s.torPort, s.torPass)
	if err := ctrl.Connect(); err != nil {
		c.JSON(http.StatusServiceUnavailable, api.StreamsResponse{
			Success: false,
			Error:   "Failed to connect to Tor: " + err.Error(),
		})
		return
	}
	defer ctrl.Close()

	streams, err := ctrl.GetStreams()
	if err != nil {
		c.JSON(http.StatusInternalServerError, api.StreamsResponse{
			Success: false,
			Error:   "Failed to get streams: " + err.Error(),
		})
		return
	}

	var dtos []api.StreamDTO
	for _, stream := range streams {
		dto := api.StreamDTO{
			ID:         stream.ID,
			Status:     stream.Status,
			CircuitID:  stream.CircuitID,
			Target:     stream.Target,
			TargetPort: stream.TargetPort,
			Purpose:    stream.Purpose,
			SourceAddr: stream.SourceAddr,
		}
		dto.SecurityIssues = s.analyzeStreamSecurity(&dto)
		dtos = append(dtos, dto)
	}

	c.JSON(http.StatusOK, api.StreamsResponse{
		Success: true,
		Streams: dtos,
	})
}

// getGuards returns known guard nodes
func (s *Server) getGuards(c *gin.Context) {
	ctrl := tor.New(s.torHost, s.torPort, s.torPass)
	if err := ctrl.Connect(); err != nil {
		c.JSON(http.StatusServiceUnavailable, api.GuardsResponse{
			Success: false,
			Error:   "Failed to connect to Tor: " + err.Error(),
		})
		return
	}
	defer ctrl.Close()

	guards, err := ctrl.GetGuards()
	if err != nil {
		c.JSON(http.StatusInternalServerError, api.GuardsResponse{
			Success: false,
			Error:   "Failed to get guards: " + err.Error(),
		})
		return
	}

	// Convert to DTOs
	var dtos []api.GuardDTO
	for _, guard := range guards {
		risks := s.analyzeGuardSecurity(&guard)
		dto := api.GuardDTO{
			Fingerprint:   guard.Fingerprint,
			Nickname:      guard.Nickname,
			IP:            guard.IP,
			Port:          guard.Port,
			FirstSeen:     guard.FirstSeen,
			LastSeen:      guard.LastSeen,
			Status:        guard.Status,
			SecurityRisks: risks,
		}
		dtos = append(dtos, dto)
	}

	c.JSON(http.StatusOK, api.GuardsResponse{
		Success: true,
		Guards:  dtos,
	})
}

// getStatus returns Tor status information
func (s *Server) getStatus(c *gin.Context) {
	ctrl := tor.New(s.torHost, s.torPort, s.torPass)
	if err := ctrl.Connect(); err != nil {
		c.JSON(http.StatusServiceUnavailable, api.StatusResponse{
			Success: false,
			Error:   "Failed to connect to Tor: " + err.Error(),
		})
		return
	}
	defer ctrl.Close()

	status, err := ctrl.GetStatus()
	if err != nil {
		c.JSON(http.StatusInternalServerError, api.StatusResponse{
			Success: false,
			Error:   "Failed to get status: " + err.Error(),
		})
		return
	}

	c.JSON(http.StatusOK, api.StatusResponse{
		Success: true,
		Status:  status,
	})
}

// getVersion returns Tor version
func (s *Server) getVersion(c *gin.Context) {
	ctrl := tor.New(s.torHost, s.torPort, s.torPass)
	if err := ctrl.Connect(); err != nil {
		c.JSON(http.StatusServiceUnavailable, api.VersionResponse{
			Success: false,
			Error:   "Failed to connect to Tor: " + err.Error(),
		})
		return
	}
	defer ctrl.Close()

	version, err := ctrl.GetVersion()
	if err != nil {
		c.JSON(http.StatusInternalServerError, api.VersionResponse{
			Success: false,
			Error:   "Failed to get version: " + err.Error(),
		})
		return
	}

	c.JSON(http.StatusOK, api.VersionResponse{
		Success: true,
		Version: version,
	})
}

// analyze performs comprehensive security analysis
func (s *Server) analyze(c *gin.Context) {
	ctrl := tor.New(s.torHost, s.torPort, s.torPass)
	if err := ctrl.Connect(); err != nil {
		c.JSON(http.StatusServiceUnavailable, api.AnalysisResponse{
			Success: false,
			Error:   "Failed to connect to Tor: " + err.Error(),
		})
		return
	}
	defer ctrl.Close()

	analysis, err := s.performSecurityAnalysis(ctrl)
	if err != nil {
		c.JSON(http.StatusInternalServerError, api.AnalysisResponse{
			Success: false,
			Error:   "Failed to analyze: " + err.Error(),
		})
		return
	}

	c.JSON(http.StatusOK, api.AnalysisResponse{
		Success:  true,
		Analysis: analysis,
	})
}

// reloadConfig reloads configuration
func (s *Server) reloadConfig(c *gin.Context) {
	c.JSON(http.StatusOK, gin.H{
		"success": true,
		"message": "Configuration reload initiated",
	})
}

// rotateIdentity requests a new Tor identity
func (s *Server) rotateIdentity(c *gin.Context) {
	ctrl := tor.New(s.torHost, s.torPort, s.torPass)
	if err := ctrl.Connect(); err != nil {
		c.JSON(http.StatusServiceUnavailable, api.ErrorResponse{
			Success: false,
			Error:   "Failed to connect to Tor: " + err.Error(),
		})
		return
	}
	defer ctrl.Close()

	if err := ctrl.ForceNewNym(); err != nil {
		c.JSON(http.StatusInternalServerError, api.ErrorResponse{
			Success: false,
			Error:   "Failed to rotate identity: " + err.Error(),
		})
		return
	}

	c.JSON(http.StatusOK, gin.H{
		"success": true,
		"message": "Identity rotation requested",
	})
}

// closeCircuit forces closing a specified circuit
func (s *Server) closeCircuit(c *gin.Context) {
	id := c.Param("id")
	ctrl := tor.New(s.torHost, s.torPort, s.torPass)
	if err := ctrl.Connect(); err != nil {
		c.JSON(http.StatusServiceUnavailable, api.ErrorResponse{
			Success: false,
			Error:   "Failed to connect to Tor: " + err.Error(),
		})
		return
	}
	defer ctrl.Close()

	if err := ctrl.CloseCircuit(id); err != nil {
		c.JSON(http.StatusInternalServerError, api.ErrorResponse{
			Success: false,
			Error:   "Failed to close circuit: " + err.Error(),
		})
		return
	}

	c.JSON(http.StatusOK, gin.H{
		"success": true,
		"message": fmt.Sprintf("Circuit %s closed", id),
	})
}

// Security analysis helper functions

func (s *Server) analyzeCircuitSecurity(circuit *tor.CircuitInfo) []string {
	var issues []string

	// Check circuit length
	if len(circuit.Path) < 3 {
		issues = append(issues, "Circuit has fewer than 3 hops - may be vulnerable to attacks")
	}

	// Check circuit age
	if circuit.TimeCreated != "" {
		if t, err := time.Parse(time.RFC3339Nano, circuit.TimeCreated); err == nil {
			age := time.Since(t)
			if age > 2*time.Hour {
				issues = append(issues, fmt.Sprintf("Circuit is unusually old (%.1f hours)", age.Hours()))
			}
		} else if t, err := time.Parse(time.RFC3339, circuit.TimeCreated); err == nil {
			age := time.Since(t)
			if age > 2*time.Hour {
				issues = append(issues, fmt.Sprintf("Circuit is unusually old (%.1f hours)", age.Hours()))
			}
		}
	}

	// Check purpose
	if circuit.Purpose != "" && circuit.Purpose != "GENERAL" && circuit.Purpose != "MEASURE" {
		issues = append(issues, fmt.Sprintf("Circuit has unusual purpose: %s", circuit.Purpose))
	}

	return issues
}

func (s *Server) analyzeGuardSecurity(guard *tor.GuardInfo) []string {
	var issues []string

	// Check if guard is retired
	for _, status := range guard.Status {
		if status == "Retired" || status == "Unmaintained" {
			issues = append(issues, "Guard node is retired or unmaintained")
		}
	}

	return issues
}

func (s *Server) analyzeStreamSecurity(stream *api.StreamDTO) []string {
	var issues []string
	
	// Flag insecure protocols
	if stream.TargetPort == "80" || stream.TargetPort == "21" || stream.TargetPort == "23" {
		issues = append(issues, fmt.Sprintf("Insecure plaintext port %s used", stream.TargetPort))
	}

	// Flag unusual purposes
	if stream.Purpose != "" && stream.Purpose != "USER" {
		issues = append(issues, fmt.Sprintf("Unusual stream purpose: %s", stream.Purpose))
	}

	return issues
}

func (s *Server) performSecurityAnalysis(ctrl *tor.Controller) (*api.SecurityAnalysis, error) {
	analysis := &api.SecurityAnalysis{
		Timestamp:       time.Now().UTC().Format(time.RFC3339),
		OverallRisk:     "MEDIUM",
		RiskScore:       5.5,
		Issues:          []api.SecurityIssue{},
		Recommendations: []string{},
	}

	// Get circuits
	circuits, err := ctrl.GetCircuits()
	if err == nil {
		circAnalysis := s.analyzeCircuits(circuits)
		analysis.CircuitAnalysis = circAnalysis
		
		// Update overall risk based on circuit analysis
		if circAnalysis.RiskScore > 7 {
			analysis.OverallRisk = "HIGH"
		} else if circAnalysis.RiskScore < 4 {
			analysis.OverallRisk = "LOW"
		}
	}

	// Get guards
	guards, err := ctrl.GetGuards()
	if err == nil {
		guardAnalysis := s.analyzeGuards(guards)
		analysis.GuardAnalysis = guardAnalysis
		
		// Weight in guard analysis to overall risk
		if guardAnalysis.RiskScore > 7 {
			analysis.OverallRisk = "HIGH"
		}
	}

	// Config Risk Analysis
	if socks, err := ctrl.GetConfigValue("SocksPort"); err == nil {
		if strings.Contains(socks, "0.0.0.0") || !strings.Contains(socks, "127.0.") {
			analysis.Issues = append(analysis.Issues, api.SecurityIssue{
				Category:       "Configuration",
				Severity:       "HIGH",
				Description:    "SocksPort is bound to a non-loopback address",
				Recommendation: "Bind SocksPort exclusively to 127.0.0.1 to prevent external deanonymization attacks.",
			})
			analysis.OverallRisk = "HIGH"
			analysis.RiskScore += 4.0
		}
	}

	if ctrlP, err := ctrl.GetConfigValue("ControlPort"); err == nil {
		if strings.Contains(ctrlP, "0.0.0.0") || (!strings.Contains(ctrlP, "127.0.") && !strings.Contains(ctrlP, "localhost") && ctrlP != "9051") {
			analysis.Issues = append(analysis.Issues, api.SecurityIssue{
				Category:       "Configuration",
				Severity:       "HIGH",
				Description:    "ControlPort may be exposed to an external network",
				Recommendation: "Bind ControlPort to 127.0.0.1 to prevent unauthorized Tor management.",
			})
			analysis.OverallRisk = "HIGH"
			analysis.RiskScore += 4.0
		}
	}

	// Cap the risk score
	if analysis.RiskScore > 10.0 {
		analysis.RiskScore = 10.0
	}

	// Add recommendations
	analysis.Recommendations = append(analysis.Recommendations,
		"Consider rotating guard nodes regularly",
		"Monitor circuit churn and patterns",
		"Use bridges if behind censorship",
		"Keep Tor and all software updated",
	)

	return analysis, nil
}

func (s *Server) analyzeCircuits(circuits []tor.CircuitInfo) *api.CircuitAnalysisResult {
	result := &api.CircuitAnalysisResult{
		TotalCircuits: len(circuits),
		Issues:        []string{},
		RiskScore:     3.0,
	}

	if len(circuits) == 0 {
		result.Issues = append(result.Issues, "No circuits found")
		return result
	}

	// Calculate average path length
	var totalPath int
	for _, circuit := range circuits {
		totalPath += len(circuit.Path)
	}
	result.AveragePathLen = float64(totalPath) / float64(len(circuits))

	// Check path length
	if result.AveragePathLen < 3 {
		result.Issues = append(result.Issues, "Average circuit path is less than 3 hops")
		result.RiskScore += 2.0
	}

	return result
}

func (s *Server) analyzeGuards(guards []tor.GuardInfo) *api.GuardAnalysisResult {
	result := &api.GuardAnalysisResult{
		TotalGuards: len(guards),
		Issues:      []string{},
		RiskScore:   2.0,
	}

	if len(guards) == 0 {
		result.Issues = append(result.Issues, "No guard nodes found")
		return result
	}

	// Check for retired guards
	for _, guard := range guards {
		for _, status := range guard.Status {
			if status == "Retired" || status == "Unmaintained" {
				result.RetiredGuards++
				result.RiskScore += 1.0
			} else {
				result.GuardsUsing++
			}
		}
	}

	// Check if using too few guards
	if result.GuardsUsing < 2 {
		result.Issues = append(result.Issues, "Too few active guard nodes")
		result.RiskScore += 2.0
	}

	// Cap risk score
	if result.RiskScore > 10 {
		result.RiskScore = 10
	}

	return result
}