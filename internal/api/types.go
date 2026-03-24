package api

// Request types
type CircuitsRequest struct {
	Detailed bool `json:"detailed"`
}

type CircuitsResponse struct {
	Success  bool        `json:"success"`
	Circuits []CircuitDTO `json:"circuits,omitempty"`
	Error    string      `json:"error,omitempty"`
}

type StreamsResponse struct {
	Success bool        `json:"success"`
	Streams []StreamDTO `json:"streams,omitempty"`
	Error   string      `json:"error,omitempty"`
}

type StreamDTO struct {
	ID             string   `json:"id"`
	Status         string   `json:"status"`
	CircuitID      string   `json:"circuit_id,omitempty"`
	Target         string   `json:"target,omitempty"`
	TargetPort     string   `json:"target_port,omitempty"`
	Purpose        string   `json:"purpose,omitempty"`
	SourceAddr     string   `json:"source_addr,omitempty"`
	SecurityIssues []string `json:"security_issues,omitempty"`
}

type CircuitDTO struct {
	ID            string   `json:"id"`
	Status        string   `json:"status"`
	Path          []string `json:"path"`
	BuildFlags    []string `json:"build_flags,omitempty"`
	Purpose       string   `json:"purpose,omitempty"`
	TimeCreated   string   `json:"time_created,omitempty"`
	SecurityIssues []string `json:"security_issues,omitempty"`
}

type StatusResponse struct {
	Success bool              `json:"success"`
	Status  map[string]string `json:"status,omitempty"`
	Error   string            `json:"error,omitempty"`
}

type VersionResponse struct {
	Success bool   `json:"success"`
	Version string `json:"version,omitempty"`
	Error   string `json:"error,omitempty"`
}

type GuardsRequest struct {
	Detailed bool `json:"detailed"`
}

type GuardsResponse struct {
	Success bool        `json:"success"`
	Guards  []GuardDTO  `json:"guards,omitempty"`
	Error   string      `json:"error,omitempty"`
}

type GuardDTO struct {
	Fingerprint    string   `json:"fingerprint"`
	Nickname       string   `json:"nickname"`
	IP             string   `json:"ip,omitempty"`
	Port           int      `json:"port,omitempty"`
	FirstSeen      string   `json:"first_seen,omitempty"`
	LastSeen       string   `json:"last_seen,omitempty"`
	Status         []string `json:"status,omitempty"`
	SecurityRisks  []string `json:"security_risks,omitempty"`
}

type AnalysisResponse struct {
	Success  bool               `json:"success"`
	Analysis *SecurityAnalysis `json:"analysis,omitempty"`
	Error    string             `json:"error,omitempty"`
}

type SecurityAnalysis struct {
	Timestamp        string                 `json:"timestamp"`
	OverallRisk      string                 `json:"overall_risk"`
	RiskScore        float64                `json:"risk_score"`
	Issues           []SecurityIssue        `json:"issues"`
	Recommendations  []string               `json:"recommendations"`
	CircuitAnalysis  *CircuitAnalysisResult `json:"circuit_analysis,omitempty"`
	GuardAnalysis    *GuardAnalysisResult   `json:"guard_analysis,omitempty"`
}

type SecurityIssue struct {
	Category    string `json:"category"`
	Severity    string `json:"severity"`
	Description string `json:"description"`
	Recommendation string `json:"recommendation"`
}

type CircuitAnalysisResult struct {
	TotalCircuits   int      `json:"total_circuits"`
	AveragePathLen  float64  `json:"average_path_length"`
	Issues          []string `json:"issues"`
	RiskScore       float64  `json:"risk_score"`
}

type GuardAnalysisResult struct {
	TotalGuards     int      `json:"total_guards"`
	GuardsUsing     int      `json:"guards_using"`
	RetiredGuards   int      `json:"retired_guards"`
	Issues          []string `json:"issues"`
	RiskScore       float64  `json:"risk_score"`
}

// Generic error response
type ErrorResponse struct {
	Success bool   `json:"success"`
	Error   string `json:"error"`
	Code    string `json:"code"`
}

// Health check response
type HealthResponse struct {
	Status  string `json:"status"`
	TorConn bool   `json:"tor_connected"`
	Version string `json:"version,omitempty"`
}