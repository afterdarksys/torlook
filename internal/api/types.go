package api

// HealthResponse is GET /health. tor_connected is false when the control
// port cannot be reached. The field name is tor_connected.
type HealthResponse struct {
	Status  string `json:"status"`
	TorConn bool   `json:"tor_connected"`
	Version string `json:"version,omitempty"`
}

// ErrorResponse is a failed call. The key is never copied into Error.
type ErrorResponse struct {
	Success bool   `json:"success"`
	Error   string `json:"error"`
}

type HopDTO struct {
	Fingerprint string `json:"fingerprint,omitempty"`
	Nickname    string `json:"nickname,omitempty"`
}

type CircuitDTO struct {
	ID            string   `json:"id"`
	Status        string   `json:"status"`
	Purpose       string   `json:"purpose,omitempty"`
	TimeCreated   string   `json:"time_created,omitempty"`
	Reason        string   `json:"reason,omitempty"`
	RemoteReason  string   `json:"remote_reason,omitempty"`
	ConfluxID     string   `json:"conflux_id,omitempty"`
	ExitNickname  string   `json:"exit_nickname,omitempty"`
	ExitConsensus string   `json:"exit_consensus,omitempty"`
	Hops          []HopDTO `json:"hops"`
	Notes         []string `json:"notes,omitempty"`
}

type CircuitsResponse struct {
	Success  bool         `json:"success"`
	Circuits []CircuitDTO `json:"circuits"`
	Error    string       `json:"error,omitempty"`
}

type StreamDTO struct {
	ID             string   `json:"id"`
	Status         string   `json:"status"`
	CircuitID      string   `json:"circuit_id,omitempty"`
	Target         string   `json:"target,omitempty"`
	TargetPort     string   `json:"target_port,omitempty"`
	Purpose        string   `json:"purpose,omitempty"`
	SourceAddr     string   `json:"source_addr,omitempty"`
	Reason         string   `json:"reason,omitempty"`
	RemoteReason   string   `json:"remote_reason,omitempty"`
	ISOFields      string   `json:"iso_fields,omitempty"`
	SessionGroup   string   `json:"session_group,omitempty"`
	NymEpoch       string   `json:"nym_epoch,omitempty"`
	ClientProtocol string   `json:"client_protocol,omitempty"`
	SocksUser      bool     `json:"socks_user,omitempty"`
	Notes          []string `json:"notes,omitempty"`
}

type StreamsResponse struct {
	Success bool        `json:"success"`
	Streams []StreamDTO `json:"streams"`
	Error   string      `json:"error,omitempty"`
}

type GuardDTO struct {
	Fingerprint string   `json:"fingerprint,omitempty"`
	Nickname    string   `json:"nickname,omitempty"`
	Address     string   `json:"address,omitempty"`
	ORPort      int      `json:"orport,omitempty"`
	Flags       []string `json:"flags,omitempty"`
	Consensus   string   `json:"consensus,omitempty"`
	Status      []string `json:"status,omitempty"`
}

type GuardsResponse struct {
	Success bool       `json:"success"`
	Guards  []GuardDTO `json:"guards"`
	Error   string     `json:"error,omitempty"`
}
