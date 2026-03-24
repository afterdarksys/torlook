package tor

import (
	"bufio"
	"fmt"
	"net"
	"strings"
	"time"
)

type Controller struct {
	conn     net.Conn
	reader   *bufio.Reader
	writer   *bufio.Writer
	host     string
	port     int
	password string
}

// CircuitInfo represents information about a Tor circuit
type CircuitInfo struct {
	ID         string
	Status     string
	Path       []string
	BuildFlags []string
	Purpose    string
	TimeCreated string
}

// GuardInfo represents information about a guard node
type GuardInfo struct {
	Fingerprint string
	Nickname    string
	IP          string
	Port        int
	FirstSeen   string
	LastSeen    string
	Status      []string
}

// StreamInfo represents information about a stream
type StreamInfo struct {
	ID          string
	Status      string
	CircuitID   string
	Target      string
	TargetPort  string
	Purpose     string
	SourceAddr  string
	SourcePort  string
}

// New creates a new Tor controller
func New(host string, port int, password string) *Controller {
	return &Controller{
		host:     host,
		port:     port,
		password: password,
	}
}

// Connect establishes a connection to Tor's control port
func (c *Controller) Connect() error {
	addr := net.JoinHostPort(c.host, fmt.Sprint(c.port))
	conn, err := net.DialTimeout("tcp", addr, 10*time.Second)
	if err != nil {
		return fmt.Errorf("failed to connect to Tor control port at %s: %w", addr, err)
	}

	c.conn = conn
	c.reader = bufio.NewReader(conn)
	c.writer = bufio.NewWriter(conn)

	// Read the server greeting
	if err := c.readGreeting(); err != nil {
		c.Close()
		return err
	}

	// Authenticate if password is provided
	if c.password != "" {
		if err := c.authenticate(); err != nil {
			c.Close()
			return err
		}
	} else {
		// Try empty password authentication
		if err := c.sendCommand("AUTHENTICATE"); err != nil {
			c.Close()
			return err
		}
	}

	return nil
}

// Close closes the connection to the Tor control port
func (c *Controller) Close() error {
	if c.conn != nil {
		return c.conn.Close()
	}
	return nil
}

// GetCircuits retrieves information about all active circuits
func (c *Controller) GetCircuits() ([]CircuitInfo, error) {
	response, err := c.sendCommandRaw("GETINFO circuit-status")
	if err != nil {
		return nil, err
	}

	var circuits []CircuitInfo
	for _, line := range strings.Split(response, "\n") {
		if strings.HasPrefix(line, "250-") || strings.HasPrefix(line, "250 ") {
			line = strings.TrimPrefix(line, "250-")
			line = strings.TrimPrefix(line, "250 ")
			if line == "circuit-status=" {
				continue
			}
			if strings.HasPrefix(line, "circuit-status=") {
				line = strings.TrimPrefix(line, "circuit-status=")
				circuit := parseCircuitLine(line)
				if circuit.ID != "" {
					circuits = append(circuits, circuit)
				}
			}
		}
	}

	return circuits, nil
}

// GetVersion retrieves the Tor version
func (c *Controller) GetVersion() (string, error) {
	return c.sendCommandRaw("GETINFO version")
}

// GetStatus retrieves Tor status information
func (c *Controller) GetStatus() (map[string]string, error) {
	response, err := c.sendCommandRaw("GETINFO status/general")
	if err != nil {
		return nil, err
	}

	status := make(map[string]string)
	for _, line := range strings.Split(response, "\n") {
		if strings.Contains(line, "=") {
			parts := strings.SplitN(line, "=", 2)
			if len(parts) == 2 {
				key := strings.TrimSpace(parts[0])
				value := strings.TrimSpace(parts[1])
				// Remove response codes
				key = strings.TrimPrefix(key, "250-")
				key = strings.TrimPrefix(key, "250 ")
				if key != "" {
					status[key] = value
				}
			}
		}
	}

	return status, nil
}

// GetGuards retrieves information about known guard nodes
func (c *Controller) GetGuards() ([]GuardInfo, error) {
	response, err := c.sendCommandRaw("GETINFO entry-guards")
	if err != nil {
		return nil, err
	}

	var guards []GuardInfo
	for _, line := range strings.Split(response, "\n") {
		if strings.HasPrefix(line, "entry-guards=") {
			line = strings.TrimPrefix(line, "entry-guards=")
			guard := parseGuardLine(line)
			if guard.Fingerprint != "" {
				guards = append(guards, guard)
			}
		}
	}

	return guards, nil
}

// ForceNewNym sends a signal to rotate the Tor identity
func (c *Controller) ForceNewNym() error {
	return c.sendCommand("SIGNAL NEWNYM")
}

// CloseCircuit sends a command to drop a specific circuit
func (c *Controller) CloseCircuit(id string) error {
	return c.sendCommand(fmt.Sprintf("CLOSECIRCUIT %s", id))
}

// readGreeting reads the server greeting
func (c *Controller) readGreeting() error {
	line, err := c.reader.ReadString('\n')
	if err != nil {
		return fmt.Errorf("failed to read greeting: %w", err)
	}

	if !strings.HasPrefix(line, "250") {
		return fmt.Errorf("unexpected greeting: %s", line)
	}

	return nil
}

// authenticate authenticates with the Tor control port
func (c *Controller) authenticate() error {
	quoted := fmt.Sprintf("\"%s\"", c.password)
	return c.sendCommand("AUTHENTICATE " + quoted)
}

// sendCommand sends a command and expects OK response
func (c *Controller) sendCommand(cmd string) error {
	_, err := c.sendCommandRaw(cmd)
	return err
}

// sendCommandRaw sends a command and returns the raw response
func (c *Controller) sendCommandRaw(cmd string) (string, error) {
	if c.conn == nil {
		return "", fmt.Errorf("not connected to Tor control port")
	}

	// Send command
	if _, err := c.writer.WriteString(cmd + "\r\n"); err != nil {
		return "", fmt.Errorf("failed to send command: %w", err)
	}

	if err := c.writer.Flush(); err != nil {
		return "", fmt.Errorf("failed to flush: %w", err)
	}

	// Read response
	var response strings.Builder
	for {
		line, err := c.reader.ReadString('\n')
		if err != nil {
			return "", fmt.Errorf("failed to read response: %w", err)
		}

		response.WriteString(line)

		// Check if response is complete (ends with 250 OK or error)
		if strings.HasPrefix(line, "250 ") || strings.HasPrefix(line, "5") {
			break
		}
	}

	respStr := response.String()
	if strings.HasPrefix(respStr, "5") {
		return "", fmt.Errorf("Tor error: %s", strings.TrimSpace(respStr))
	}

	return respStr, nil
}

// GetStreams retrieves information about all active application streams
func (c *Controller) GetStreams() ([]StreamInfo, error) {
	response, err := c.sendCommandRaw("GETINFO stream-status")
	if err != nil {
		return nil, err
	}

	var streams []StreamInfo
	for _, line := range strings.Split(response, "\n") {
		if strings.HasPrefix(line, "250-") || strings.HasPrefix(line, "250 ") {
			line = strings.TrimPrefix(line, "250-")
			line = strings.TrimPrefix(line, "250 ")
			if line == "stream-status=" {
				continue
			}
			if strings.HasPrefix(line, "stream-status=") {
				line = strings.TrimPrefix(line, "stream-status=")
				stream := parseStreamLine(line)
				if stream.ID != "" {
					streams = append(streams, stream)
				}
			}
		}
	}

	return streams, nil
}

// GetConfigValue retrieves a specific configuration value from Tor
func (c *Controller) GetConfigValue(key string) (string, error) {
	response, err := c.sendCommandRaw("GETCONF " + key)
	if err != nil {
		return "", err
	}

	for _, line := range strings.Split(response, "\n") {
		if strings.HasPrefix(line, "250-") || strings.HasPrefix(line, "250 ") {
			line = strings.TrimPrefix(line, "250-")
			line = strings.TrimPrefix(line, "250 ")
			if strings.HasPrefix(line, key+"=") {
				return strings.TrimPrefix(line, key+"="), nil
			}
		}
	}
	return "", fmt.Errorf("config %s not found or empty", key)
}

// Helper functions

func parseCircuitLine(line string) CircuitInfo {
	circuit := CircuitInfo{}
	
	parts := strings.Fields(line)
	if len(parts) > 0 {
		circuit.ID = parts[0]
	}
	if len(parts) > 1 {
		circuit.Status = parts[1]
	}
	if len(parts) > 2 {
		circuit.Path = strings.Split(parts[2], ",")
	}

	// Parse additional KEY=VALUE parameters
	for i := 3; i < len(parts); i++ {
		kv := strings.SplitN(parts[i], "=", 2)
		if len(kv) == 2 {
			switch kv[0] {
			case "PURPOSE":
				circuit.Purpose = kv[1]
			case "TIME_CREATED":
				circuit.TimeCreated = kv[1]
			case "BUILD_FLAGS":
				circuit.BuildFlags = strings.Split(kv[1], ",")
			}
		}
	}

	return circuit
}

func parseGuardLine(line string) GuardInfo {
	guard := GuardInfo{}
	
	parts := strings.Fields(line)
	if len(parts) > 0 {
		guard.Fingerprint = parts[0]
	}
	if len(parts) > 1 {
		guard.Nickname = parts[1]
	}

	return guard
}

func parseStreamLine(line string) StreamInfo {
	stream := StreamInfo{}
	
	parts := strings.Fields(line)
	if len(parts) > 0 { stream.ID = parts[0] }
	if len(parts) > 1 { stream.Status = parts[1] }
	if len(parts) > 2 { stream.CircuitID = parts[2] }
	if len(parts) > 3 {
		target := parts[3]
		// Target is usually domain:port
		if strings.Contains(target, ":") {
			tParts := strings.Split(target, ":")
			stream.Target = tParts[0]
			if len(tParts) > 1 {
				stream.TargetPort = tParts[1]
			}
		} else {
			stream.Target = target
		}
	}

	for i := 4; i < len(parts); i++ {
		kv := strings.SplitN(parts[i], "=", 2)
		if len(kv) == 2 {
			switch kv[0] {
			case "PURPOSE":
				stream.Purpose = kv[1]
			case "SOURCE_ADDR":
				stream.SourceAddr = kv[1] // often contains client app details or SOCKS origin
			}
		}
	}

	return stream
}