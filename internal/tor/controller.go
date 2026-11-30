package tor

import (
	"bufio"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"net"
	"os"
	"strconv"
	"strings"
	"time"
)

// ErrUnrecognized is a 552 from the control port.
var ErrUnrecognized = errors.New("unrecognized")

// Reply size cap. A single-relay lookup fits; a full consensus does not,
// and that download is refused by key allowlists as well.
var maxReply = 1 << 20

const (
	defaultDialTimeout = 10 * time.Second
	commandTimeout     = 15 * time.Second
)

// Options is the local control-port connection.
type Options struct {
	Host        string
	Port        int
	Password    string
	CookieFile  string
	DialTimeout time.Duration
}

// Controller talks to one Tor control port. It is not safe for concurrent use.
type Controller struct {
	conn     net.Conn
	reader   *bufio.Reader
	writer   *bufio.Writer
	host     string
	port     int
	password string
	cookie   string
	dialFor  time.Duration
	auth     string
}

// Hop is one relay in a circuit path.
type Hop struct {
	Fingerprint string
	Nickname    string
}

// ExitNote is the last hop of one of this client's general circuits,
// annotated from the local consensus cache. It is not an exit directory.
type ExitNote struct {
	Fingerprint string   `json:"fingerprint"`
	Nickname    string   `json:"nickname,omitempty"`
	Address     string   `json:"address,omitempty"`
	ORPort      int      `json:"orport,omitempty"`
	Flags       []string `json:"flags,omitempty"`
	Consensus   string   `json:"consensus,omitempty"`
}

// CircuitInfo is one circuit-status entry.
// SOCKS_USERNAME and SOCKS_PASSWORD are not stored.
type CircuitInfo struct {
	ID           string
	Status       string
	Path         []string
	Hops         []Hop
	BuildFlags   []string
	Purpose      string
	TimeCreated  string
	Reason       string
	RemoteReason string
	ConfluxID    string
	Exit         *ExitNote `json:"exit,omitempty"`
}

// GuardInfo is a guard observed as a circuit's first hop, or from entry-guards.
type GuardInfo struct {
	Fingerprint string
	Nickname    string
	Address     string
	ORPort      int
	Flags       []string
	Consensus   string
	Status      []string
}

// StreamInfo is one stream-status entry.
// SocksUser is true when SOCKS_USERNAME was present. The username and
// SOCKS_PASSWORD are not stored.
type StreamInfo struct {
	ID             string
	Status         string
	CircuitID      string
	Target         string
	TargetPort     string
	Purpose        string
	SourceAddr     string
	Reason         string
	RemoteReason   string
	ISOFields      string
	SessionGroup   string
	NymEpoch       string
	ClientProtocol string
	SocksUser      bool
}

// Relay is a router-status entry from the consensus cache.
type Relay struct {
	Nickname    string
	Fingerprint string
	Address     string
	ORPort      int
	DirPort     int
	Flags       []string
	Published   string
	Bandwidth   string
	Raw         string
}

// ORConn is one orconn-status line.
type ORConn struct {
	Target string `json:"target"`
	Status string `json:"status"`
	ID     string `json:"id"`
}

// Reply is one control-port reply.
type Reply struct {
	Code int
	Text string
	Data map[string]string
	OK   bool
}

// New returns a controller. Connect dials.
func New(opts Options) *Controller {
	if opts.Host == "" {
		opts.Host = "127.0.0.1"
	}
	if opts.DialTimeout <= 0 {
		opts.DialTimeout = defaultDialTimeout
	}
	return &Controller{
		host:     opts.Host,
		port:     opts.Port,
		password: opts.Password,
		cookie:   opts.CookieFile,
		dialFor:  opts.DialTimeout,
	}
}

// AuthMethod is "password", "cookie", or "null" after Connect.
func (c *Controller) AuthMethod() string {
	return c.auth
}

// Connect dials the control port and authenticates once.
// A configured cookie file that cannot be read is an error. It does not
// fall through to null authentication.
func (c *Controller) Connect() error {
	addr := net.JoinHostPort(c.host, strconv.Itoa(c.port))
	conn, err := net.DialTimeout("tcp", addr, c.dialFor)
	if err != nil {
		return fmt.Errorf("dial %s: %w", addr, err)
	}
	c.conn = conn
	c.reader = bufio.NewReader(conn)
	c.writer = bufio.NewWriter(conn)

	if err := c.conn.SetDeadline(time.Now().Add(c.dialFor)); err != nil {
		c.Close()
		return err
	}
	if _, err := readReply(c.reader); err != nil {
		c.Close()
		return fmt.Errorf("greeting: %w", err)
	}

	cmd, method, err := c.authCommand()
	if err != nil {
		c.Close()
		return err
	}
	if _, err := c.call(cmd, commandTimeout); err != nil {
		c.Close()
		return fmt.Errorf("authenticate: %w", err)
	}
	c.auth = method
	return nil
}

// Close closes the control connection.
func (c *Controller) Close() error {
	if c.conn == nil {
		return nil
	}
	err := c.conn.Close()
	c.conn = nil
	return err
}

func (c *Controller) authCommand() (string, string, error) {
	if strings.ContainsAny(c.password, "\r\n") {
		return "", "", fmt.Errorf("control password contains a newline")
	}
	if c.password != "" {
		return "AUTHENTICATE " + quoteString(c.password), "password", nil
	}
	if c.cookie != "" {
		buf, err := readCookie(c.cookie)
		if err != nil {
			return "", "", err
		}
		return "AUTHENTICATE " + hex.EncodeToString(buf), "cookie", nil
	}
	return "AUTHENTICATE", "null", nil
}

func readCookie(path string) ([]byte, error) {
	f, err := os.Open(path)
	if err != nil {
		return nil, fmt.Errorf("cookie file: %w", err)
	}
	defer f.Close()
	buf, err := io.ReadAll(io.LimitReader(f, 1025))
	if err != nil {
		return nil, fmt.Errorf("cookie file: %w", err)
	}
	if len(buf) == 0 || len(buf) > 1024 {
		return nil, fmt.Errorf("cookie file is empty or larger than 1024 bytes")
	}
	return buf, nil
}

func quoteString(s string) string {
	var b strings.Builder
	b.Grow(len(s) + 2)
	b.WriteByte('"')
	for i := 0; i < len(s); i++ {
		if s[i] == '"' || s[i] == '\\' {
			b.WriteByte('\\')
		}
		b.WriteByte(s[i])
	}
	b.WriteByte('"')
	return b.String()
}

func (c *Controller) call(cmd string, wait time.Duration) (*Reply, error) {
	if c.conn == nil {
		return nil, fmt.Errorf("not connected")
	}
	if strings.ContainsAny(cmd, "\r\n") {
		return nil, fmt.Errorf("command contains a newline")
	}
	if err := c.conn.SetDeadline(time.Now().Add(wait)); err != nil {
		return nil, err
	}
	if _, err := c.writer.WriteString(cmd + "\r\n"); err != nil {
		return nil, err
	}
	if err := c.writer.Flush(); err != nil {
		return nil, err
	}
	rep, err := readReply(c.reader)
	if err != nil {
		return nil, err
	}
	if !rep.OK {
		if rep.Code == 552 {
			return rep, fmt.Errorf("%w: %s", ErrUnrecognized, rep.Text)
		}
		return rep, fmt.Errorf("control %d %s", rep.Code, rep.Text)
	}
	return rep, nil
}

// readReply reads one status reply, including a 250+ data block.
// A data line that begins with '.' is unescaped by one dot, per control-spec.
func readReply(r *bufio.Reader) (*Reply, error) {
	rep := &Reply{Data: map[string]string{}}
	total := 0
	inData := false
	dataKey := ""
	var data strings.Builder

	for {
		line, err := r.ReadString('\n')
		if err != nil {
			return nil, fmt.Errorf("read reply: %w", err)
		}
		total += len(line)
		if total > maxReply {
			return nil, fmt.Errorf("reply exceeded %d bytes", maxReply)
		}
		line = strings.TrimRight(line, "\r\n")

		if inData {
			if line == "." {
				rep.Data[dataKey] = trimTrailingNL(data.String())
				inData = false
				data.Reset()
				continue
			}
			if strings.HasPrefix(line, ".") {
				line = line[1:]
			}
			data.WriteString(line)
			data.WriteByte('\n')
			continue
		}

		if len(line) < 4 {
			return nil, fmt.Errorf("short control line %q", line)
		}
		code, err := strconv.Atoi(line[:3])
		if err != nil {
			return nil, fmt.Errorf("bad status %q", line)
		}
		sep := line[3]
		rest := ""
		if len(line) > 4 {
			rest = line[4:]
		}
		rep.Code = code
		switch sep {
		case '+':
			dataKey = strings.TrimSuffix(rest, "=")
			inData = true
		case '-':
			storeKV(rep.Data, rest)
		case ' ':
			rep.Text = rest
			rep.OK = code >= 200 && code < 300
			return rep, nil
		default:
			return nil, fmt.Errorf("bad control separator %q", line)
		}
	}
}

func storeKV(dst map[string]string, rest string) {
	k, v, ok := strings.Cut(rest, "=")
	if !ok {
		return
	}
	if prev, exists := dst[k]; exists && prev != "" {
		dst[k] = prev + "\n" + v
		return
	}
	dst[k] = v
}

func trimTrailingNL(s string) string {
	return strings.TrimSuffix(s, "\n")
}
