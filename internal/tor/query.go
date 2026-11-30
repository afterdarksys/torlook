package tor

import (
	"errors"
	"fmt"
	"strings"
	"time"
)

// Info runs one GETINFO key and returns its value.
func (c *Controller) Info(key string) (string, error) {
	if !InfoAllowed(key) {
		return "", fmt.Errorf("refusing info key %q", key)
	}
	rep, err := c.call("GETINFO "+key, commandTimeout)
	if err != nil {
		return "", err
	}
	if v, ok := rep.Data[key]; ok {
		return v, nil
	}
	return "", nil
}

// Conf runs one GETCONF key and returns every value, without secret keys.
func (c *Controller) Conf(key string) (string, error) {
	if !ConfAllowed(key) {
		return "", fmt.Errorf("refusing config key %q", key)
	}
	rep, err := c.call("GETCONF "+key, commandTimeout)
	if err != nil {
		return "", err
	}
	if v, ok := rep.Data[key]; ok {
		return v, nil
	}
	return "", nil
}

// ControlPasswordSet reports whether HashedControlPassword is non-empty.
// The hash itself is not returned.
// Threats: the hash is a control-port secret. This returns a bool only.
func (c *Controller) ControlPasswordSet() (bool, error) {
	rep, err := c.call("GETCONF HashedControlPassword", commandTimeout)
	if err != nil {
		return false, err
	}
	v := strings.TrimSpace(rep.Data["HashedControlPassword"])
	return v != "" && v != "\"\"", nil
}

// GetCircuits returns circuit-status.
func (c *Controller) GetCircuits() ([]CircuitInfo, error) {
	body, err := c.infoBody("circuit-status")
	if err != nil {
		return nil, err
	}
	var out []CircuitInfo
	for _, line := range strings.Split(body, "\n") {
		line = strings.TrimSpace(line)
		if line == "" {
			continue
		}
		circ := parseCircuitLine(line)
		if circ.ID != "" {
			out = append(out, circ)
		}
	}
	return out, nil
}

// GetStreams returns stream-status.
func (c *Controller) GetStreams() ([]StreamInfo, error) {
	body, err := c.infoBody("stream-status")
	if err != nil {
		return nil, err
	}
	var out []StreamInfo
	for _, line := range strings.Split(body, "\n") {
		line = strings.TrimSpace(line)
		if line == "" {
			continue
		}
		st := parseStreamLine(line)
		if st.ID != "" {
			out = append(out, st)
		}
	}
	return out, nil
}

// GetGuards returns entry-guards when Tor still has that key.
// On 552 or an empty body, it returns the first hop of each built circuit.
func (c *Controller) GetGuards() ([]GuardInfo, error) {
	body, err := c.infoBody("entry-guards")
	if err == nil && strings.TrimSpace(body) != "" {
		var out []GuardInfo
		for _, line := range strings.Split(body, "\n") {
			line = strings.TrimSpace(line)
			if line == "" {
				continue
			}
			g := parseGuardLine(line)
			if g.Fingerprint != "" || g.Nickname != "" {
				out = append(out, g)
			}
		}
		if len(out) > 0 {
			return out, nil
		}
	}
	circuits, cerr := c.GetCircuits()
	if cerr != nil {
		if err != nil {
			return nil, err
		}
		return nil, cerr
	}
	return guardsFromCircuits(circuits), nil
}

func guardsFromCircuits(circuits []CircuitInfo) []GuardInfo {
	seen := map[string]bool{}
	var out []GuardInfo
	for _, circ := range circuits {
		if !strings.EqualFold(circ.Status, "BUILT") || len(circ.Hops) == 0 {
			continue
		}
		h := circ.Hops[0]
		key := h.Fingerprint
		if key == "" {
			key = h.Nickname
		}
		if key == "" || seen[key] {
			continue
		}
		seen[key] = true
		out = append(out, GuardInfo{
			Fingerprint: h.Fingerprint,
			Nickname:    h.Nickname,
			Consensus:   "unknown",
		})
	}
	return out
}

// GetVersion returns the Tor version string.
func (c *Controller) GetVersion() (string, error) {
	return c.Info("version")
}

// SearchRelay looks up one relay in the local consensus cache.
func (c *Controller) SearchRelay(query string) (Relay, error) {
	kind, value, ok := ParseQuery(query)
	if !ok {
		return Relay{}, fmt.Errorf("query must be a nickname or a 40-character fingerprint")
	}
	key := "ns/name/" + value
	if kind == "fingerprint" {
		key = "ns/id/" + value
	}
	body, err := c.Info(key)
	if err != nil {
		return Relay{}, err
	}
	relay, ok := ParseRelayStatus(body)
	if !ok {
		return Relay{}, fmt.Errorf("no consensus entry for %s", value)
	}
	if relay.Fingerprint == "" && kind == "fingerprint" {
		relay.Fingerprint = value
	}
	return relay, nil
}

// Bootstrap returns progress, tag, and summary. Progress is -1 when absent.
func (c *Controller) Bootstrap() (int, string, string, error) {
	raw, err := c.Info("status/bootstrap-phase")
	if err != nil {
		return -1, "", "", err
	}
	p, tag, sum := ParseBootstrap(raw)
	return p, tag, sum, nil
}

// Listeners returns the named listener groups that exist.
func (c *Controller) Listeners() (map[string][]string, error) {
	names := []string{"socks", "control", "dns", "trans", "natd", "or", "dir"}
	out := map[string][]string{}
	for _, name := range names {
		body, err := c.Info("net/listeners/" + name)
		if err != nil {
			continue
		}
		if addrs := ParseListeners(body); len(addrs) > 0 {
			out[name] = addrs
		}
	}
	return out, nil
}

// Traffic returns bytes read, bytes written, uptime seconds, and dormant.
func (c *Controller) Traffic() (read, written, uptime int64, dormant bool, err error) {
	rv, e1 := c.Info("traffic/read")
	wv, e2 := c.Info("traffic/written")
	uv, e3 := c.Info("uptime")
	dv, e4 := c.Info("dormant")
	if e1 != nil && e2 != nil && e3 != nil {
		return 0, 0, 0, false, e1
	}
	_ = e4
	return atoiDefault(rv), atoiDefault(wv), atoiDefault(uv), strings.TrimSpace(dv) == "1", nil
}

// ORConns returns orconn-status.
func (c *Controller) ORConns() ([]ORConn, error) {
	body, err := c.infoBody("orconn-status")
	if err != nil {
		return nil, err
	}
	var out []ORConn
	for _, line := range strings.Split(body, "\n") {
		line = strings.TrimSpace(line)
		if line == "" {
			continue
		}
		out = append(out, ParseORConn(line))
	}
	return out, nil
}

// Mappings returns address-mappings/all, capped at 200 lines.
func (c *Controller) Mappings() ([]string, error) {
	body, err := c.infoBody("address-mappings/all")
	if err != nil {
		return nil, err
	}
	var out []string
	for _, line := range strings.Split(body, "\n") {
		line = strings.TrimSpace(line)
		if line == "" {
			continue
		}
		out = append(out, line)
		if len(out) >= 200 {
			break
		}
	}
	return out, nil
}

// Signal sends one allowed SIGNAL.
func (c *Controller) Signal(name string) error {
	name = strings.ToUpper(name)
	if !SignalAllowed(name) {
		return fmt.Errorf("refusing signal %q", name)
	}
	_, err := c.call("SIGNAL "+name, commandTimeout)
	return err
}

// CloseCircuit drops one circuit. id must be decimal.
func (c *Controller) CloseCircuit(id string) error {
	if !ValidCircuitID(id) {
		return fmt.Errorf("invalid circuit id")
	}
	_, err := c.call("CLOSECIRCUIT "+id, commandTimeout)
	return err
}

// ReadEvents subscribes to the given event names and collects 650 lines
// until the duration elapses. Duration is clamped to 60 seconds.
func (c *Controller) ReadEvents(names []string, d time.Duration) ([]string, error) {
	if d < time.Second {
		d = time.Second
	}
	if d > 60*time.Second {
		d = 60 * time.Second
	}
	if len(names) == 0 || len(names) > 8 {
		return nil, fmt.Errorf("choose 1 to 8 event types")
	}
	parts := make([]string, 0, len(names))
	for _, n := range names {
		n = strings.ToUpper(strings.TrimSpace(n))
		if !EventAllowed(n) {
			return nil, fmt.Errorf("refusing event %q", n)
		}
		parts = append(parts, n)
	}
	if _, err := c.call("SETEVENTS "+strings.Join(parts, " "), commandTimeout); err != nil {
		return nil, err
	}
	if err := c.conn.SetDeadline(time.Now().Add(d)); err != nil {
		return nil, err
	}
	var out []string
	for len(out) < 500 {
		line, err := c.reader.ReadString('\n')
		if err != nil {
			break
		}
		line = strings.TrimRight(line, "\r\n")
		if strings.HasPrefix(line, "650") {
			out = append(out, line)
		}
	}
	return out, nil
}

func (c *Controller) infoBody(key string) (string, error) {
	if !InfoAllowed(key) {
		return "", fmt.Errorf("refusing info key %q", key)
	}
	rep, err := c.call("GETINFO "+key, commandTimeout)
	if err != nil {
		return "", err
	}
	return rep.Data[key], nil
}

// BridgeCount is the number of Bridge lines. The lines are discarded.
// Threats: a Bridge line contains an address. This does not return it,
// store it, or log it. A missing key is zero. Other errors are returned.
func (c *Controller) BridgeCount() (int, error) {
	return c.countConf("Bridge")
}

// TransportPluginCount is the number of ClientTransportPlugin lines.
// Paths and arguments are discarded.
func (c *Controller) TransportPluginCount() (int, error) {
	return c.countConf("ClientTransportPlugin")
}

// HiddenServiceDirCount is the number of HiddenServiceDir values.
// The paths are key locations and are discarded.
func (c *Controller) HiddenServiceDirCount() (int, error) {
	return c.countConf("HiddenServiceDir")
}

// BridgeDigestCount is the number of downloads/bridge/bridges lines.
// The digests are discarded. A 551 or 552 is zero.
func (c *Controller) BridgeDigestCount() (int, error) {
	rep, err := c.call("GETINFO downloads/bridge/bridges", commandTimeout)
	if err != nil {
		if absentKey(err) {
			return 0, nil
		}
		return 0, err
	}
	return countNonEmpty(rep.Data["downloads/bridge/bridges"]), nil
}

// ORConnCounts reports how many OR connections are CONNECTED and how many
// are not. Targets are not returned.
func (c *Controller) ORConnCounts() (connected, other int, err error) {
	body, err := c.infoBody("orconn-status")
	if err != nil {
		if absentKey(err) {
			return 0, 0, nil
		}
		return 0, 0, err
	}
	for _, line := range strings.Split(body, "\n") {
		line = strings.TrimSpace(line)
		if line == "" {
			continue
		}
		if strings.EqualFold(ParseORConn(line).Status, "CONNECTED") {
			connected++
		} else {
			other++
		}
	}
	return connected, other, nil
}

// Names returns info/names, events/names, and config/names, capped at 500
// lines each. These are key names and types, not values.
func (c *Controller) Names() (info, events, config []string, err error) {
	info, e1 := c.nameLines("info/names")
	events, e2 := c.nameLines("events/names")
	config, e3 := c.nameLines("config/names")
	if e1 != nil && e2 != nil && e3 != nil {
		return nil, nil, nil, e1
	}
	return info, events, config, nil
}

// ReadBuildTimeout listens for one BUILDTIMEOUT_SET. d is clamped to 1–15s.
// The event is not replayed when the subscription starts.
func (c *Controller) ReadBuildTimeout(d time.Duration) (BuildTimeout, bool, error) {
	if d < time.Second {
		d = time.Second
	}
	if d > 15*time.Second {
		d = 15 * time.Second
	}
	lines, err := c.ReadEvents([]string{"BUILDTIMEOUT_SET"}, d)
	if err != nil {
		return BuildTimeout{}, false, err
	}
	for _, line := range lines {
		if bt, ok := ParseBuildTimeout(line); ok {
			return bt, true, nil
		}
	}
	return BuildTimeout{}, false, nil
}

func (c *Controller) countConf(key string) (int, error) {
	if strings.ContainsAny(key, "\r\n ") || key == "" {
		return 0, fmt.Errorf("refusing config key")
	}
	rep, err := c.call("GETCONF "+key, commandTimeout)
	if err != nil {
		if absentKey(err) {
			return 0, nil
		}
		return 0, err
	}
	return countNonEmpty(rep.Data[key]), nil
}

func (c *Controller) nameLines(key string) ([]string, error) {
	body, err := c.Info(key)
	if err != nil {
		return nil, err
	}
	var out []string
	for _, line := range strings.Split(body, "\n") {
		line = strings.TrimSpace(line)
		if line == "" {
			continue
		}
		if len(line) > 200 {
			line = line[:200]
		}
		out = append(out, line)
		if len(out) >= 500 {
			break
		}
	}
	return out, nil
}

func absentKey(err error) bool {
	if err == nil {
		return false
	}
	if errors.Is(err, ErrUnrecognized) {
		return true
	}
	return strings.HasPrefix(err.Error(), "control 551")
}
