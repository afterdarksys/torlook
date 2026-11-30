package tor

import (
	"encoding/base64"
	"encoding/hex"
	"net"
	"regexp"
	"strconv"
	"strings"
)

var (
	confKeyRe   = regexp.MustCompile(`^[A-Za-z0-9]{1,64}$`)
	infoKeyRe   = regexp.MustCompile(`^[A-Za-z0-9_./:@+-]{1,160}$`)
	circuitIDRe = regexp.MustCompile(`^[0-9]{1,16}$`)
	fpRe        = regexp.MustCompile(`^[A-Fa-f0-9]{40}$`)
	nickRe      = regexp.MustCompile(`^[A-Za-z0-9]{1,19}$`)
)

// ValidCircuitID reports whether id is safe to place in CLOSECIRCUIT.
func ValidCircuitID(id string) bool {
	return circuitIDRe.MatchString(id)
}

// ParseQuery classifies a search box value as a fingerprint or a nickname.
func ParseQuery(q string) (kind, value string, ok bool) {
	q = strings.TrimSpace(q)
	q = strings.TrimPrefix(q, "$")
	if fpRe.MatchString(q) {
		return "fingerprint", strings.ToUpper(q), true
	}
	if nickRe.MatchString(q) {
		return "nickname", q, true
	}
	return "", "", false
}

func parseCircuitLine(line string) CircuitInfo {
	var c CircuitInfo
	parts := strings.Fields(line)
	if len(parts) == 0 {
		return c
	}
	c.ID = parts[0]
	if len(parts) > 1 {
		c.Status = parts[1]
	}
	if len(parts) > 2 && !strings.Contains(parts[2], "=") {
		c.Path = strings.Split(parts[2], ",")
		for _, token := range c.Path {
			c.Hops = append(c.Hops, parseHop(token))
		}
	}
	start := 3
	if len(parts) > 2 && strings.Contains(parts[2], "=") {
		start = 2
	}
	for _, field := range parts[start:] {
		k, v, ok := strings.Cut(field, "=")
		if !ok {
			continue
		}
		switch k {
		case "PURPOSE":
			c.Purpose = v
		case "TIME_CREATED":
			c.TimeCreated = v
		case "BUILD_FLAGS":
			c.BuildFlags = splitComma(v)
		case "REASON":
			c.Reason = safeToken(v, 40)
		case "REMOTE_REASON":
			c.RemoteReason = safeToken(v, 40)
		case "CONFLUX_ID":
			c.ConfluxID = safeToken(v, 64)
		}
	}
	return c
}

func parseHop(token string) Hop {
	token = strings.TrimPrefix(token, "$")
	fp, nick, _ := strings.Cut(token, "~")
	if i := strings.IndexByte(fp, '='); i >= 0 {
		fp = fp[:i]
	}
	h := Hop{Nickname: nick}
	if fpRe.MatchString(fp) {
		h.Fingerprint = strings.ToUpper(fp)
	}
	return h
}

func parseStreamLine(line string) StreamInfo {
	var s StreamInfo
	parts := strings.Fields(line)
	if len(parts) == 0 {
		return s
	}
	s.ID = parts[0]
	if len(parts) > 1 {
		s.Status = parts[1]
	}
	if len(parts) > 2 {
		s.CircuitID = parts[2]
	}
	next := 3
	if len(parts) > 3 && !strings.Contains(parts[3], "=") {
		s.Target, s.TargetPort = splitTarget(parts[3])
		next = 4
	}
	for _, field := range parts[next:] {
		k, v, ok := strings.Cut(field, "=")
		if !ok {
			continue
		}
		switch k {
		case "PURPOSE":
			s.Purpose = v
		case "SOURCE_ADDR":
			s.SourceAddr = v
		case "REASON":
			s.Reason = safeToken(v, 40)
		case "REMOTE_REASON":
			s.RemoteReason = safeToken(v, 40)
		case "ISO_FIELDS":
			s.ISOFields = safeList(v, 80)
		case "SESSION_GROUP":
			s.SessionGroup = safeToken(v, 20)
		case "NYM_EPOCH":
			s.NymEpoch = safeToken(v, 20)
		case "CLIENT_PROTOCOL":
			s.ClientProtocol = safeToken(v, 32)
		case "SOCKS_USERNAME":
			// Threats: the value can be a credential. Record presence only.
			if strings.Trim(v, `"`) != "" {
				s.SocksUser = true
			}
		}
	}
	return s
}

func splitTarget(target string) (host, port string) {
	if host, port, err := net.SplitHostPort(target); err == nil {
		return host, port
	}
	if h, p, ok := strings.Cut(target, ":"); ok && !strings.Contains(h, ":") {
		return h, p
	}
	return target, ""
}

func parseGuardLine(line string) GuardInfo {
	var g GuardInfo
	parts := strings.Fields(line)
	if len(parts) == 0 {
		return g
	}
	hop := parseHop(parts[0])
	g.Fingerprint = hop.Fingerprint
	g.Nickname = hop.Nickname
	if g.Nickname == "" && len(parts) > 1 && !strings.Contains(parts[1], "=") {
		g.Nickname = parts[1]
	}
	if len(parts) > 2 {
		g.Status = parts[2:]
	}
	return g
}

func splitComma(s string) []string {
	if s == "" {
		return nil
	}
	return strings.Split(s, ",")
}

// ParseRelayStatus parses the router-status lines Tor returns for ns/id and ns/name.
func ParseRelayStatus(body string) (Relay, bool) {
	var r Relay
	var b strings.Builder
	for _, line := range strings.Split(body, "\n") {
		line = strings.TrimSpace(line)
		if line == "" {
			continue
		}
		b.WriteString(line)
		b.WriteByte('\n')
		fields := strings.Fields(line)
		if len(fields) == 0 {
			continue
		}
		switch fields[0] {
		case "r":
			// r nick identity digest YYYY-MM-DD HH:MM:SS IP ORPort DirPort
			if len(fields) >= 9 {
				r.Nickname = fields[1]
				r.Fingerprint = decodeIdentity(fields[2])
				r.Published = fields[4] + " " + fields[5]
				r.Address = fields[6]
				r.ORPort, _ = strconv.Atoi(fields[7])
				r.DirPort, _ = strconv.Atoi(fields[8])
			}
		case "s":
			r.Flags = append([]string(nil), fields[1:]...)
		case "w":
			for _, f := range fields[1:] {
				if v, ok := strings.CutPrefix(f, "Bandwidth="); ok {
					r.Bandwidth = v
				}
			}
		}
	}
	r.Raw = strings.TrimSuffix(b.String(), "\n")
	if r.Nickname == "" && r.Fingerprint == "" {
		return Relay{}, false
	}
	return r, true
}

func decodeIdentity(b64 string) string {
	raw, err := base64.StdEncoding.DecodeString(b64)
	if err != nil || len(raw) != 20 {
		raw, err = base64.RawStdEncoding.DecodeString(b64)
		if err != nil || len(raw) != 20 {
			return ""
		}
	}
	return strings.ToUpper(hex.EncodeToString(raw))
}

// ParseBootstrap reads a status/bootstrap-phase value.
func ParseBootstrap(raw string) (progress int, tag, summary string) {
	progress = -1
	for _, field := range scanFields(raw) {
		k, v, ok := strings.Cut(field, "=")
		if !ok {
			continue
		}
		switch k {
		case "PROGRESS":
			if n, err := strconv.Atoi(v); err == nil {
				progress = n
			}
		case "TAG":
			tag = v
		case "SUMMARY":
			summary = v
		}
	}
	return progress, tag, summary
}

// ParseListeners splits a net/listeners value into address strings.
func ParseListeners(body string) []string {
	var out []string
	for _, line := range strings.Split(body, "\n") {
		for _, part := range strings.Split(line, ",") {
			part = strings.TrimSpace(part)
			part = strings.Trim(part, `"`)
			if part != "" {
				out = append(out, part)
			}
		}
	}
	return out
}

func scanFields(s string) []string {
	var out []string
	i := 0
	for i < len(s) {
		for i < len(s) && s[i] == ' ' {
			i++
		}
		if i >= len(s) {
			break
		}
		start := i
		for i < len(s) && s[i] != ' ' && s[i] != '=' {
			i++
		}
		if i < len(s) && s[i] == '=' {
			i++
			if i < len(s) && s[i] == '"' {
				i++
				for i < len(s) && s[i] != '"' {
					i++
				}
				if i < len(s) {
					i++
				}
			} else {
				for i < len(s) && s[i] != ' ' {
					i++
				}
			}
		}
		out = append(out, unquoteField(s[start:i]))
	}
	return out
}

func unquoteField(field string) string {
	k, v, ok := strings.Cut(field, "=")
	if !ok {
		return field
	}
	v = strings.Trim(v, `"`)
	return k + "=" + v
}

// ParseORConn parses one orconn-status line.
func ParseORConn(line string) ORConn {
	var o ORConn
	parts := strings.Fields(line)
	if len(parts) == 0 {
		return o
	}
	o.Target = parts[0]
	if len(parts) > 1 && !strings.Contains(parts[1], "=") {
		o.Status = parts[1]
	}
	for _, p := range parts {
		if v, ok := strings.CutPrefix(p, "ID="); ok {
			o.ID = v
		}
	}
	return o
}

func atoiDefault(s string) int64 {
	n, _ := strconv.ParseInt(strings.TrimSpace(s), 10, 64)
	return n
}

// BuildTimeout is one BUILDTIMEOUT_SET event. Subscribing does not replay
// the current value; this is empty until Tor emits the event.
type BuildTimeout struct {
	TimeoutMS int
	CloseMS   int
	Quantile  string
}

// ParseBuildTimeout reads TIMEOUT_MS, the close timeout, and CUTOFF_QUANTILE.
// CLOSE_MS and CLOSE_TIMEOUT_MS are both accepted.
func ParseBuildTimeout(line string) (BuildTimeout, bool) {
	var bt BuildTimeout
	found := false
	for _, field := range strings.Fields(line) {
		k, v, ok := strings.Cut(field, "=")
		if !ok {
			continue
		}
		switch k {
		case "TIMEOUT_MS":
			if n, err := strconv.Atoi(v); err == nil && n >= 0 {
				bt.TimeoutMS = n
				found = true
			}
		case "CLOSE_MS", "CLOSE_TIMEOUT_MS":
			if n, err := strconv.Atoi(v); err == nil && n >= 0 {
				bt.CloseMS = n
				found = true
			}
		case "CUTOFF_QUANTILE":
			if q := safeDecimal(v); q != "" {
				bt.Quantile = q
				found = true
			}
		}
	}
	return bt, found
}

// EventRecord is one control event with a truncated line.
// Credential fields are removed from Raw and Fields.
type EventRecord struct {
	Type      string            `json:"type"`
	Raw       string            `json:"raw"`
	TimeoutMS int               `json:"timeout_ms,omitempty"`
	CloseMS   int               `json:"close_ms,omitempty"`
	Quantile  string            `json:"quantile,omitempty"`
	Fields    map[string]string `json:"fields,omitempty"`
}

// ParseEvent splits a 650 line. Raw is capped at 400 bytes.
func ParseEvent(line string) EventRecord {
	line = RedactLine(line)
	raw := line
	if len(raw) > 400 {
		raw = raw[:400]
	}
	rest := strings.TrimSpace(strings.TrimPrefix(line, "650"))
	typ, payload, _ := strings.Cut(rest, " ")
	rec := EventRecord{Type: typ, Raw: raw, Fields: eventFields(payload)}
	if strings.EqualFold(typ, "BUILDTIMEOUT_SET") {
		if bt, ok := ParseBuildTimeout(payload); ok {
			rec.TimeoutMS = bt.TimeoutMS
			rec.CloseMS = bt.CloseMS
			rec.Quantile = bt.Quantile
		}
	}
	return rec
}

// RedactLine replaces credential field values. The key is kept so the
// operator can see that a field was present.
func RedactLine(line string) string {
	parts := strings.Fields(line)
	changed := false
	for i, part := range parts {
		k, v, ok := strings.Cut(part, "=")
		if !ok || v == "" || !secretField(k) {
			continue
		}
		parts[i] = k + "=[redacted]"
		changed = true
	}
	if !changed {
		return line
	}
	return strings.Join(parts, " ")
}

func eventFields(payload string) map[string]string {
	out := map[string]string{}
	for _, field := range strings.Fields(payload) {
		k, v, ok := strings.Cut(field, "=")
		if !ok || secretField(k) || len(k) > 40 || len(v) > 80 {
			continue
		}
		out[k] = strings.Trim(v, `"`)
	}
	if len(out) == 0 {
		return nil
	}
	return out
}

func secretField(key string) bool {
	low := strings.ToLower(key)
	if low == "socks_username" {
		return true
	}
	for _, part := range []string{"password", "cookie", "secret"} {
		if strings.Contains(low, part) {
			return true
		}
	}
	return false
}

var onionIDRe = regexp.MustCompile(`^[a-z2-7]{56}$`)

// FilterOnions keeps v3 onion service ids and drops every other line.
// A line that is not 56 base32 characters is not returned.
func FilterOnions(body string) []string {
	var out []string
	seen := map[string]bool{}
	for _, line := range strings.Split(body, "\n") {
		line = strings.TrimSpace(strings.ToLower(line))
		line = strings.TrimSuffix(line, ".onion")
		if !onionIDRe.MatchString(line) {
			continue
		}
		addr := line + ".onion"
		if seen[addr] {
			continue
		}
		seen[addr] = true
		out = append(out, addr)
		if len(out) >= 64 {
			break
		}
	}
	return out
}

func countNonEmpty(v string) int {
	n := 0
	for _, line := range strings.Split(v, "\n") {
		line = strings.TrimSpace(line)
		line = strings.Trim(line, `"`)
		if line != "" {
			n++
		}
	}
	return n
}

func safeToken(v string, max int) string {
	v = strings.Trim(v, `"`)
	if v == "" || len(v) > max {
		return ""
	}
	for _, r := range v {
		if !tokenRune(r) {
			return ""
		}
	}
	return v
}

func safeList(v string, max int) string {
	v = strings.Trim(v, `"`)
	if v == "" || len(v) > max {
		return ""
	}
	for _, r := range v {
		if r != ',' && !tokenRune(r) {
			return ""
		}
	}
	return v
}

func safeDecimal(v string) string {
	v = strings.Trim(v, `"`)
	if v == "" || len(v) > 16 {
		return ""
	}
	for _, r := range v {
		if (r < '0' || r > '9') && r != '.' {
			return ""
		}
	}
	return v
}

func tokenRune(r rune) bool {
	return (r >= 'A' && r <= 'Z') || (r >= 'a' && r <= 'z') || (r >= '0' && r <= '9') || r == '_'
}
