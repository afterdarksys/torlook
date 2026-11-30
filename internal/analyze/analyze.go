package analyze

import (
	"errors"
	"fmt"
	"net"
	"sort"
	"strings"
	"time"

	"github.com/afterdarksys/torlook/internal/tor"
)

// Finding is one observation about the local Tor process.
type Finding struct {
	ID       string `json:"id"`
	Severity string `json:"severity"`
	Subject  string `json:"subject"`
	Detail   string `json:"detail"`
}

// Report is the detector output. Level is the worst severity of low and above.
// Info findings are listed and do not raise the level. Score is capped at 10.
type Report struct {
	Level     string    `json:"level"`
	Score     int       `json:"score"`
	Findings  []Finding `json:"findings"`
	Circuits  int       `json:"circuits"`
	Streams   int       `json:"streams"`
	Guards    int       `json:"guards"`
	Bootstrap int       `json:"bootstrap"`
}

// Snapshot is a point-in-time read of the control port.
type Snapshot struct {
	AuthMethod           string
	CookieAuthentication string
	HasControlPassword   bool
	SafeLogging          string
	DisableNetwork       bool
	UseBridges           bool
	ORPort               string
	BootstrapProgress    int
	BootstrapSummary     string
	CircuitEstablished   string
	EnoughDirInfo        string
	Dormant              bool
	Listeners            map[string][]string
	Circuits             []tor.CircuitInfo
	Streams              []tor.StreamInfo
	Guards               []tor.GuardInfo
}

// Source is the control-port surface the collector uses.
type Source interface {
	AuthMethod() string
	GetCircuits() ([]tor.CircuitInfo, error)
	GetStreams() ([]tor.StreamInfo, error)
	GetGuards() ([]tor.GuardInfo, error)
	Info(string) (string, error)
	Conf(string) (string, error)
	ControlPasswordSet() (bool, error)
}

// Collect reads a snapshot. A circuit listing failure is returned.
// Other missing keys are left zero and skipped by Inspect.
func Collect(src Source) (Snapshot, error) {
	var s Snapshot
	s.BootstrapProgress = -1
	s.AuthMethod = src.AuthMethod()
	var err error
	s.Circuits, err = src.GetCircuits()
	if err != nil {
		return s, err
	}
	s.Streams, _ = src.GetStreams()
	s.Guards, _ = src.GetGuards()

	if v, err := src.Conf("CookieAuthentication"); err == nil {
		s.CookieAuthentication = strings.TrimSpace(v)
	}
	if v, err := src.Conf("SafeLogging"); err == nil {
		s.SafeLogging = strings.TrimSpace(v)
	}
	if v, err := src.Conf("DisableNetwork"); err == nil {
		s.DisableNetwork = strings.TrimSpace(v) == "1"
	}
	if v, err := src.Conf("UseBridges"); err == nil {
		s.UseBridges = strings.TrimSpace(v) == "1"
	}
	if v, err := src.Conf("ORPort"); err == nil {
		s.ORPort = strings.TrimSpace(v)
	}
	if set, err := src.ControlPasswordSet(); err == nil {
		s.HasControlPassword = set
	}
	if raw, err := src.Info("status/bootstrap-phase"); err == nil {
		p, _, sum := tor.ParseBootstrap(raw)
		s.BootstrapProgress = p
		s.BootstrapSummary = sum
	}
	if v, err := src.Info("status/circuit-established"); err == nil {
		s.CircuitEstablished = strings.TrimSpace(v)
	}
	if v, err := src.Info("status/enough-dir-info"); err == nil {
		s.EnoughDirInfo = strings.TrimSpace(v)
	}
	if v, err := src.Info("dormant"); err == nil {
		s.Dormant = strings.TrimSpace(v) == "1"
	}
	s.Listeners = map[string][]string{}
	for _, name := range []string{"socks", "control", "dns", "trans", "natd", "or", "dir"} {
		body, err := src.Info("net/listeners/" + name)
		if err != nil {
			continue
		}
		if addrs := tor.ParseListeners(body); len(addrs) > 0 {
			s.Listeners[name] = addrs
		}
	}
	if !s.UseBridges {
		n := 0
		for i := range s.Guards {
			if n >= 8 || s.Guards[i].Fingerprint == "" {
				continue
			}
			annotateGuard(src, &s.Guards[i])
			n++
		}
	}
	return s, nil
}

func annotateGuard(src Source, g *tor.GuardInfo) {
	body, err := src.Info("ns/id/" + g.Fingerprint)
	if err != nil {
		if errors.Is(err, tor.ErrUnrecognized) {
			g.Consensus = "missing"
			return
		}
		g.Consensus = "unknown"
		return
	}
	relay, ok := tor.ParseRelayStatus(body)
	if !ok {
		g.Consensus = "missing"
		return
	}
	g.Consensus = "in"
	g.Address = relay.Address
	g.ORPort = relay.ORPort
	g.Flags = relay.Flags
	if g.Nickname == "" {
		g.Nickname = relay.Nickname
	}
}

// Inspect turns a snapshot into findings. now is used for circuit age.
func Inspect(s Snapshot, now time.Time) Report {
	rep := Report{
		Findings:  []Finding{},
		Circuits:  len(s.Circuits),
		Streams:   len(s.Streams),
		Guards:    len(s.Guards),
		Bootstrap: s.BootstrapProgress,
	}
	if s.AuthMethod == "null" {
		rep.Findings = append(rep.Findings, Finding{
			ID:       "control-null-auth",
			Severity: "high",
			Subject:  "control port",
			Detail:   "This connection authenticated with no secret. Any local process that can reach the control port can run commands.",
		})
	}
	if s.SafeLogging == "0" {
		rep.Findings = append(rep.Findings, Finding{
			ID:       "safelogging-off",
			Severity: "medium",
			Subject:  "SafeLogging",
			Detail:   "SafeLogging is 0, so Tor writes full addresses to its log.",
		})
	}
	if s.DisableNetwork {
		rep.Findings = append(rep.Findings, Finding{
			ID:       "network-disabled",
			Severity: "info",
			Subject:  "DisableNetwork",
			Detail:   "DisableNetwork is set. Tor will not open new connections.",
		})
	}
	if portEnabled(s.ORPort) {
		rep.Findings = append(rep.Findings, Finding{
			ID:       "orport-set",
			Severity: "info",
			Subject:  "ORPort",
			Detail:   "ORPort is configured (" + oneLine(s.ORPort) + "). This process is willing to be a relay.",
		})
	}
	if !s.DisableNetwork && s.BootstrapProgress >= 0 && s.BootstrapProgress < 100 {
		detail := fmt.Sprintf("Bootstrap progress is %d.", s.BootstrapProgress)
		if s.BootstrapSummary != "" {
			detail = fmt.Sprintf("Bootstrap progress is %d (%s).", s.BootstrapProgress, s.BootstrapSummary)
		}
		rep.Findings = append(rep.Findings, Finding{
			ID:       "bootstrap-incomplete",
			Severity: "medium",
			Subject:  "bootstrap",
			Detail:   detail,
		})
	}
	if s.BootstrapProgress == 100 && s.EnoughDirInfo == "0" {
		rep.Findings = append(rep.Findings, Finding{
			ID:       "dir-info",
			Severity: "low",
			Subject:  "directory",
			Detail:   "Tor reports bootstrap complete and also that it does not have enough directory info.",
		})
	}
	if s.BootstrapProgress == 100 && s.CircuitEstablished == "0" && !s.Dormant && !s.DisableNetwork {
		rep.Findings = append(rep.Findings, Finding{
			ID:       "no-circuit-established",
			Severity: "low",
			Subject:  "circuits",
			Detail:   "Tor reports that no circuit is established.",
		})
	}

	for name, addrs := range s.Listeners {
		severity := "high"
		if name == "or" || name == "dir" {
			severity = "info"
		}
		for _, addr := range addrs {
			if !ExposedListener(addr) {
				continue
			}
			rep.Findings = append(rep.Findings, Finding{
				ID:       "listener-" + name,
				Severity: severity,
				Subject:  name + " " + addr,
				Detail:   listenerDetail(name, addr),
			})
		}
	}

	failed := 0
	builtGeneral := 0
	var built []tor.CircuitInfo
	for _, c := range s.Circuits {
		if strings.EqualFold(c.Status, "FAILED") {
			failed++
		}
		rep.Findings = append(rep.Findings, CircuitNotes(c, now)...)
		if strings.EqualFold(c.Status, "BUILT") && generalPurpose(c.Purpose) && len(c.Hops) >= 3 {
			builtGeneral++
			built = append(built, c)
		}
	}
	if failed > 5 {
		rep.Findings = append(rep.Findings, Finding{
			ID:       "circuits-failed",
			Severity: "info",
			Subject:  "circuits",
			Detail:   fmt.Sprintf("%d circuits are in FAILED.", failed),
		})
	}
	rep.Findings = append(rep.Findings, exitReuse(built)...)
	if builtGeneral == 0 && s.BootstrapProgress == 100 && !s.Dormant && !s.DisableNetwork {
		rep.Findings = append(rep.Findings, Finding{
			ID:       "no-general-circuits",
			Severity: "info",
			Subject:  "circuits",
			Detail:   "Bootstrap is complete and there is no built general circuit.",
		})
	}
	for _, st := range s.Streams {
		rep.Findings = append(rep.Findings, StreamNotes(st)...)
	}
	if !s.UseBridges {
		for _, g := range s.Guards {
			rep.Findings = append(rep.Findings, guardNotes(g)...)
		}
	}

	sort.Slice(rep.Findings, func(i, j int) bool {
		if rank(rep.Findings[i].Severity) != rank(rep.Findings[j].Severity) {
			return rank(rep.Findings[i].Severity) < rank(rep.Findings[j].Severity)
		}
		if rep.Findings[i].ID != rep.Findings[j].ID {
			return rep.Findings[i].ID < rep.Findings[j].ID
		}
		return rep.Findings[i].Subject < rep.Findings[j].Subject
	})
	rep.Level, rep.Score = summarize(rep.Findings)
	return rep
}

// CircuitNotes returns findings for one circuit.
func CircuitNotes(c tor.CircuitInfo, now time.Time) []Finding {
	var out []Finding
	hops := len(c.Hops)
	if hops == 0 {
		hops = len(c.Path)
	}
	if (strings.EqualFold(c.Status, "BUILT") || strings.EqualFold(c.Status, "EXTENDED")) &&
		generalPurpose(c.Purpose) && hops < 3 {
		out = append(out, Finding{
			ID:       "circuit-short",
			Severity: "high",
			Subject:  "circuit " + c.ID,
			Detail:   fmt.Sprintf("Built general circuit has %d hop(s). A general circuit has 3.", hops),
		})
	}
	seen := map[string]int{}
	for _, h := range c.Hops {
		if h.Fingerprint == "" {
			continue
		}
		seen[h.Fingerprint]++
		if seen[h.Fingerprint] == 2 {
			out = append(out, Finding{
				ID:       "circuit-repeat",
				Severity: "medium",
				Subject:  "circuit " + c.ID,
				Detail:   "Fingerprint " + h.Fingerprint + " appears more than once in the path.",
			})
		}
	}
	if generalPurpose(c.Purpose) && strings.EqualFold(c.Status, "BUILT") {
		if t, ok := parseTorTime(c.TimeCreated); ok {
			age := now.Sub(t)
			if age > time.Hour {
				out = append(out, Finding{
					ID:       "circuit-old",
					Severity: "low",
					Subject:  "circuit " + c.ID,
					Detail:   fmt.Sprintf("General circuit has been up for %s.", age.Round(time.Minute)),
				})
			}
		}
	}
	return out
}

// StreamNotes returns findings for one stream.
func StreamNotes(s tor.StreamInfo) []Finding {
	var out []Finding
	if (s.Purpose == "" || s.Purpose == "USER") && cleartextPort(s.TargetPort) {
		out = append(out, Finding{
			ID:       "stream-cleartext",
			Severity: "low",
			Subject:  "stream " + s.ID,
			Detail:   fmt.Sprintf("User stream to %s:%s. That port does not provide TLS.", emptyDash(s.Target), s.TargetPort),
		})
	}
	if s.CircuitID == "0" && (s.Status == "SUCCEEDED" || s.Status == "REMAP") {
		out = append(out, Finding{
			ID:       "stream-unattached",
			Severity: "medium",
			Subject:  "stream " + s.ID,
			Detail:   "Stream is " + s.Status + " and has no circuit.",
		})
	}
	return out
}

func guardNotes(g tor.GuardInfo) []Finding {
	var out []Finding
	label := g.Nickname
	if label == "" {
		label = g.Fingerprint
	}
	if g.Consensus == "missing" {
		out = append(out, Finding{
			ID:       "guard-missing",
			Severity: "medium",
			Subject:  "guard " + label,
			Detail:   "Fingerprint is not in the consensus this Tor has.",
		})
	}
	if hasFlag(g.Flags, "BadExit") {
		out = append(out, Finding{
			ID:       "guard-badexit",
			Severity: "medium",
			Subject:  "guard " + label,
			Detail:   "Consensus flags include BadExit.",
		})
	}
	if g.Consensus == "in" && !hasFlag(g.Flags, "Guard") {
		out = append(out, Finding{
			ID:       "guard-flag",
			Severity: "low",
			Subject:  "guard " + label,
			Detail:   "Consensus flags omit Guard.",
		})
	}
	for _, st := range g.Status {
		switch strings.ToLower(st) {
		case "down", "unusable", "unlisted":
			out = append(out, Finding{
				ID:       "guard-status",
				Severity: "low",
				Subject:  "guard " + label,
				Detail:   "Entry guard status is " + st + ".",
			})
		}
	}
	return out
}

func exitReuse(circuits []tor.CircuitInfo) []Finding {
	if len(circuits) < 4 {
		return nil
	}
	counts := map[string]int{}
	for _, c := range circuits {
		fp := c.Hops[len(c.Hops)-1].Fingerprint
		if fp == "" {
			continue
		}
		counts[fp]++
	}
	var out []Finding
	for fp, n := range counts {
		if n*4 >= len(circuits)*3 {
			out = append(out, Finding{
				ID:       "exit-reuse",
				Severity: "low",
				Subject:  fp,
				Detail:   fmt.Sprintf("%d of %d built general circuits exit through this relay.", n, len(circuits)),
			})
		}
	}
	return out
}

func listenerDetail(name, addr string) string {
	switch name {
	case "socks":
		return "Socks listener " + addr + " is not loopback or a unix socket."
	case "control":
		return "Control listener " + addr + " is not loopback or a unix socket."
	case "dns":
		return "DNS listener " + addr + " is not loopback or a unix socket."
	case "or", "dir":
		return name + " listener " + addr + " is a public address."
	default:
		return name + " listener " + addr + " is not loopback or a unix socket."
	}
}

// ExposedListener reports whether a Tor listener address is reachable
// beyond this host. Unix sockets and loopback addresses are not.
func ExposedListener(raw string) bool {
	s := strings.TrimSpace(strings.Trim(raw, `"`))
	if s == "" || strings.HasPrefix(s, "unix:") || strings.HasPrefix(s, "/") {
		return false
	}
	host := s
	if h, _, err := net.SplitHostPort(s); err == nil {
		host = h
	}
	host = strings.Trim(host, "[]")
	if strings.EqualFold(host, "localhost") {
		return false
	}
	ip := net.ParseIP(host)
	if ip == nil {
		return true
	}
	return !ip.IsLoopback()
}

func summarize(findings []Finding) (string, int) {
	level := "none"
	score := 0
	for _, f := range findings {
		switch f.Severity {
		case "high":
			level = "high"
			score += 3
		case "medium":
			if level != "high" {
				level = "medium"
			}
			score += 2
		case "low":
			if level == "none" {
				level = "low"
			}
			score += 1
		}
	}
	if score > 10 {
		score = 10
	}
	return level, score
}

func rank(severity string) int {
	switch severity {
	case "high":
		return 0
	case "medium":
		return 1
	case "low":
		return 2
	default:
		return 3
	}
}

func generalPurpose(p string) bool {
	return p == "" || p == "GENERAL"
}

func cleartextPort(p string) bool {
	switch p {
	case "21", "23", "25", "80", "110", "143":
		return true
	default:
		return false
	}
}

func hasFlag(flags []string, want string) bool {
	for _, f := range flags {
		if strings.EqualFold(f, want) {
			return true
		}
	}
	return false
}

func portEnabled(v string) bool {
	for _, line := range strings.Split(v, "\n") {
		line = strings.TrimSpace(line)
		if line != "" && line != "0" {
			return true
		}
	}
	return false
}

func oneLine(v string) string {
	v = strings.ReplaceAll(v, "\n", ", ")
	if len(v) > 80 {
		return v[:80]
	}
	return v
}

func emptyDash(s string) string {
	if s == "" {
		return "-"
	}
	return s
}

func parseTorTime(s string) (time.Time, bool) {
	s = strings.TrimSpace(s)
	if s == "" {
		return time.Time{}, false
	}
	for _, layout := range []string{
		"2006-01-02T15:04:05.999999",
		"2006-01-02T15:04:05",
		time.RFC3339Nano,
		time.RFC3339,
	} {
		if t, err := time.Parse(layout, s); err == nil {
			return t.UTC(), true
		}
	}
	return time.Time{}, false
}
