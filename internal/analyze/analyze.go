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
	Level           string        `json:"level"`
	Score           int           `json:"score"`
	Findings        []Finding     `json:"findings"`
	Circuits        int           `json:"circuits"`
	Streams         int           `json:"streams"`
	Guards          int           `json:"guards"`
	Bootstrap       int           `json:"bootstrap"`
	BootstrapTag    string        `json:"bootstrap_tag,omitempty"`
	VersionStatus   string        `json:"version_status,omitempty"`
	NetworkLiveness string        `json:"network_liveness,omitempty"`
	Consensus       *Consensus    `json:"consensus,omitempty"`
	CircuitMix      *PurposeMix   `json:"circuit_mix,omitempty"`
	StreamMix       *PurposeMix   `json:"stream_mix,omitempty"`
	Reasons         []ReasonTally `json:"reasons,omitempty"`
	Exits           []ExitView    `json:"exits,omitempty"`
	Conflux         []ConfluxSet  `json:"conflux,omitempty"`
	Services        *Services     `json:"services,omitempty"`
}

// Consensus is the three times from the local consensus cache.
type Consensus struct {
	ValidAfter string `json:"valid_after,omitempty"`
	FreshUntil string `json:"fresh_until,omitempty"`
	ValidUntil string `json:"valid_until,omitempty"`
}

// PurposeMix counts circuits or streams by what they are for.
type PurposeMix struct {
	User         int `json:"user"`
	DNS          int `json:"dns"`
	Directory    int `json:"directory"`
	OnionClient  int `json:"onion_client"`
	OnionService int `json:"onion_service"`
	Other        int `json:"other"`
}

// ReasonTally is a failure or close reason for one purpose.
type ReasonTally struct {
	Kind         string `json:"kind"`
	Purpose      string `json:"purpose"`
	Reason       string `json:"reason"`
	RemoteReason string `json:"remote_reason,omitempty"`
	Count        int    `json:"count"`
}

// ExitView is one exit used by this client's built general circuits.
type ExitView struct {
	Fingerprint string   `json:"fingerprint"`
	Nickname    string   `json:"nickname,omitempty"`
	Address     string   `json:"address,omitempty"`
	ORPort      int      `json:"orport,omitempty"`
	Flags       []string `json:"flags,omitempty"`
	Consensus   string   `json:"consensus,omitempty"`
	Circuits    int      `json:"circuits"`
	Oldest      string   `json:"oldest,omitempty"`
	AgeSeconds  int64    `json:"age_seconds,omitempty"`
}

// ConfluxSet is two or more circuits that share a conflux id.
type ConfluxSet struct {
	ID       string   `json:"id"`
	Circuits []string `json:"circuits"`
}

// Services is counts for bridges, transports, and onion services on this
// process. Bridge lines, plugin arguments, and service directories are not
// included. Onion addresses are only those created with ADD_ONION on a
// control connection, not HiddenServiceDir services.
type Services struct {
	UseBridges        bool     `json:"use_bridges"`
	Bridges           int      `json:"bridges"`
	Transports        int      `json:"transports"`
	BridgeDigests     int      `json:"bridge_digests"`
	ORConnected       int      `json:"or_connected"`
	OROther           int      `json:"or_other"`
	HiddenServiceDirs int      `json:"hidden_service_dirs"`
	OnionCurrent      []string `json:"onion_current,omitempty"`
	OnionDetached     []string `json:"onion_detached,omitempty"`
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
	BootstrapTag         string
	BootstrapSummary     string
	VersionStatus        string
	NetworkLiveness      string
	ConsensusValidAfter  string
	ConsensusFreshUntil  string
	ConsensusValidUntil  string
	CircuitEstablished   string
	EnoughDirInfo        string
	Dormant              bool
	Listeners            map[string][]string
	Circuits             []tor.CircuitInfo
	Streams              []tor.StreamInfo
	Guards               []tor.GuardInfo
	BridgeCount          int
	TransportCount       int
	BridgeDigests        int
	ORConnected          int
	OROther              int
	OnionCurrent         []string
	OnionDetached        []string
	HiddenServiceDirs    int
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
		p, tag, sum := tor.ParseBootstrap(raw)
		s.BootstrapProgress = p
		s.BootstrapTag = tag
		s.BootstrapSummary = sum
	}
	if v, err := src.Info("status/version/current"); err == nil {
		s.VersionStatus = strings.ToLower(strings.TrimSpace(v))
	}
	if v, err := src.Info("network-liveness"); err == nil {
		s.NetworkLiveness = liveness(v)
	}
	if v, err := src.Info("consensus/valid-after"); err == nil {
		s.ConsensusValidAfter = strings.TrimSpace(v)
	}
	if v, err := src.Info("consensus/fresh-until"); err == nil {
		s.ConsensusFreshUntil = strings.TrimSpace(v)
	}
	if v, err := src.Info("consensus/valid-until"); err == nil {
		s.ConsensusValidUntil = strings.TrimSpace(v)
	}
	if v, err := src.Info("onions/current"); err == nil {
		s.OnionCurrent = tor.FilterOnions(v)
	}
	if v, err := src.Info("onions/detached"); err == nil {
		s.OnionDetached = tor.FilterOnions(v)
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
	AnnotateExits(src, s.Circuits)
	if counts, ok := src.(localCounter); ok {
		if n, err := counts.BridgeCount(); err == nil {
			s.BridgeCount = n
		}
		if n, err := counts.TransportPluginCount(); err == nil {
			s.TransportCount = n
		}
		if n, err := counts.HiddenServiceDirCount(); err == nil {
			s.HiddenServiceDirs = n
		}
		if n, err := counts.BridgeDigestCount(); err == nil {
			s.BridgeDigests = n
		}
		if connected, other, err := counts.ORConnCounts(); err == nil {
			s.ORConnected = connected
			s.OROther = other
		}
	}
	return s, nil
}

// localCounter is implemented by the control client. The methods return
// counts and discard bridge lines, plugin arguments, and service paths.
type localCounter interface {
	BridgeCount() (int, error)
	TransportPluginCount() (int, error)
	HiddenServiceDirCount() (int, error)
	BridgeDigestCount() (int, error)
	ORConnCounts() (connected, other int, err error)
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

func liveness(v string) string {
	switch strings.ToLower(strings.TrimSpace(v)) {
	case "up", "down":
		return strings.ToLower(strings.TrimSpace(v))
	default:
		return ""
	}
}

// AnnotateExits fills Exit on built general circuits of at least three hops.
// At most eight distinct fingerprints are looked up. A fingerprint already
// looked up is reused past that cap. The last hop of a general circuit is a
// public exit, including when UseBridges is set. One-hop and hidden-service
// circuits are left alone.
func AnnotateExits(src Source, circuits []tor.CircuitInfo) {
	notes := map[string]*tor.ExitNote{}
	lookups := 0
	for i := range circuits {
		c := &circuits[i]
		if !strings.EqualFold(c.Status, "BUILT") || !generalPurpose(c.Purpose) || len(c.Hops) < 3 {
			continue
		}
		last := c.Hops[len(c.Hops)-1]
		if last.Fingerprint == "" {
			continue
		}
		if note, ok := notes[last.Fingerprint]; ok {
			c.Exit = note
			continue
		}
		if lookups >= 8 {
			continue
		}
		lookups++
		note := &tor.ExitNote{Fingerprint: last.Fingerprint, Nickname: last.Nickname}
		fillExit(src, note)
		notes[last.Fingerprint] = note
		c.Exit = note
	}
}

func fillExit(src Source, e *tor.ExitNote) {
	body, err := src.Info("ns/id/" + e.Fingerprint)
	if err != nil {
		if errors.Is(err, tor.ErrUnrecognized) {
			e.Consensus = "missing"
			return
		}
		e.Consensus = "unknown"
		return
	}
	relay, ok := tor.ParseRelayStatus(body)
	if !ok {
		e.Consensus = "missing"
		return
	}
	e.Consensus = "in"
	e.Address = relay.Address
	e.ORPort = relay.ORPort
	e.Flags = relay.Flags
	if e.Nickname == "" {
		e.Nickname = relay.Nickname
	}
}

// Inspect turns a snapshot into findings. now is used for circuit age.
func Inspect(s Snapshot, now time.Time) Report {
	rep := Report{
		Findings:        []Finding{},
		Circuits:        len(s.Circuits),
		Streams:         len(s.Streams),
		Guards:          len(s.Guards),
		Bootstrap:       s.BootstrapProgress,
		BootstrapTag:    s.BootstrapTag,
		VersionStatus:   s.VersionStatus,
		NetworkLiveness: s.NetworkLiveness,
		Reasons:         tallyReasons(s),
		Exits:           exitViews(s.Circuits, now),
		Conflux:         confluxSets(s.Circuits),
		Services:        servicesFrom(s),
	}
	if s.ConsensusValidAfter != "" || s.ConsensusFreshUntil != "" || s.ConsensusValidUntil != "" {
		rep.Consensus = &Consensus{
			ValidAfter: s.ConsensusValidAfter,
			FreshUntil: s.ConsensusFreshUntil,
			ValidUntil: s.ConsensusValidUntil,
		}
	}
	if len(s.Circuits) > 0 {
		mix := circuitMix(s.Circuits)
		rep.CircuitMix = &mix
	}
	if len(s.Streams) > 0 {
		mix := streamMix(s.Streams)
		rep.StreamMix = &mix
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
		rep.Findings = append(rep.Findings, Finding{
			ID:       "bootstrap-incomplete",
			Severity: "medium",
			Subject:  "bootstrap",
			Detail:   bootstrapDetail(s),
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
	rep.Findings = append(rep.Findings, timeoutFinding(s)...)
	rep.Findings = append(rep.Findings, versionFinding(s)...)
	rep.Findings = append(rep.Findings, livenessFinding(s)...)
	rep.Findings = append(rep.Findings, consensusFindings(s, now)...)
	rep.Findings = append(rep.Findings, confluxFindings(rep.Conflux)...)
	rep.Findings = append(rep.Findings, hsServiceFinding(s)...)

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

func bootstrapDetail(s Snapshot) string {
	switch {
	case s.BootstrapTag != "" && s.BootstrapSummary != "":
		return fmt.Sprintf("Bootstrap progress is %d, tag %s (%s).", s.BootstrapProgress, s.BootstrapTag, s.BootstrapSummary)
	case s.BootstrapTag != "":
		return fmt.Sprintf("Bootstrap progress is %d, tag %s.", s.BootstrapProgress, s.BootstrapTag)
	case s.BootstrapSummary != "":
		return fmt.Sprintf("Bootstrap progress is %d (%s).", s.BootstrapProgress, s.BootstrapSummary)
	default:
		return fmt.Sprintf("Bootstrap progress is %d.", s.BootstrapProgress)
	}
}

func timeoutFinding(s Snapshot) []Finding {
	failed := 0
	timeouts := 0
	for _, c := range s.Circuits {
		if !strings.EqualFold(c.Status, "FAILED") || !generalPurpose(c.Purpose) {
			continue
		}
		failed++
		if strings.EqualFold(c.Reason, "TIMEOUT") {
			timeouts++
		}
	}
	if timeouts < 3 || timeouts*2 <= failed {
		return nil
	}
	return []Finding{{
		ID:       "circuit-timeouts",
		Severity: "low",
		Subject:  "circuits",
		Detail:   fmt.Sprintf("%d of %d failed general circuits timed out.", timeouts, failed),
	}}
}

func versionFinding(s Snapshot) []Finding {
	switch s.VersionStatus {
	case "obsolete":
		return []Finding{{
			ID: "version-old", Severity: "medium", Subject: "version",
			Detail: "Tor reports this version as obsolete.",
		}}
	case "unrecommended":
		return []Finding{{
			ID: "version-old", Severity: "medium", Subject: "version",
			Detail: "Tor reports this version as unrecommended.",
		}}
	case "old":
		return []Finding{{
			ID: "version-old", Severity: "low", Subject: "version",
			Detail: "Tor reports this version as old.",
		}}
	default:
		return nil
	}
}

func livenessFinding(s Snapshot) []Finding {
	if s.DisableNetwork || s.NetworkLiveness != "down" {
		return nil
	}
	return []Finding{{
		ID:       "network-down",
		Severity: "medium",
		Subject:  "network",
		Detail:   "Tor reports network-liveness down.",
	}}
}

func consensusFindings(s Snapshot, now time.Time) []Finding {
	valid, validOK := parseTorTime(s.ConsensusValidUntil)
	fresh, freshOK := parseTorTime(s.ConsensusFreshUntil)
	stale := validOK && valid.Before(now)
	if stale {
		return []Finding{{
			ID:       "consensus-stale",
			Severity: "medium",
			Subject:  "consensus",
			Detail:   "Consensus valid-until " + strings.TrimSpace(s.ConsensusValidUntil) + " is past.",
		}}
	}
	if freshOK && fresh.Before(now) {
		return []Finding{{
			ID:       "consensus-not-fresh",
			Severity: "info",
			Subject:  "consensus",
			Detail:   "Consensus fresh-until " + strings.TrimSpace(s.ConsensusFreshUntil) + " is past and valid-until is not.",
		}}
	}
	return nil
}

func confluxSets(circuits []tor.CircuitInfo) []ConfluxSet {
	groups := map[string][]string{}
	var order []string
	for _, c := range circuits {
		if c.ConfluxID == "" {
			continue
		}
		if _, ok := groups[c.ConfluxID]; !ok {
			order = append(order, c.ConfluxID)
		}
		groups[c.ConfluxID] = append(groups[c.ConfluxID], c.ID)
	}
	var out []ConfluxSet
	for _, id := range order {
		ids := append([]string(nil), groups[id]...)
		if len(ids) < 2 {
			continue
		}
		sort.Strings(ids)
		out = append(out, ConfluxSet{ID: id, Circuits: ids})
	}
	return out
}

func confluxFindings(sets []ConfluxSet) []Finding {
	var out []Finding
	for _, set := range sets {
		out = append(out, Finding{
			ID:       "conflux-set",
			Severity: "info",
			Subject:  set.ID,
			Detail:   "Circuits " + strings.Join(set.Circuits, ", ") + " share this conflux id.",
		})
	}
	return out
}

func hsServiceFinding(s Snapshot) []Finding {
	counts := map[string]int{}
	var reasons []string
	for _, c := range s.Circuits {
		if !strings.EqualFold(c.Status, "FAILED") {
			continue
		}
		p := strings.ToUpper(c.Purpose)
		if p != "HS_SERVICE_INTRO" && p != "HS_SERVICE_REND" {
			continue
		}
		reason := c.Reason
		if reason == "" {
			reason = "NONE"
		}
		if counts[reason] == 0 {
			reasons = append(reasons, reason)
		}
		counts[reason]++
	}
	if len(reasons) == 0 {
		return nil
	}
	sort.Strings(reasons)
	parts := make([]string, 0, len(reasons))
	for _, reason := range reasons {
		parts = append(parts, fmt.Sprintf("%s %d", reason, counts[reason]))
	}
	return []Finding{{
		ID:       "hs-service-failed",
		Severity: "info",
		Subject:  "onion service",
		Detail:   "Failed onion-service circuits: " + strings.Join(parts, ", ") + ".",
	}}
}

type tallyKey struct {
	kind    string
	purpose string
	reason  string
	remote  string
}

func tallyReasons(s Snapshot) []ReasonTally {
	counts := map[tallyKey]int{}
	var keys []tallyKey
	add := func(k tallyKey) {
		if counts[k] == 0 {
			keys = append(keys, k)
		}
		counts[k]++
	}
	for _, c := range s.Circuits {
		st := strings.ToUpper(c.Status)
		if c.Reason == "" || (st != "FAILED" && st != "CLOSED") {
			continue
		}
		add(tallyKey{"circuit", c.Purpose, c.Reason, c.RemoteReason})
	}
	for _, st := range s.Streams {
		status := strings.ToUpper(st.Status)
		if st.Reason == "" || (status != "FAILED" && status != "CLOSED") {
			continue
		}
		add(tallyKey{"stream", st.Purpose, st.Reason, st.RemoteReason})
	}
	if len(keys) == 0 {
		return nil
	}
	sort.Slice(keys, func(i, j int) bool {
		a, b := keys[i], keys[j]
		if a.kind != b.kind {
			return a.kind < b.kind
		}
		if a.purpose != b.purpose {
			return a.purpose < b.purpose
		}
		if a.reason != b.reason {
			return a.reason < b.reason
		}
		return a.remote < b.remote
	})
	out := make([]ReasonTally, 0, len(keys))
	for _, k := range keys {
		out = append(out, ReasonTally{
			Kind: k.kind, Purpose: k.purpose, Reason: k.reason,
			RemoteReason: k.remote, Count: counts[k],
		})
	}
	return out
}

func circuitMix(circuits []tor.CircuitInfo) PurposeMix {
	var m PurposeMix
	for _, c := range circuits {
		addPurpose(&m, c.Purpose, true)
	}
	return m
}

func streamMix(streams []tor.StreamInfo) PurposeMix {
	var m PurposeMix
	for _, s := range streams {
		addPurpose(&m, s.Purpose, false)
	}
	return m
}

func addPurpose(m *PurposeMix, p string, circuit bool) {
	if p == "" || p == "USER" || (circuit && p == "GENERAL") {
		m.User++
		return
	}
	u := strings.ToUpper(p)
	switch {
	case strings.HasPrefix(u, "DNS"):
		m.DNS++
	case strings.HasPrefix(u, "DIR"):
		m.Directory++
	case strings.HasPrefix(u, "HS_CLIENT"):
		m.OnionClient++
	case strings.HasPrefix(u, "HS_SERVICE"):
		m.OnionService++
	default:
		m.Other++
	}
}

func exitViews(circuits []tor.CircuitInfo, now time.Time) []ExitView {
	index := map[string]int{}
	var out []ExitView
	for _, c := range circuits {
		if c.Exit == nil || c.Exit.Fingerprint == "" {
			continue
		}
		fp := c.Exit.Fingerprint
		i, ok := index[fp]
		if !ok {
			i = len(out)
			index[fp] = i
			out = append(out, ExitView{
				Fingerprint: fp,
				Nickname:    c.Exit.Nickname,
				Address:     c.Exit.Address,
				ORPort:      c.Exit.ORPort,
				Flags:       c.Exit.Flags,
				Consensus:   c.Exit.Consensus,
			})
		}
		out[i].Circuits++
		out[i].Oldest = olderStamp(out[i].Oldest, c.TimeCreated)
	}
	for i := range out {
		if t, ok := parseTorTime(out[i].Oldest); ok {
			age := now.Sub(t)
			if age >= 0 {
				out[i].AgeSeconds = int64(age / time.Second)
			}
		}
	}
	if len(out) == 0 {
		return nil
	}
	return out
}

func olderStamp(a, b string) string {
	if a == "" {
		return b
	}
	if b == "" {
		return a
	}
	ta, aok := parseTorTime(a)
	tb, bok := parseTorTime(b)
	if aok && bok {
		if tb.Before(ta) {
			return b
		}
		return a
	}
	if b < a {
		return b
	}
	return a
}

func servicesFrom(s Snapshot) *Services {
	if !s.UseBridges && s.BridgeCount == 0 && s.TransportCount == 0 && s.BridgeDigests == 0 &&
		s.ORConnected == 0 && s.OROther == 0 && s.HiddenServiceDirs == 0 &&
		len(s.OnionCurrent) == 0 && len(s.OnionDetached) == 0 {
		return nil
	}
	return &Services{
		UseBridges:        s.UseBridges,
		Bridges:           s.BridgeCount,
		Transports:        s.TransportCount,
		BridgeDigests:     s.BridgeDigests,
		ORConnected:       s.ORConnected,
		OROther:           s.OROther,
		HiddenServiceDirs: s.HiddenServiceDirs,
		OnionCurrent:      s.OnionCurrent,
		OnionDetached:     s.OnionDetached,
	}
}

func parseTorTime(s string) (time.Time, bool) {
	s = strings.TrimSpace(s)
	if s == "" {
		return time.Time{}, false
	}
	for _, layout := range []string{
		"2006-01-02T15:04:05.999999",
		"2006-01-02T15:04:05",
		"2006-01-02 15:04:05",
		time.RFC3339Nano,
		time.RFC3339,
	} {
		if t, err := time.Parse(layout, s); err == nil {
			return t.UTC(), true
		}
	}
	return time.Time{}, false
}
