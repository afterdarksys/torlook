package analyze

import (
	"bytes"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"strings"
	"testing"
	"time"

	"github.com/afterdarksys/torlook/internal/tor"
)

func TestInspectClean(t *testing.T) {
	rep := Inspect(Snapshot{BootstrapProgress: -1}, time.Now())
	if rep.Level != "none" || rep.Score != 0 {
		t.Fatalf("level %s score %d", rep.Level, rep.Score)
	}
	if len(rep.Findings) != 0 {
		t.Fatalf("findings: %+v", rep.Findings)
	}
}

func TestInspectShortGeneralCircuit(t *testing.T) {
	rep := Inspect(Snapshot{
		BootstrapProgress: -1,
		Circuits: []tor.CircuitInfo{{
			ID:      "7",
			Status:  "BUILT",
			Purpose: "GENERAL",
			Hops:    []tor.Hop{{Fingerprint: fp(1)}, {Fingerprint: fp(2)}},
		}},
	}, time.Now())
	f := mustFinding(t, rep, "circuit-short")
	if f.Severity != "high" || rep.Level != "high" || rep.Score != 3 {
		t.Fatalf("level %s score %d finding %+v", rep.Level, rep.Score, f)
	}
}

func TestInspectHiddenServiceCircuitNotShort(t *testing.T) {
	rep := Inspect(Snapshot{
		BootstrapProgress: -1,
		Circuits: []tor.CircuitInfo{{
			ID:      "8",
			Status:  "BUILT",
			Purpose: "HS_CLIENT_REND",
			Hops:    []tor.Hop{{Fingerprint: fp(1)}},
		}},
	}, time.Now())
	if hasID(rep, "circuit-short") {
		t.Fatal("hidden-service circuit flagged as short")
	}
}

func TestInspectNullAuthAndListeners(t *testing.T) {
	rep := Inspect(Snapshot{
		AuthMethod:        "null",
		BootstrapProgress: 100,
		Listeners: map[string][]string{
			"socks":   {"127.0.0.1:9050", "0.0.0.0:9050"},
			"control": {"[::1]:9051"},
			"dns":     {"unix:/tmp/tor-dns"},
			"or":      {"192.0.2.10:9001"},
		},
	}, time.Now())
	if mustFinding(t, rep, "control-null-auth").Severity != "high" {
		t.Fatal("null auth")
	}
	socks := mustFinding(t, rep, "listener-socks")
	if socks.Severity != "high" || !strings.Contains(socks.Subject, "0.0.0.0:9050") {
		t.Fatalf("%+v", socks)
	}
	or := mustFinding(t, rep, "listener-or")
	if or.Severity != "info" {
		t.Fatalf("or listener %+v", or)
	}
	if rep.Level != "high" {
		t.Fatal(rep.Level)
	}
}

func TestInspectLoopbackNotExposed(t *testing.T) {
	for _, addr := range []string{"127.0.0.1:9050", "[::1]:9050", "localhost:9050", "unix:/var/run/tor.sock", "/var/run/tor.sock"} {
		if ExposedListener(addr) {
			t.Fatalf("exposed %s", addr)
		}
	}
	for _, addr := range []string{"0.0.0.0:9050", "192.0.2.1:9050", "not-an-ip:9050"} {
		if !ExposedListener(addr) {
			t.Fatalf("not exposed %s", addr)
		}
	}
}

func TestInspectSafeLoggingAndCleartext(t *testing.T) {
	rep := Inspect(Snapshot{
		BootstrapProgress: -1,
		SafeLogging:       "0",
		Streams: []tor.StreamInfo{
			{ID: "1", Status: "SUCCEEDED", CircuitID: "4", Target: "example.com", TargetPort: "80", Purpose: "USER"},
			{ID: "2", Status: "SUCCEEDED", CircuitID: "4", Target: "example.com", TargetPort: "443", Purpose: "USER"},
			{ID: "3", Status: "SUCCEEDED", CircuitID: "4", TargetPort: "80", Purpose: "DNS_REQUEST"},
			{ID: "4", Status: "SUCCEEDED", CircuitID: "0", TargetPort: "443", Purpose: "USER"},
		},
	}, time.Now())
	if mustFinding(t, rep, "safelogging-off").Severity != "medium" {
		t.Fatal("safelogging")
	}
	if mustFinding(t, rep, "stream-cleartext").Subject != "stream 1" {
		t.Fatal("cleartext subject")
	}
	if mustFinding(t, rep, "stream-unattached").Severity != "medium" {
		t.Fatal("unattached")
	}
	if strings.Count(findingIDs(rep), "stream-cleartext") != 1 {
		t.Fatal("dns or https stream flagged")
	}
}

func TestInspectExitReuse(t *testing.T) {
	exit := fp(9)
	var circuits []tor.CircuitInfo
	for i := 0; i < 4; i++ {
		circuits = append(circuits, tor.CircuitInfo{
			ID:      string(rune('a' + i)),
			Status:  "BUILT",
			Purpose: "GENERAL",
			Hops:    []tor.Hop{{Fingerprint: fp(i + 1)}, {Fingerprint: fp(i + 2)}, {Fingerprint: exit}},
		})
	}
	rep := Inspect(Snapshot{BootstrapProgress: -1, Circuits: circuits}, time.Now())
	f := mustFinding(t, rep, "exit-reuse")
	if f.Subject != exit || f.Severity != "low" {
		t.Fatalf("%+v", f)
	}

	rep = Inspect(Snapshot{BootstrapProgress: -1, Circuits: circuits[:3]}, time.Now())
	if hasID(rep, "exit-reuse") {
		t.Fatal("reuse flagged below 4 circuits")
	}
}

func TestInspectGuards(t *testing.T) {
	rep := Inspect(Snapshot{
		BootstrapProgress: -1,
		Guards: []tor.GuardInfo{
			{Fingerprint: fp(1), Nickname: "gone", Consensus: "missing"},
			{Fingerprint: fp(2), Nickname: "bad", Consensus: "in", Flags: []string{"Exit", "BadExit"}},
			{Fingerprint: fp(3), Nickname: "mid", Consensus: "in", Flags: []string{"Exit", "Valid"}, Status: []string{"down"}},
		},
	}, time.Now())
	if mustFinding(t, rep, "guard-missing").Severity != "medium" {
		t.Fatal("missing")
	}
	if mustFinding(t, rep, "guard-badexit").Severity != "medium" {
		t.Fatal("badexit")
	}
	if !hasSubject(rep, "guard-flag", "guard mid") || mustFinding(t, rep, "guard-flag").Severity != "low" {
		t.Fatal("flag")
	}
	if mustFinding(t, rep, "guard-status").Severity != "low" {
		t.Fatal("status")
	}

	rep = Inspect(Snapshot{
		UseBridges:        true,
		BootstrapProgress: -1,
		Guards:            []tor.GuardInfo{{Nickname: "bridge", Consensus: "missing"}},
	}, time.Now())
	if hasID(rep, "guard-missing") {
		t.Fatal("bridge guard flagged")
	}
}

func TestInspectBootstrapSkippedWhenDisabled(t *testing.T) {
	rep := Inspect(Snapshot{
		DisableNetwork:    true,
		BootstrapProgress: 0,
		ORPort:            "9001",
	}, time.Now())
	if hasID(rep, "bootstrap-incomplete") {
		t.Fatal("bootstrap flagged while network is disabled")
	}
	if mustFinding(t, rep, "network-disabled").Severity != "info" {
		t.Fatal("network")
	}
	if mustFinding(t, rep, "orport-set").Severity != "info" {
		t.Fatal("orport")
	}
	if rep.Level != "none" || rep.Score != 0 {
		t.Fatalf("info changed level %s score %d", rep.Level, rep.Score)
	}
	if hasID(rep, "network-down") {
		t.Fatal("network-down while DisableNetwork is set")
	}
}

func TestInspectDirAndEstablished(t *testing.T) {
	now := time.Date(2026, 1, 2, 0, 0, 0, 0, time.UTC)
	old := now.Add(-2 * time.Hour).Format("2006-01-02T15:04:05")
	future := now.Add(time.Hour).Format(time.RFC3339)
	rep := Inspect(Snapshot{
		BootstrapProgress:  100,
		EnoughDirInfo:      "0",
		CircuitEstablished: "0",
		Circuits: []tor.CircuitInfo{
			{ID: "1", Status: "BUILT", Purpose: "GENERAL", TimeCreated: old, Hops: three(1)},
			{ID: "2", Status: "BUILT", Purpose: "GENERAL", TimeCreated: future, Hops: three(2)},
			{ID: "3", Status: "BUILT", Purpose: "GENERAL", Hops: []tor.Hop{{Fingerprint: fp(1)}, {Fingerprint: fp(1)}, {Fingerprint: fp(3)}}},
		},
	}, now)
	if mustFinding(t, rep, "dir-info").Severity != "low" {
		t.Fatal("dir")
	}
	if mustFinding(t, rep, "no-circuit-established").Severity != "low" {
		t.Fatal("established")
	}
	if mustFinding(t, rep, "circuit-old").Subject != "circuit 1" {
		t.Fatal("old")
	}
	if mustFinding(t, rep, "circuit-repeat").Severity != "medium" {
		t.Fatal("repeat")
	}
	if strings.Contains(findingIDs(rep), "circuit 2") && hasSubject(rep, "circuit-old", "circuit 2") {
		t.Fatal("future circuit flagged old")
	}
}

func TestInspectFailedAndNoGeneral(t *testing.T) {
	var circuits []tor.CircuitInfo
	for i := 0; i < 6; i++ {
		circuits = append(circuits, tor.CircuitInfo{ID: string(rune('1' + i)), Status: "FAILED", Purpose: "GENERAL"})
	}
	rep := Inspect(Snapshot{BootstrapProgress: 100, Circuits: circuits}, time.Now())
	if mustFinding(t, rep, "circuits-failed").Severity != "info" {
		t.Fatal("failed")
	}
	if mustFinding(t, rep, "no-general-circuits").Severity != "info" {
		t.Fatal("no general")
	}
	if hasID(rep, "circuit-timeouts") {
		t.Fatal("empty failure reasons counted as timeouts")
	}
}

func TestScoreCap(t *testing.T) {
	s := Snapshot{AuthMethod: "null", SafeLogging: "0", BootstrapProgress: 50}
	for i := 0; i < 8; i++ {
		s.Listeners = map[string][]string{"socks": {"0.0.0.0:9050", "192.0.2.2:9050", "192.0.2.3:9050"}}
	}
	rep := Inspect(s, time.Now())
	if rep.Score != 10 || rep.Level != "high" {
		t.Fatalf("level %s score %d", rep.Level, rep.Score)
	}
}

func TestInspectCircuitTimeouts(t *testing.T) {
	now := time.Date(2026, 6, 1, 12, 0, 0, 0, time.UTC)
	rep := Inspect(Snapshot{
		BootstrapProgress: -1,
		Circuits: []tor.CircuitInfo{
			failedGeneral("1", "TIMEOUT"),
			failedGeneral("2", "TIMEOUT"),
			failedGeneral("3", "TIMEOUT"),
			failedGeneral("4", "DONE"),
		},
	}, now)
	f := mustFinding(t, rep, "circuit-timeouts")
	if f.Severity != "low" || rep.Level != "low" || rep.Score != 1 {
		t.Fatalf("level %s score %d finding %+v", rep.Level, rep.Score, f)
	}
	if f.Detail != "3 of 4 failed general circuits timed out." {
		t.Fatal(f.Detail)
	}
	if hasID(rep, "circuits-failed") {
		t.Fatal("circuits-failed below the threshold")
	}
	if len(rep.Reasons) != 2 || rep.Reasons[0].Reason != "DONE" || rep.Reasons[1].Count != 3 {
		t.Fatalf("reasons %+v", rep.Reasons)
	}

	rep = Inspect(Snapshot{
		BootstrapProgress: -1,
		Circuits:          []tor.CircuitInfo{failedGeneral("1", "TIMEOUT"), failedGeneral("2", "TIMEOUT")},
	}, now)
	if hasID(rep, "circuit-timeouts") {
		t.Fatal("two timeouts flagged")
	}

	rep = Inspect(Snapshot{
		BootstrapProgress: -1,
		Circuits: []tor.CircuitInfo{
			failedGeneral("1", "TIMEOUT"),
			failedGeneral("2", "TIMEOUT"),
			failedGeneral("3", "DONE"),
			failedGeneral("4", "DONE"),
			failedGeneral("5", "DONE"),
		},
	}, now)
	if hasID(rep, "circuit-timeouts") {
		t.Fatal("timeouts are not the majority")
	}
}

func TestInspectVersionLivenessAndConsensus(t *testing.T) {
	now := time.Date(2026, 6, 1, 12, 0, 0, 0, time.UTC)
	rep := Inspect(Snapshot{BootstrapProgress: -1, VersionStatus: "obsolete"}, now)
	f := mustFinding(t, rep, "version-old")
	if f.Severity != "medium" || f.Detail != "Tor reports this version as obsolete." || rep.Level != "medium" {
		t.Fatalf("%+v level %s", f, rep.Level)
	}
	rep = Inspect(Snapshot{BootstrapProgress: -1, VersionStatus: "unrecommended"}, now)
	if mustFinding(t, rep, "version-old").Detail != "Tor reports this version as unrecommended." {
		t.Fatal("unrecommended")
	}
	rep = Inspect(Snapshot{BootstrapProgress: -1, VersionStatus: "old"}, now)
	f = mustFinding(t, rep, "version-old")
	if f.Severity != "low" || f.Detail != "Tor reports this version as old." || rep.Level != "low" || rep.Score != 1 {
		t.Fatalf("%+v level %s score %d", f, rep.Level, rep.Score)
	}
	for _, status := range []string{"recommended", "new", "new in series", "unknown", ""} {
		rep = Inspect(Snapshot{BootstrapProgress: -1, VersionStatus: status}, now)
		if hasID(rep, "version-old") || rep.Level != "none" {
			t.Fatalf("status %q level %s findings %+v", status, rep.Level, rep.Findings)
		}
	}

	rep = Inspect(Snapshot{BootstrapProgress: -1, NetworkLiveness: "down"}, now)
	f = mustFinding(t, rep, "network-down")
	if f.Severity != "medium" || rep.Level != "medium" || rep.Score != 2 {
		t.Fatalf("%+v level %s score %d", f, rep.Level, rep.Score)
	}
	rep = Inspect(Snapshot{BootstrapProgress: -1, DisableNetwork: true, NetworkLiveness: "down"}, now)
	if hasID(rep, "network-down") || rep.Level != "none" {
		t.Fatalf("disabled network %+v", rep.Findings)
	}
	if liveness(" DOWN ") != "down" || liveness("Up") != "up" || liveness("maybe") != "" {
		t.Fatal("liveness")
	}

	rep = Inspect(Snapshot{BootstrapProgress: -1, ConsensusValidUntil: "2026-06-01 11:00:00", ConsensusFreshUntil: "2026-06-01 10:00:00"}, now)
	f = mustFinding(t, rep, "consensus-stale")
	if f.Severity != "medium" || hasID(rep, "consensus-not-fresh") || !strings.Contains(f.Detail, "2026-06-01 11:00:00") {
		t.Fatalf("%+v", rep.Findings)
	}
	rep = Inspect(Snapshot{BootstrapProgress: -1, ConsensusFreshUntil: "2026-06-01 11:00:00", ConsensusValidUntil: "2026-06-01 13:00:00"}, now)
	f = mustFinding(t, rep, "consensus-not-fresh")
	if f.Severity != "info" || rep.Level != "none" || rep.Score != 0 || hasID(rep, "consensus-stale") {
		t.Fatalf("level %s score %d %+v", rep.Level, rep.Score, rep.Findings)
	}
	rep = Inspect(Snapshot{BootstrapProgress: -1, ConsensusValidUntil: "2026-06-01 12:00:00"}, now)
	if hasID(rep, "consensus-stale") || hasID(rep, "consensus-not-fresh") {
		t.Fatal("valid-until equal to now is stale")
	}
	rep = Inspect(Snapshot{BootstrapProgress: -1, ConsensusValidUntil: "not-a-time", ConsensusFreshUntil: "also-not"}, now)
	if hasID(rep, "consensus-stale") || hasID(rep, "consensus-not-fresh") {
		t.Fatal("unparsable consensus time flagged")
	}
}

func TestInspectBootstrapTag(t *testing.T) {
	rep := Inspect(Snapshot{BootstrapProgress: 45, BootstrapTag: "TAG", BootstrapSummary: "summary"}, time.Now())
	f := mustFinding(t, rep, "bootstrap-incomplete")
	if f.Detail != "Bootstrap progress is 45, tag TAG (summary)." {
		t.Fatal(f.Detail)
	}
}

func TestInspectConfluxAndOnionService(t *testing.T) {
	now := time.Date(2026, 6, 1, 12, 0, 0, 0, time.UTC)
	rep := Inspect(Snapshot{
		BootstrapProgress: -1,
		Circuits: []tor.CircuitInfo{
			{ID: "b", Status: "BUILT", Purpose: "GENERAL", ConfluxID: "set1", Hops: three(1)},
			{ID: "a", Status: "BUILT", Purpose: "GENERAL", ConfluxID: "set1", Hops: three(2)},
			{ID: "9", Status: "BUILT", Purpose: "HS_CLIENT_REND", ConfluxID: "zset", Hops: three(3)},
			{ID: "2", Status: "BUILT", Purpose: "HS_CLIENT_REND", ConfluxID: "zset", Hops: three(4)},
			{ID: "only", Status: "BUILT", Purpose: "GENERAL", ConfluxID: "solo", Hops: three(5)},
		},
	}, now)
	if len(rep.Conflux) != 2 || rep.Conflux[0].ID != "set1" || rep.Conflux[1].ID != "zset" {
		t.Fatalf("order %+v", rep.Conflux)
	}
	f := mustFinding(t, rep, "conflux-set")
	if f.Severity != "info" || f.Subject != "set1" || f.Detail != "Circuits a, b share this conflux id." {
		t.Fatalf("%+v", f)
	}
	if !hasSubject(rep, "conflux-set", "zset") {
		t.Fatal("missing second set")
	}
	if rep.Level != "none" || rep.Score != 0 {
		t.Fatalf("info changed level %s score %d", rep.Level, rep.Score)
	}

	rep = Inspect(Snapshot{
		BootstrapProgress: -1,
		Circuits:          []tor.CircuitInfo{{ID: "1", Status: "BUILT", ConfluxID: "solo", Hops: three(1)}},
	}, now)
	if hasID(rep, "conflux-set") || len(rep.Conflux) != 0 {
		t.Fatal("single conflux leg flagged")
	}

	rep = Inspect(Snapshot{
		BootstrapProgress: -1,
		Circuits: []tor.CircuitInfo{
			{ID: "1", Status: "FAILED", Purpose: "HS_SERVICE_INTRO"},
			{ID: "2", Status: "FAILED", Purpose: "HS_SERVICE_REND", Reason: "TIMEOUT"},
			{ID: "3", Status: "FAILED", Purpose: "HS_CLIENT_INTRO", Reason: "TIMEOUT"},
		},
	}, now)
	f = mustFinding(t, rep, "hs-service-failed")
	if f.Severity != "info" || f.Detail != "Failed onion-service circuits: NONE 1, TIMEOUT 1." {
		t.Fatalf("%+v", f)
	}
	if rep.Level != "none" || rep.Score != 0 {
		t.Fatalf("level %s score %d", rep.Level, rep.Score)
	}
}

func TestInspectPurposeMixAndServices(t *testing.T) {
	now := time.Date(2026, 6, 1, 12, 0, 0, 0, time.UTC)
	onion := strings.Repeat("a", 56) + ".onion"
	rep := Inspect(Snapshot{
		BootstrapProgress: -1,
		Circuits: []tor.CircuitInfo{
			{ID: "1", Status: "BUILT", Purpose: "GENERAL", Hops: three(1)},
			{ID: "2", Status: "BUILT", Purpose: "", Hops: three(2)},
			{ID: "3", Status: "BUILT", Purpose: "DNS_REQUEST", Hops: three(3)},
			{ID: "4", Status: "BUILT", Purpose: "DIR_FETCH", Hops: three(4)},
			{ID: "5", Status: "BUILT", Purpose: "HS_CLIENT_INTRO", Hops: three(5)},
			{ID: "6", Status: "BUILT", Purpose: "HS_SERVICE_REND", Hops: three(6)},
			{ID: "7", Status: "BUILT", Purpose: "MEASURE", Hops: three(7)},
		},
		Streams: []tor.StreamInfo{
			{ID: "1", Purpose: "USER"},
			{ID: "2", Purpose: ""},
			{ID: "3", Purpose: "GENERAL"},
			{ID: "4", Purpose: "DNS"},
		},
		UseBridges:   true,
		BridgeCount:  2,
		OnionCurrent: []string{onion},
	}, now)
	if rep.CircuitMix == nil || rep.CircuitMix.User != 2 || rep.CircuitMix.DNS != 1 || rep.CircuitMix.Directory != 1 || rep.CircuitMix.OnionClient != 1 || rep.CircuitMix.OnionService != 1 || rep.CircuitMix.Other != 1 {
		t.Fatalf("circuit mix %+v", rep.CircuitMix)
	}
	if rep.StreamMix == nil || rep.StreamMix.User != 2 || rep.StreamMix.Other != 1 || rep.StreamMix.DNS != 1 {
		t.Fatalf("stream mix %+v", rep.StreamMix)
	}
	if rep.Services == nil || !rep.Services.UseBridges || rep.Services.Bridges != 2 || rep.Services.HiddenServiceDirs != 0 {
		t.Fatalf("services %+v", rep.Services)
	}
	raw, err := json.Marshal(rep)
	if err != nil {
		t.Fatal(err)
	}
	text := string(raw)
	for _, banned := range []string{"192.0.2.55", "obfs4", "/var/lib/tor", "hunter2", "alice"} {
		if strings.Contains(text, banned) {
			t.Fatalf("report contains %s", banned)
		}
	}
	if !strings.Contains(text, `"bridges":2`) || !strings.Contains(text, onion) || !strings.Contains(text, `"hidden_service_dirs":0`) {
		t.Fatal(text)
	}

	empty := Inspect(Snapshot{BootstrapProgress: -1}, now)
	if empty.Services != nil || empty.CircuitMix != nil || empty.StreamMix != nil {
		t.Fatal("empty snapshot published protocol blocks")
	}
	raw, err = json.Marshal(empty)
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(string(raw), "services") || strings.Contains(string(raw), "circuit_mix") {
		t.Fatal(string(raw))
	}
}

func TestAnnotateExits(t *testing.T) {
	rawID := bytes.Repeat([]byte{0x11}, 20)
	ident := base64.StdEncoding.EncodeToString(rawID)
	body := "r ExitNode " + ident + " " + ident + " 2024-01-02 03:04:05 192.0.2.20 9001 0\n" +
		"s Fast Exit Running Valid\n"
	relay, ok := tor.ParseRelayStatus(body)
	if !ok {
		t.Fatal("relay status")
	}
	known := relay.Fingerprint
	src := &noteSrc{body: body, match: "ns/id/" + known}
	circuits := []tor.CircuitInfo{
		{ID: "hs", Status: "BUILT", Purpose: "HS_CLIENT_REND", Hops: three(1)},
		{ID: "one", Status: "BUILT", Purpose: "GENERAL", Hops: []tor.Hop{{Fingerprint: fp(2)}}},
		{ID: "low", Status: "BUILT", Purpose: "general", Hops: three(3)},
		{ID: "ok", Status: "BUILT", Purpose: "GENERAL", Hops: []tor.Hop{{Fingerprint: fp(4)}, {Fingerprint: fp(5)}, {Fingerprint: known, Nickname: "kept"}}},
	}
	AnnotateExits(src, circuits)
	if circuits[0].Exit != nil || circuits[1].Exit != nil || circuits[2].Exit != nil {
		t.Fatalf("annotated non-exit %+v", circuits)
	}
	if src.calls != 1 || circuits[3].Exit == nil || circuits[3].Exit.Consensus != "in" || circuits[3].Exit.Address != "192.0.2.20" || circuits[3].Exit.Nickname != "kept" {
		t.Fatalf("calls %d exit %+v", src.calls, circuits[3].Exit)
	}

	var many []tor.CircuitInfo
	for i := 0; i < 8; i++ {
		many = append(many, tor.CircuitInfo{ID: fmt.Sprint(i), Status: "BUILT", Purpose: "GENERAL", Hops: three(i + 1)})
	}
	ninth := tor.CircuitInfo{ID: "new", Status: "BUILT", Purpose: "GENERAL", Hops: three(50)}
	again := tor.CircuitInfo{ID: "again", Status: "BUILT", Purpose: "GENERAL", Hops: three(1)}
	many = append(many, ninth, again)
	src = &noteSrc{}
	AnnotateExits(src, many)
	if src.calls != 8 {
		t.Fatalf("lookups %d", src.calls)
	}
	if many[8].Exit != nil {
		t.Fatal("ninth fingerprint annotated")
	}
	if many[9].Exit == nil || many[9].Exit != many[0].Exit {
		t.Fatal("seen fingerprint was not reused")
	}
}

func failedGeneral(id, reason string) tor.CircuitInfo {
	return tor.CircuitInfo{ID: id, Status: "FAILED", Purpose: "GENERAL", Reason: reason}
}

type noteSrc struct {
	body  string
	match string
	calls int
}

func (s *noteSrc) AuthMethod() string                      { return "password" }
func (s *noteSrc) GetCircuits() ([]tor.CircuitInfo, error) { return nil, nil }
func (s *noteSrc) GetStreams() ([]tor.StreamInfo, error)   { return nil, nil }
func (s *noteSrc) GetGuards() ([]tor.GuardInfo, error)     { return nil, nil }
func (s *noteSrc) Conf(string) (string, error)             { return "", nil }
func (s *noteSrc) ControlPasswordSet() (bool, error)       { return true, nil }
func (s *noteSrc) Info(key string) (string, error) {
	s.calls++
	if s.match != "" && key == s.match {
		return s.body, nil
	}
	return "", tor.ErrUnrecognized
}

func three(n int) []tor.Hop {
	return []tor.Hop{{Fingerprint: fp(n)}, {Fingerprint: fp(n + 10)}, {Fingerprint: fp(n + 20)}}
}

func fp(n int) string {
	return fmt.Sprintf("%040x", n)
}

func mustFinding(t *testing.T, rep Report, id string) Finding {
	t.Helper()
	for _, f := range rep.Findings {
		if f.ID == id {
			return f
		}
	}
	t.Fatalf("missing %s in %+v", id, rep.Findings)
	return Finding{}
}

func hasID(rep Report, id string) bool {
	for _, f := range rep.Findings {
		if f.ID == id {
			return true
		}
	}
	return false
}

func hasSubject(rep Report, id, subject string) bool {
	for _, f := range rep.Findings {
		if f.ID == id && f.Subject == subject {
			return true
		}
	}
	return false
}

func findingIDs(rep Report) string {
	var b strings.Builder
	for _, f := range rep.Findings {
		b.WriteString(f.ID)
		b.WriteByte(' ')
		b.WriteString(f.Subject)
		b.WriteByte('\n')
	}
	return b.String()
}
