package analyze

import (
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
