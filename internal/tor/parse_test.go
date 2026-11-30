package tor

import (
	"encoding/base64"
	"fmt"
	"strings"
	"testing"
)

func TestParseCircuitAndStream(t *testing.T) {
	line := "7 BUILT $AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA~alpha," +
		"$BBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBB~beta," +
		"$CCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCC~gamma " +
		"BUILD_FLAGS=NEED_CAPACITY,IS_INTERNAL PURPOSE=GENERAL TIME_CREATED=2024-01-02T03:04:05.123456"
	c := parseCircuitLine(line)
	if c.ID != "7" || c.Status != "BUILT" || c.Purpose != "GENERAL" {
		t.Fatalf("circuit identity: %+v", c)
	}
	if len(c.Hops) != 3 || c.Hops[2].Nickname != "gamma" || c.Hops[0].Fingerprint != strings.Repeat("A", 40) {
		t.Fatalf("hops: %+v", c.Hops)
	}
	if len(c.BuildFlags) != 2 || c.TimeCreated == "" {
		t.Fatalf("flags/time: %+v", c)
	}

	s := parseStreamLine("4 SUCCEEDED 7 example.com:80 PURPOSE=USER SOURCE_ADDR=127.0.0.1:40000")
	if s.Target != "example.com" || s.TargetPort != "80" || s.CircuitID != "7" || s.Purpose != "USER" {
		t.Fatalf("stream: %+v", s)
	}
	s = parseStreamLine("5 SUCCEEDED 0 [2001:db8::1]:443 PURPOSE=USER")
	if s.Target != "2001:db8::1" || s.TargetPort != "443" {
		t.Fatalf("ipv6 stream: %+v", s)
	}
}

func TestParseRelayStatus(t *testing.T) {
	raw := bytes20(0xab)
	id := base64.StdEncoding.EncodeToString(raw)
	body := "r TestRelay " + id + " " + id + " 2024-01-02 03:04:05 192.0.2.10 9001 0\n" +
		"s Fast Guard Running Stable Valid\n" +
		"w Bandwidth=42\n"
	r, ok := ParseRelayStatus(body)
	if !ok {
		t.Fatal("expected a relay")
	}
	if r.Nickname != "TestRelay" || r.Address != "192.0.2.10" || r.ORPort != 9001 {
		t.Fatalf("relay: %+v", r)
	}
	if r.Fingerprint != strings.ToUpper(hexOf(raw)) {
		t.Fatalf("fingerprint %s", r.Fingerprint)
	}
	if len(r.Flags) != 5 || r.Bandwidth != "42" {
		t.Fatalf("flags/bw: %+v", r)
	}
	if _, ok := ParseRelayStatus("not a status"); ok {
		t.Fatal("expected parse failure")
	}
}

func TestParseBootstrapAndListeners(t *testing.T) {
	p, tag, sum := ParseBootstrap(`NOTICE BOOTSTRAP PROGRESS=45 TAG=conn SUMMARY="Connecting to a relay"`)
	if p != 45 || tag != "conn" || sum != "Connecting to a relay" {
		t.Fatalf("bootstrap %d %s %s", p, tag, sum)
	}
	got := ParseListeners("\"127.0.0.1:9050\"\n\"unix:/tmp/tor.sock\"")
	if len(got) != 2 || got[0] != "127.0.0.1:9050" || got[1] != "unix:/tmp/tor.sock" {
		t.Fatalf("listeners: %#v", got)
	}
}

func TestQueryAndAllow(t *testing.T) {
	kind, v, ok := ParseQuery("$" + strings.Repeat("ab", 20))
	if !ok || kind != "fingerprint" || v != strings.Repeat("AB", 20) {
		t.Fatalf("fp query %s %s %v", kind, v, ok)
	}
	if _, _, ok := ParseQuery("has space"); ok {
		t.Fatal("accepted invalid query")
	}
	if _, _, ok := ParseQuery("drop\nSIGNAL"); ok {
		t.Fatal("accepted newline query")
	}
	if !ConfAllowed("UseBridges") || !ConfAllowed("SafeLogging") {
		t.Fatal("rejected ordinary keys")
	}
	for _, key := range []string{"Bridge", "HashedControlPassword", "CookieAuthFile", "SafeLogging\nGETCONF", "HTTPSProxyAuthenticator", "HiddenServiceDir", "ClientTransportPlugin", "ServerTransportPlugin"} {
		if ConfAllowed(key) {
			t.Fatalf("allowed %q", key)
		}
		_, err := New(Options{}).Conf(key)
		if err == nil || !strings.Contains(err.Error(), "refusing") {
			t.Fatalf("conf %q: %v", key, err)
		}
	}
	if !InfoAllowed("version") || !InfoAllowed("ns/id/"+strings.Repeat("A", 40)) {
		t.Fatal("rejected ordinary info")
	}
	for _, key := range []string{
		"config-text", "ns/all", "version\nSIGNAL", "../version", "dir/status-vote/current/consensus",
		"downloads/bridge/bridges", "hs/client/desc/id/" + strings.Repeat("ab", 10),
		"hs/service/desc/id/" + strings.Repeat("cd", 10), "dir/status/all", "dir/server/all",
	} {
		if InfoAllowed(key) {
			t.Fatalf("allowed info %q", key)
		}
		_, err := New(Options{}).Info(key)
		if err == nil || !strings.Contains(err.Error(), "refusing") {
			t.Fatalf("info %q: %v", key, err)
		}
	}
	for _, key := range []string{"onions/current", "consensus/valid-after", "info/names", "config/names", "events/names", "status/version/current", "network-liveness"} {
		if !InfoAllowed(key) {
			t.Fatalf("rejected %q", key)
		}
		_, err := New(Options{}).Info(key)
		if err == nil || strings.Contains(err.Error(), "refusing") || !strings.Contains(err.Error(), "not connected") {
			t.Fatalf("info %q: %v", key, err)
		}
	}
	if SignalAllowed("SHUTDOWN") || SignalAllowed("HALT") || !SignalAllowed("RELOAD") {
		t.Fatal("signal allowlist")
	}
	if ValidCircuitID("1; SIGNAL") || !ValidCircuitID("12") {
		t.Fatal("circuit id")
	}
}

func TestQuoteAndAuthCommand(t *testing.T) {
	if quoteString(`a"b\c`) != `"a\"b\\c"` {
		t.Fatalf("quote %s", quoteString(`a"b\c`))
	}
	c := &Controller{password: "s3cret"}
	cmd, method, err := c.authCommand()
	if err != nil || method != "password" || cmd != `AUTHENTICATE "s3cret"` {
		t.Fatalf("password auth %s %s %v", cmd, method, err)
	}
	c = &Controller{password: "bad\nSIGNAL"}
	if _, _, err := c.authCommand(); err == nil {
		t.Fatal("accepted newline password")
	}
	c = &Controller{}
	cmd, method, err = c.authCommand()
	if err != nil || method != "null" || cmd != "AUTHENTICATE" {
		t.Fatalf("null auth %s %s %v", cmd, method, err)
	}
}

func TestParseDropsStreamCredentials(t *testing.T) {
	fp := strings.Repeat("A", 40)
	line := "1 FAILED $" + fp + "~a,$" + strings.Repeat("B", 40) + "~b,$" + strings.Repeat("C", 40) + "~c " +
		"PURPOSE=GENERAL REASON=TIMEOUT REMOTE_REASON=NONE CONFLUX_ID=abc SOCKS_USERNAME=alice SOCKS_PASSWORD=hunter2"
	c := parseCircuitLine(line)
	text := fmt.Sprintf("%+v", c)
	if strings.Contains(text, "alice") || strings.Contains(text, "hunter2") {
		t.Fatal(text)
	}
	if c.Reason != "TIMEOUT" || c.RemoteReason != "NONE" || c.ConfluxID != "abc" {
		t.Fatalf("%+v", c)
	}

	s := parseStreamLine(`9 FAILED 3 example.com:443 PURPOSE=USER REASON=END REMOTE_REASON=DONE ISO_FIELDS=SOCKS_USERNAME,DESTPORT SESSION_GROUP=7 NYM_EPOCH=3 CLIENT_PROTOCOL=SOCKS5 SOCKS_USERNAME="alice" SOCKS_PASSWORD=hunter2`)
	got := fmt.Sprintf("%+v", s)
	if strings.Contains(got, "alice") || strings.Contains(got, "hunter2") {
		t.Fatal(got)
	}
	if !s.SocksUser || s.ISOFields != "SOCKS_USERNAME,DESTPORT" || s.SessionGroup != "7" || s.NymEpoch != "3" || s.ClientProtocol != "SOCKS5" || s.Reason != "END" {
		t.Fatalf("%+v", s)
	}

	raw := `650 STREAM 9 FAILED 3 SOCKS_USERNAME=alice SOCKS_PASSWORD=hunter2 REASON=END`
	red := RedactLine(raw)
	if strings.Contains(red, "alice") || strings.Contains(red, "hunter2") || !strings.Contains(red, "SOCKS_USERNAME=[redacted]") || !strings.Contains(red, "SOCKS_PASSWORD=[redacted]") {
		t.Fatal(red)
	}
	orconn := "650 ORCONN 192.0.2.55:9001 CONNECTED ID=$ABCDEF"
	if RedactLine(orconn) != orconn {
		t.Fatal(RedactLine(orconn))
	}
	rec := ParseEvent(raw)
	if strings.Contains(rec.Raw, "alice") || strings.Contains(rec.Raw, "hunter2") || rec.Type != "STREAM" {
		t.Fatalf("%+v", rec)
	}
	long := "650 NOTICE " + strings.Repeat("x", 500)
	if n := len(ParseEvent(long).Raw); n != 400 {
		t.Fatalf("raw len %d", n)
	}
	bt, ok := ParseBuildTimeout("650 BUILDTIMEOUT_SET TIMEOUT_MS=1500 CLOSE_TIMEOUT_MS=2000 CUTOFF_QUANTILE=80")
	if !ok || bt.TimeoutMS != 1500 || bt.CloseMS != 2000 || bt.Quantile != "80" {
		t.Fatalf("%+v %v", bt, ok)
	}
}

func TestFilterOnionsAndCounts(t *testing.T) {
	id := "abcdefghijklmnopqrstuvwxyz234567abcdefghijklmnopqrstuvwx"
	body := "192.0.2.55\nabcdefghijklmnop\n" + strings.ToUpper(id) + ".onion\n" + id + "\nnot-an-onion\n"
	got := FilterOnions(body)
	if len(got) != 1 || got[0] != id+".onion" {
		t.Fatalf("%#v", got)
	}
	if countNonEmpty("") != 0 || countNonEmpty(`""`) != 0 || countNonEmpty(" \n\"\"\n") != 0 {
		t.Fatal("empty values counted")
	}
	if countNonEmpty("obfs4 192.0.2.55:1234\nobfs4 192.0.2.56:1234") != 2 || countNonEmpty("\"\"\nkeep") != 1 {
		t.Fatal("count")
	}
}

func bytes20(b byte) []byte {
	out := make([]byte, 20)
	for i := range out {
		out[i] = b
	}
	return out
}

func hexOf(raw []byte) string {
	const hexdigits = "0123456789abcdef"
	out := make([]byte, len(raw)*2)
	for i, b := range raw {
		out[i*2] = hexdigits[b>>4]
		out[i*2+1] = hexdigits[b&0x0f]
	}
	return string(out)
}
