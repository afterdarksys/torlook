package tor

import (
	"bufio"
	"fmt"
	"net"
	"os"
	"strings"
	"sync/atomic"
	"testing"
	"time"
)

func TestRefusesSecretsAndSignalsWithoutDialing(t *testing.T) {
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { ln.Close() })
	var dials atomic.Int32
	go func() {
		for {
			conn, err := ln.Accept()
			if err != nil {
				return
			}
			dials.Add(1)
			conn.Close()
		}
	}()
	host, port := splitAddr(t, ln.Addr().String())
	c := New(Options{Host: host, Port: port, DialTimeout: time.Second})
	for _, key := range []string{
		"config-text", "ns/all", "desc/all", "HashedControlPassword",
		"downloads/bridge/bridges", "hs/client/desc/id/" + strings.Repeat("ab", 10),
		"hs/service/desc/id/" + strings.Repeat("cd", 10), "dir/status/all", "dir/server/all",
	} {
		_, err := c.Info(key)
		if err == nil || !strings.Contains(err.Error(), "refusing") {
			t.Fatalf("info %s: %v", key, err)
		}
	}
	for _, key := range []string{"onions/current", "consensus/valid-after", "info/names", "config/names", "events/names", "status/version/current", "network-liveness"} {
		_, err := c.Info(key)
		if err == nil || strings.Contains(err.Error(), "refusing") || !strings.Contains(err.Error(), "not connected") {
			t.Fatalf("info %s: %v", key, err)
		}
	}
	for _, key := range []string{"HashedControlPassword", "Bridge", "CookieAuthFile", "HiddenServiceDir", "ClientTransportPlugin", "ServerTransportPlugin"} {
		_, err := c.Conf(key)
		if err == nil || !strings.Contains(err.Error(), "refusing") {
			t.Fatalf("conf %s: %v", key, err)
		}
	}
	for _, sig := range []string{"SHUTDOWN", "HALT", "DUMP"} {
		if err := c.Signal(sig); err == nil || !strings.Contains(err.Error(), "refusing") {
			t.Fatalf("signal %s: %v", sig, err)
		}
	}
	if err := c.CloseCircuit("1\nSIGNAL SHUTDOWN"); err == nil {
		t.Fatal("circuit id with newline accepted")
	}
	if err := c.Signal("NEWNYM"); err == nil || strings.Contains(err.Error(), "refusing") {
		t.Fatalf("allowed signal should reach the connection check, got %v", err)
	}
	if n := dials.Load(); n != 0 {
		t.Fatalf("control port accepted %d connections", n)
	}
}

func TestCountsDiscardBridgeLines(t *testing.T) {
	const bridge = "obfs4 192.0.2.55:1234"
	const path = "/var/lib/tor/hidden_service"
	addr := serveControl(t, func(cmd string) string {
		switch cmd {
		case "GETCONF Bridge":
			return "250-Bridge=" + bridge + "\r\n250-Bridge=obfs4 192.0.2.56:1234\r\n250 OK\r\n"
		case "GETCONF HiddenServiceDir":
			return "250-HiddenServiceDir=" + path + "\r\n250 OK\r\n"
		case "GETINFO downloads/bridge/bridges":
			return "551 Not using bridges\r\n"
		default:
			return "250 OK\r\n"
		}
	})
	host, port := splitAddr(t, addr)
	c := New(Options{Host: host, Port: port, DialTimeout: 2 * time.Second})
	if err := c.Connect(); err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	bridges, err := c.BridgeCount()
	if err != nil || bridges != 2 {
		t.Fatalf("bridges %d %v", bridges, err)
	}
	dirs, err := c.HiddenServiceDirCount()
	if err != nil || dirs != 1 {
		t.Fatalf("dirs %d %v", dirs, err)
	}
	digests, err := c.BridgeDigestCount()
	if err != nil || digests != 0 {
		t.Fatalf("digests %d %v", digests, err)
	}
	got := fmt.Sprintf("%d %d %d %v", bridges, dirs, digests, err)
	if strings.Contains(got, "192.0.2.55") || strings.Contains(got, path) || strings.Contains(got, "obfs4") {
		t.Fatal(got)
	}
}

func TestPasswordAuthAndCircuitData(t *testing.T) {
	fp := strings.Repeat("ab", 20)
	var got []string
	addr := serveControl(t, func(cmd string) string {
		got = append(got, cmd)
		switch {
		case strings.HasPrefix(cmd, "AUTHENTICATE "):
			return "250 OK\r\n"
		case cmd == "GETINFO circuit-status":
			return "250+circuit-status=\r\n" +
				"12 BUILT $" + fp + "~guard,$" + strings.Repeat("cd", 20) + "~mid,$" + strings.Repeat("ef", 20) + "~exit PURPOSE=GENERAL\r\n" +
				".\r\n" +
				"250 OK\r\n"
		case cmd == "GETINFO version":
			return "250-version=0.4.8.10\r\n250 OK\r\n"
		case cmd == "SIGNAL NEWNYM":
			return "250 OK\r\n"
		default:
			return "552 Unrecognized\r\n"
		}
	})

	host, port := splitAddr(t, addr)
	c := New(Options{Host: host, Port: port, Password: `a"b\c`, DialTimeout: 2 * time.Second})
	if err := c.Connect(); err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	if c.AuthMethod() != "password" {
		t.Fatal(c.AuthMethod())
	}
	if len(got) == 0 || got[0] != `AUTHENTICATE "a\"b\\c"` {
		t.Fatalf("auth line %q", got)
	}
	circuits, err := c.GetCircuits()
	if err != nil {
		t.Fatal(err)
	}
	if len(circuits) != 1 || circuits[0].ID != "12" || len(circuits[0].Hops) != 3 {
		t.Fatalf("%+v", circuits)
	}
	if circuits[0].Hops[0].Fingerprint != strings.ToUpper(fp) || circuits[0].Hops[0].Nickname != "guard" {
		t.Fatalf("hop %+v", circuits[0].Hops[0])
	}
	version, err := c.GetVersion()
	if err != nil || version != "0.4.8.10" {
		t.Fatalf("version %q %v", version, err)
	}
	if err := c.Signal("NEWNYM"); err != nil {
		t.Fatal(err)
	}
}

func TestMissingCookieFailsClosed(t *testing.T) {
	addr := serveControl(t, func(cmd string) string {
		t.Errorf("sent command despite cookie failure: %s", cmd)
		return "250 OK\r\n"
	})
	host, port := splitAddr(t, addr)
	c := New(Options{Host: host, Port: port, CookieFile: t.TempDir() + "/missing", DialTimeout: 2 * time.Second})
	err := c.Connect()
	if err == nil || !strings.Contains(err.Error(), "cookie") {
		t.Fatal(err)
	}
	if c.AuthMethod() == "null" {
		t.Fatal("fell through to null auth")
	}
}

func TestCookieAuthSendsHex(t *testing.T) {
	path := t.TempDir() + "/control_auth_cookie"
	if err := writeFile(path, []byte{0x01, 0x02, 0xab}); err != nil {
		t.Fatal(err)
	}
	var auth string
	addr := serveControl(t, func(cmd string) string {
		auth = cmd
		return "250 OK\r\n"
	})
	host, port := splitAddr(t, addr)
	c := New(Options{Host: host, Port: port, CookieFile: path, DialTimeout: 2 * time.Second})
	if err := c.Connect(); err != nil {
		t.Fatal(err)
	}
	c.Close()
	if auth != "AUTHENTICATE 0102ab" || c.AuthMethod() != "cookie" {
		t.Fatalf("auth %q method %s", auth, c.AuthMethod())
	}
}

func serveControl(t *testing.T, reply func(cmd string) string) string {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { ln.Close() })
	go func() {
		for {
			conn, err := ln.Accept()
			if err != nil {
				return
			}
			go func(conn net.Conn) {
				defer conn.Close()
				if _, err := conn.Write([]byte("250 OK\r\n")); err != nil {
					return
				}
				r := bufio.NewReader(conn)
				for {
					line, err := r.ReadString('\n')
					if err != nil {
						return
					}
					resp := reply(strings.TrimSpace(line))
					if _, err := conn.Write([]byte(resp)); err != nil {
						return
					}
				}
			}(conn)
		}
	}()
	return ln.Addr().String()
}

func splitAddr(t *testing.T, addr string) (string, int) {
	t.Helper()
	host, portStr, err := net.SplitHostPort(addr)
	if err != nil {
		t.Fatal(err)
	}
	port, err := net.LookupPort("tcp", portStr)
	if err != nil {
		t.Fatal(err)
	}
	return host, port
}

func writeFile(path string, b []byte) error {
	return os.WriteFile(path, b, 0600)
}
