package tor

import (
	"bufio"
	"net"
	"os"
	"strings"
	"testing"
	"time"
)

func TestRefusesSecretsAndSignalsWithoutDialing(t *testing.T) {
	c := New(Options{})
	for _, key := range []string{"config-text", "ns/all", "desc/all", "HashedControlPassword"} {
		if _, err := c.Info(key); err == nil {
			t.Fatalf("info %s allowed", key)
		}
	}
	for _, key := range []string{"HashedControlPassword", "Bridge", "CookieAuthFile"} {
		if _, err := c.Conf(key); err == nil {
			t.Fatalf("conf %s allowed", key)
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
