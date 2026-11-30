package server

import (
	"encoding/json"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
	"unicode/utf8"

	"github.com/afterdarksys/torlook/internal/config"
)

func TestHealthWithoutKey(t *testing.T) {
	s := newTestServer(t, "127.0.0.1", 1)
	rec := get(s, "/health", "")
	if rec.Code != http.StatusOK {
		t.Fatalf("status %d body %s", rec.Code, rec.Body.String())
	}
	var body map[string]any
	if err := json.Unmarshal(rec.Body.Bytes(), &body); err != nil {
		t.Fatal(err)
	}
	connected, ok := body["tor_connected"].(bool)
	if !ok || connected {
		t.Fatalf("tor_connected %#v", body["tor_connected"])
	}
}

func TestAuthRejectsMissingWrongAndQueryKey(t *testing.T) {
	s := newTestServer(t, "127.0.0.1", 1)
	for _, tc := range []struct {
		name   string
		header string
		path   string
	}{
		{"missing", "", "/api/v1/version"},
		{"wrong", "nope", "/api/v1/version"},
		{"query", "", "/api/v1/version?api_key=good-key"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			rec := get(s, tc.path, tc.header)
			if rec.Code != http.StatusUnauthorized {
				t.Fatalf("status %d body %s", rec.Code, rec.Body.String())
			}
		})
	}
}

func TestAcceptedKeyReachesControlPort(t *testing.T) {
	s := newTestServer(t, "127.0.0.1", 1)
	rec := get(s, "/api/v1/version", "good-key")
	if rec.Code == http.StatusUnauthorized {
		t.Fatalf("accepted key rejected: %s", rec.Body.String())
	}
	if rec.Code != http.StatusServiceUnavailable {
		t.Fatalf("status %d body %s", rec.Code, rec.Body.String())
	}
}

func TestPublicPagesSkipAuth(t *testing.T) {
	s := newTestServer(t, "127.0.0.1", 1)
	for _, path := range []string{"/", "/static", "/static/app.js"} {
		rec := get(s, path, "")
		if rec.Code == http.StatusUnauthorized {
			t.Fatalf("%s unauthorized", path)
		}
	}
}

func TestRefusedKeysDoNotDial(t *testing.T) {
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
	addr := ln.Addr().(*net.TCPAddr)
	s := newTestServer(t, addr.IP.String(), addr.Port)

	checks := []struct {
		method string
		path   string
		body   string
	}{
		{http.MethodGet, "/api/v1/config?keys=HashedControlPassword", ""},
		{http.MethodGet, "/api/v1/info?key=config-text", ""},
		{http.MethodPost, "/api/v1/signal", `{"name":"SHUTDOWN"}`},
		{http.MethodPost, "/api/v1/circuits/abc/close", ""},
		{http.MethodGet, "/api/v1/info?key=downloads/bridge/bridges", ""},
		{http.MethodGet, "/api/v1/info?key=hs/client/desc/id/abcdefghijklmnopqrstuvwxyz234567abcdefghijklmnopqrstuvwx", ""},
		{http.MethodGet, "/api/v1/info?key=hs/service/desc/id/abcdefghijklmnopqrstuvwxyz234567abcdefghijklmnopqrstuvwx", ""},
		{http.MethodGet, "/api/v1/info?key=dir/server/all", ""},
		{http.MethodGet, "/api/v1/info?key=dir/status/all", ""},
		{http.MethodGet, "/api/v1/config?keys=HiddenServiceDir", ""},
		{http.MethodGet, "/api/v1/config?keys=ClientTransportPlugin", ""},
		{http.MethodGet, "/api/v1/config?keys=ServerTransportPlugin", ""},
	}
	for _, tc := range checks {
		req := httptest.NewRequest(tc.method, tc.path, strings.NewReader(tc.body))
		req.Header.Set("X-API-Key", "good-key")
		if tc.body != "" {
			req.Header.Set("Content-Type", "application/json")
		}
		rec := httptest.NewRecorder()
		s.router.ServeHTTP(rec, req)
		if rec.Code != http.StatusBadRequest {
			t.Fatalf("%s %s status %d body %s", tc.method, tc.path, rec.Code, rec.Body.String())
		}
	}
	if n := dials.Load(); n != 0 {
		t.Fatalf("control port accepted %d connections", n)
	}
}

func TestWebFilesArePlain(t *testing.T) {
	root := moduleRoot(t)
	files := []string{
		filepath.Join(root, "web", "index.html"),
		filepath.Join(root, "web", "static", "style.css"),
		filepath.Join(root, "web", "static", "app.js"),
	}
	var js string
	for _, path := range files {
		b, err := os.ReadFile(path)
		if err != nil {
			t.Fatal(err)
		}
		text := string(b)
		if pathHasEmoji(text) {
			t.Fatalf("%s contains an emoji", path)
		}
		lower := strings.ToLower(text)
		for _, banned := range []string{"outfit", "backdrop-filter", "glassmorphism", "linear-gradient"} {
			if strings.Contains(lower, banned) {
				t.Fatalf("%s contains %s", path, banned)
			}
		}
		if strings.HasSuffix(path, "app.js") {
			js = text
		}
	}
	for _, need := range []string{"tor_connected", "findings", "control_rtt_ms", "/api/v1/capabilities", "socks-user"} {
		if !strings.Contains(js, need) {
			t.Fatalf("app.js missing %s", need)
		}
	}
	if strings.Contains(js, "innerHTML") {
		t.Fatal("app.js uses innerHTML")
	}
}

func newTestServer(t *testing.T, host string, port int) *Server {
	t.Helper()
	return New(&config.Config{
		Server: config.ServerConfig{Host: "127.0.0.1", Port: 8080},
		Tor: config.TorConfig{
			ControlHost:    host,
			ControlPort:    port,
			ConnectTimeout: 1,
		},
		Auth: config.AuthConfig{APIKeys: []string{"good-key"}},
	})
}

func get(s *Server, path, key string) *httptest.ResponseRecorder {
	req := httptest.NewRequest(http.MethodGet, path, nil)
	if key != "" {
		req.Header.Set("X-API-Key", key)
	}
	rec := httptest.NewRecorder()
	s.router.ServeHTTP(rec, req)
	return rec
}

func moduleRoot(t *testing.T) string {
	t.Helper()
	dir, err := os.Getwd()
	if err != nil {
		t.Fatal(err)
	}
	for {
		if _, err := os.Stat(filepath.Join(dir, "go.mod")); err == nil {
			return dir
		}
		parent := filepath.Dir(dir)
		if parent == dir {
			t.Fatal("go.mod not found")
		}
		dir = parent
	}
}

func pathHasEmoji(s string) bool {
	for _, r := range s {
		if r == utf8.RuneError {
			continue
		}
		if r >= 0x2600 && r <= 0x27BF {
			return true
		}
		if r >= 0x1F300 && r <= 0x1FAFF {
			return true
		}
	}
	return false
}
