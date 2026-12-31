package main

import (
	"bytes"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func realYamabikoBin() string {
	return strings.TrimSpace(os.Getenv("YAMABIKO_BIN"))
}

func newTestServer(t *testing.T) (*server, string, string) {
	t.Helper()
	base := t.TempDir()
	confDir := filepath.Join(base, "tsubasa")
	runDir := filepath.Join(base, "run")
	if err := os.MkdirAll(confDir, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.MkdirAll(runDir, 0o700); err != nil {
		t.Fatal(err)
	}
	sidecar := filepath.Join(base, "tsubasa-sidecar.sh")
	script := "#!/bin/sh\necho \"MOCK $1 $2\"\n"
	if err := os.WriteFile(sidecar, []byte(script), 0o755); err != nil {
		t.Fatal(err)
	}
	s, err := newServer(appConfig{
		Listen:      "127.0.0.1:19300",
		BoxPath:     base,
		ConfDir:     confDir,
		RunDir:      runDir,
		YamabikoBin: realYamabikoBin(),
		SidecarPath: sidecar,
		ClashConfig: filepath.Join(base, "config.yaml"),
		BootScript:  filepath.Join(base, "99-tsubasa-surfing.sh"),
	})
	if err != nil {
		t.Fatal(err)
	}
	return s, confDir, runDir
}

func TestSecurityHostAndCSRF(t *testing.T) {
	s, confDir, _ := newTestServer(t)
	h := s.routes()

	// Create dummy node so valid POST doesn't 404 on missing node.
	dummyCfg := `password = "dummy-test-secret-value-123456"
exits = ["demo=198.51.100.1:15300"]
tun-addr = "10.9.9.2/24"
socks-listen = "127.0.0.1:19811"
control = "127.0.0.1:19812"
transport = "udp"
`
	if err := os.WriteFile(filepath.Join(confDir, "yamabiko-demo.toml"), []byte(dummyCfg), 0o600); err != nil {
		t.Fatal(err)
	}

	// DNS rebinding Host rejected.
	req := httptest.NewRequest(http.MethodGet, "/healthz", nil)
	req.Host = "evil.com"
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	if rec.Code != http.StatusForbidden {
		t.Fatalf("expected 403 for evil Host, got %d", rec.Code)
	}

	// Allowed Host succeeds.
	req = httptest.NewRequest(http.MethodGet, "/healthz", nil)
	req.Host = "127.0.0.1:19300"
	rec = httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	if rec.Code != http.StatusOK {
		t.Fatalf("expected 200 for localhost Host, got %d", rec.Code)
	}

	// Missing CSRF token rejected.
	req = httptest.NewRequest(http.MethodPost, "/api/nodes/demo/action", bytes.NewBufferString(`{"action":"start"}`))
	req.Host = "127.0.0.1:19300"
	rec = httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	if rec.Code != http.StatusForbidden {
		t.Fatalf("expected 403 without CSRF, got %d", rec.Code)
	}

	// Wrong CSRF token rejected.
	req = httptest.NewRequest(http.MethodPost, "/api/nodes/demo/action", bytes.NewBufferString(`{"action":"start"}`))
	req.Host = "127.0.0.1:19300"
	req.Header.Set(csrfHeaderName, "wrong-token")
	rec = httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	if rec.Code != http.StatusForbidden {
		t.Fatalf("expected 403 with wrong CSRF, got %d", rec.Code)
	}

	// Cross-site Origin rejected even with valid CSRF.
	req = httptest.NewRequest(http.MethodPost, "/api/nodes/demo/action", bytes.NewBufferString(`{"action":"start"}`))
	req.Host = "127.0.0.1:19300"
	req.Header.Set(csrfHeaderName, s.csrfToken)
	req.Header.Set("Origin", "https://attacker.example")
	rec = httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	if rec.Code != http.StatusForbidden {
		t.Fatalf("expected 403 with foreign Origin, got %d", rec.Code)
	}

	// Cross-site Sec-Fetch-Site rejected even with valid CSRF.
	req = httptest.NewRequest(http.MethodPost, "/api/nodes/demo/action", bytes.NewBufferString(`{"action":"start"}`))
	req.Host = "127.0.0.1:19300"
	req.Header.Set(csrfHeaderName, s.csrfToken)
	req.Header.Set("Sec-Fetch-Site", "cross-site")
	rec = httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	if rec.Code != http.StatusForbidden {
		t.Fatalf("expected 403 with cross-site Sec-Fetch-Site, got %d", rec.Code)
	}

	// Valid same-origin + CSRF passes.
	req = httptest.NewRequest(http.MethodPost, "/api/nodes/demo/action", bytes.NewBufferString(`{"action":"start"}`))
	req.Host = "127.0.0.1:19300"
	req.Header.Set(csrfHeaderName, s.csrfToken)
	req.Header.Set("Origin", "http://127.0.0.1:19300")
	req.Header.Set("Sec-Fetch-Site", "same-origin")
	rec = httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	if rec.Code != http.StatusOK {
		t.Fatalf("expected 200 with valid CSRF+Origin, got %d: %s", rec.Code, rec.Body.String())
	}
}

func TestInvalidNodeIDs(t *testing.T) {
	cases := []struct {
		id   string
		want bool
	}{
		{"node-jp1", true},
		{"node2", true},
		{"node_1.test", true},
		{"", false},
		{"../etc/passwd", false},
		{"a..b", false},
		{"a;id", false},
		{"-bad", false},
		{"bad/name", false},
	}
	for _, tc := range cases {
		if got := isValidNodeID(tc.id); got != tc.want {
			t.Errorf("isValidNodeID(%q) = %v, want %v", tc.id, got, tc.want)
		}
	}
}

func TestParseProcStatTrickyComm(t *testing.T) {
	// Fields: pid (comm with spaces & parens) state ppid pgrp session tty tpgid flags minflt cminflt majflt cmajflt utime stime cutime cstime priority nice num_threads itrealvalue starttime ...
	line := "4242 (yama biko (v3)) S 1 4242 4242 0 -1 4194304 100 0 0 0 1234 567 0 0 20 0 8 0 987654 102400 2048\n"
	st, err := parseProcStat(line)
	if err != nil {
		t.Fatalf("parseProcStat failed: %v", err)
	}
	if st.utimeTicks != 1234 || st.stimeTicks != 567 || st.startTicks != 987654 {
		t.Fatalf("unexpected parseProcStat result: %+v", st)
	}
}

func TestParseClashProxyNames(t *testing.T) {
	dir := t.TempDir()
	yamlPath := filepath.Join(dir, "config.yaml")
	content := `mixed-port: 7890
proxies:
- type: vless
  name: Not-Tsubasa
  server: 198.51.100.1
  port: 443
- name: Node-JP-Tsubasa
  type: socks5
  server: 127.0.0.1
  port: 10811
  udp: true
- type: socks5
  name: "Node-US-Tsubasa"
  server: 127.0.0.1
  port: 10813
- name: Remote-Socks
  type: socks5
  server: 203.0.113.5
  port: 10814
proxy-groups:
- name: Proxy
`
	if err := os.WriteFile(yamlPath, []byte(content), 0o600); err != nil {
		t.Fatal(err)
	}
	m, err := parseClashProxyNames(yamlPath)
	if err != nil {
		t.Fatal(err)
	}
	if m[10811] != "Node-JP-Tsubasa" {
		t.Fatalf("port 10811 got %q", m[10811])
	}
	if m[10813] != "Node-US-Tsubasa" {
		t.Fatalf("port 10813 got %q", m[10813])
	}
	if _, ok := m[10814]; ok {
		t.Fatalf("remote socks should be ignored")
	}
	if _, ok := m[443]; ok {
		t.Fatalf("non-socks proxy should be ignored")
	}
}

func TestOfflineConfigRoundtripWithRealYamabiko(t *testing.T) {
	bin := realYamabikoBin()
	if bin == "" {
		t.Skip("YAMABIKO_BIN not set; skipping real yamabiko integration test")
	}
	if _, err := os.Stat(bin); err != nil {
		t.Skipf("YAMABIKO_BIN %q not present", bin)
	}
	s, confDir, _ := newTestServer(t)
	h := s.routes()

	const origSecret = "super-dummy-psk-do-not-leak-987654"
	cfgPath := filepath.Join(confDir, "yamabiko-demo.toml")
	initialTOML := `password = "` + origSecret + `"
exits        = ["demo=198.51.100.10:15300"]
tun-addr     = "10.9.5.2/24"
socks-listen = "127.0.0.1:19811"
control      = "127.0.0.1:19812"
transport    = "faketcp-auto"
look         = "quic"
paths        = 2
max-rate     = "80M"
keepalive    = "15s"
reorder      = true

[fec]
enabled = true
min     = 0

[obfs]
enabled = false

[cc]
enabled = false

[streams]
tcp = true

[apps]
smart-dns = "1.1.1.1"
`
	if err := os.WriteFile(cfgPath, []byte(initialTOML), 0o600); err != nil {
		t.Fatal(err)
	}

	// 1. GET config must never expose password.
	req := httptest.NewRequest(http.MethodGet, "/api/nodes/demo/config", nil)
	req.Host = "127.0.0.1:19300"
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	if rec.Code != http.StatusOK {
		t.Fatalf("GET config failed: %d %s", rec.Code, rec.Body.String())
	}
	if strings.Contains(rec.Body.String(), origSecret) {
		t.Fatalf("GET config leaked plaintext password!")
	}
	if strings.Contains(rec.Body.String(), `"countries"`) {
		t.Fatalf("GET config should strip bulky defaults.countries")
	}

	// 2. Invalid combo (faketcp + quic) must be rejected without modifying file.
	badBody := `{"apply":"save","fields":{"transport":"faketcp","look":"quic"}}`
	req = httptest.NewRequest(http.MethodPost, "/api/nodes/demo/config", bytes.NewBufferString(badBody))
	req.Host = "127.0.0.1:19300"
	req.Header.Set(csrfHeaderName, s.csrfToken)
	rec = httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	if rec.Code != http.StatusBadRequest {
		t.Fatalf("expected 400 for faketcp+quic, got %d: %s", rec.Code, rec.Body.String())
	}
	afterBad, _ := os.ReadFile(cfgPath)
	if string(afterBad) != initialTOML {
		t.Fatalf("config file was altered on failed validation")
	}

	// 3. Valid edit with empty password preserves secret, passes yamabiko -check, writes 0600 + backup.
	goodPayload := map[string]any{
		"apply": "save",
		"fields": map[string]any{
			"transport":   "faketcp",
			"look":        "tls",
			"paths":       4,
			"max_rate":    "120M",
			"fec_enabled": true,
			"fec_min":     1,
			"password":    "",
		},
	}
	goodBytes, _ := json.Marshal(goodPayload)
	req = httptest.NewRequest(http.MethodPost, "/api/nodes/demo/config", bytes.NewReader(goodBytes))
	req.Host = "127.0.0.1:19300"
	req.Header.Set(csrfHeaderName, s.csrfToken)
	rec = httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	if rec.Code != http.StatusOK {
		t.Fatalf("expected 200 for valid edit, got %d: %s", rec.Code, rec.Body.String())
	}

	updatedBytes, err := os.ReadFile(cfgPath)
	if err != nil {
		t.Fatal(err)
	}
	updated := string(updatedBytes)
	if !strings.Contains(updated, origSecret) {
		t.Fatalf("updated config lost original password")
	}
	if !strings.Contains(updated, `transport = "faketcp"`) || !strings.Contains(updated, `look = "tls"`) || !strings.Contains(updated, `max-rate = "120M"`) || !strings.Contains(updated, `min = 1`) {
		t.Fatalf("updated config missing expected edits:\n%s", updated)
	}

	fi, err := os.Stat(cfgPath)
	if err != nil {
		t.Fatal(err)
	}
	if fi.Mode().Perm() != 0o600 {
		t.Fatalf("expected 0600 mode, got %o", fi.Mode().Perm())
	}
	if _, err := os.Stat(cfgPath + ".bak.webui"); err != nil {
		t.Fatalf("expected .bak.webui backup to exist: %v", err)
	}
}

func TestPanelLogsAssetsNoStoreAndParallelOverview(t *testing.T) {
	s, confDir, runDir := newTestServer(t)
	h := s.routes()

	// Create 3 dummy node configs to exercise parallel collectOverview.
	for _, id := range []string{"alpha", "beta", "gamma"} {
		cfg := `password = "dummy-parallel-psk-123"
exits = ["` + id + `=198.51.100.1:15300"]
tun-addr = "10.9.9.2/24"
socks-listen = "127.0.0.1:19811"
control = "127.0.0.1:19812"
transport = "udp"
`
		if err := os.WriteFile(filepath.Join(confDir, "yamabiko-"+id+".toml"), []byte(cfg), 0o600); err != nil {
			t.Fatal(err)
		}
	}

	// Parallel overview returns all 3 nodes sorted.
	ov := s.collectOverview(false)
	if ov.Summary.Total != 3 || len(ov.Nodes) != 3 {
		t.Fatalf("expected 3 nodes, got total=%d len=%d", ov.Summary.Total, len(ov.Nodes))
	}
	if ov.Nodes[0].ID != "alpha" || ov.Nodes[1].ID != "beta" || ov.Nodes[2].ID != "gamma" {
		t.Fatalf("unexpected node order: %s, %s, %s", ov.Nodes[0].ID, ov.Nodes[1].ID, ov.Nodes[2].ID)
	}

	// Static assets must carry Cache-Control: no-store.
	req := httptest.NewRequest(http.MethodGet, "/assets/app.js?v=1.0.1", nil)
	req.Host = "127.0.0.1:19300"
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	if rec.Code != http.StatusOK {
		t.Fatalf("GET /assets/app.js returned %d", rec.Code)
	}
	if cc := rec.Header().Get("Cache-Control"); cc != "no-store" {
		t.Fatalf("expected Cache-Control: no-store, got %q", cc)
	}

	// Panel logs endpoint returns sanitized lines.
	logContent := "2026/12/31 06:25:00 tsubasa-webui v1.0.1 listening\npassword = \"secret-in-panel-log\"\n"
	if err := os.WriteFile(filepath.Join(runDir, "tsubasa-webui.log"), []byte(logContent), 0o600); err != nil {
		t.Fatal(err)
	}
	req = httptest.NewRequest(http.MethodGet, "/api/panel/logs?lines=50", nil)
	req.Host = "127.0.0.1:19300"
	rec = httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	if rec.Code != http.StatusOK {
		t.Fatalf("GET /api/panel/logs returned %d: %s", rec.Code, rec.Body.String())
	}
	if strings.Contains(rec.Body.String(), "secret-in-panel-log") {
		t.Fatalf("panel logs leaked password!")
	}
	if !strings.Contains(rec.Body.String(), "v1.0.1 listening") || !strings.Contains(rec.Body.String(), "***REDACTED***") {
		t.Fatalf("unexpected panel logs body: %s", rec.Body.String())
	}
}
