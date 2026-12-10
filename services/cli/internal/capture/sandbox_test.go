package capture

import (
	"context"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
	"time"
)

func writeSandboxFixture(t *testing.T, keyMode os.FileMode, listen, method, extra string) string {
	t.Helper()
	dir := t.TempDir()
	key := filepath.Join(dir, "key")
	if err := os.WriteFile(key, []byte("secret-key-value"), keyMode); err != nil {
		t.Fatal(err)
	}
	if listen == "" {
		listen = "127.0.0.1:18437"
	}
	if method == "" {
		method = "service_key"
	}
	body := `{
  "api_url": "https://api.telara.dev",
  "listen": "` + listen + `",
  "credential": {"method": "` + method + `", "key_file": "` + key + `"},
  "profile": {
    "fail_mode": {"llm": "fail_closed", "mcp": "fail_closed", "other": "fail_closed"},
    "max_offline_seconds": 600,
    "blocked_destinations": ["example.com"]
  }` + extra + `
}`
	path := filepath.Join(dir, "config.json")
	if err := os.WriteFile(path, []byte(body), 0o600); err != nil {
		t.Fatal(err)
	}
	return path
}

func TestLoadSandboxConfig_Valid(t *testing.T) {
	path := writeSandboxFixture(t, 0o600, "", "", "")
	before := os.Environ()
	cfg, err := LoadSandboxConfig(path)
	if err != nil {
		t.Fatal(err)
	}
	if strings.Join(os.Environ(), "\n") != strings.Join(before, "\n") {
		t.Fatal("loading the config changed the environment")
	}
	if cfg.ListenPort != 18437 || cfg.Profile.BlockedDestinations[0] != "example.com" {
		t.Fatalf("listen %d profile %#v", cfg.ListenPort, cfg.Profile.BlockedDestinations)
	}
	if strings.Contains(cfg.APIURL, "secret-key-value") || cfg.Credential.KeyFile == "" {
		t.Fatal("the key bytes were copied onto the config")
	}
	proxy, err := sandboxProxy(cfg)
	if err != nil {
		t.Fatal(err)
	}
	if proxy.MCPKey != "secret-key-value" {
		t.Fatal("the service key was not kept in the process")
	}
	req := httptest.NewRequest(http.MethodConnect, "http://example.com:443", nil)
	req.Host = "example.com:443"
	rec := httptest.NewRecorder()
	proxy.serveConnect(rec, req)
	if rec.Code != http.StatusForbidden || !strings.Contains(rec.Body.String(), "destination_blocked") {
		t.Fatalf("status %d body %s", rec.Code, rec.Body.String())
	}
}

func TestLoadSandboxConfig_Errors(t *testing.T) {
	path := writeSandboxFixture(t, 0o600, "0.0.0.0:18437", "", "")
	if _, err := LoadSandboxConfig(path); err == nil || err.Error() != `listen "0.0.0.0:18437" must be a 127.0.0.1 address` {
		t.Fatal(err)
	}
	path = writeSandboxFixture(t, 0o600, "", "header", "")
	if _, err := LoadSandboxConfig(path); err == nil || err.Error() != `credential.method "header" is not service_key or oidc_workload` {
		t.Fatal(err)
	}
	dir := t.TempDir()
	key := filepath.Join(dir, "key")
	if err := os.WriteFile(key, []byte("secret-key-value"), 0o600); err != nil {
		t.Fatal(err)
	}
	loose := `{
  "api_url": "https://api.telara.dev",
  "listen": "127.0.0.1:18437",
  "credential": {"method": "service_key"},
  "profile": {"fail_mode": {"llm": "fail_closed", "mcp": "fail_closed", "other": "fail_closed"}, "max_offline_seconds": 600}
}`
	missingKey := filepath.Join(dir, "missing-key.json")
	if err := os.WriteFile(missingKey, []byte(loose), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := LoadSandboxConfig(missingKey); err == nil || err.Error() != "credential.key_file is required for service_key" {
		t.Fatal(err)
	}
	token := `{
  "api_url": "https://api.telara.dev",
  "listen": "127.0.0.1:18437",
  "credential": {"method": "oidc_workload"},
  "profile": {"fail_mode": {"llm": "fail_closed", "mcp": "fail_closed", "other": "fail_closed"}, "max_offline_seconds": 600}
}`
	missingToken := filepath.Join(dir, "missing-token.json")
	if err := os.WriteFile(missingToken, []byte(token), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := LoadSandboxConfig(missingToken); err == nil || err.Error() != "credential.token_file is required for oidc_workload" {
		t.Fatal(err)
	}
	unknown := writeSandboxFixture(t, 0o600, "", "", `, "sidecar": true`)
	if _, err := LoadSandboxConfig(unknown); err == nil || err.Error() != `config file has unknown field "sidecar"` {
		t.Fatal(err)
	}
	emptyAPI := `{
  "api_url": " ",
  "listen": "127.0.0.1:18437",
  "credential": {"method": "service_key", "key_file": "` + key + `"},
  "profile": {"fail_mode": {"llm": "fail_closed", "mcp": "fail_closed", "other": "fail_closed"}, "max_offline_seconds": 600}
}`
	emptyPath := filepath.Join(dir, "empty-api.json")
	if err := os.WriteFile(emptyPath, []byte(emptyAPI), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := LoadSandboxConfig(emptyPath); err == nil || err.Error() != "sandbox api_url is empty" {
		t.Fatal(err)
	}
}

func TestLoadSandboxConfig_RefusesLooseKeyFile(t *testing.T) {
	path := writeSandboxFixture(t, 0o644, "", "", "")
	_, err := LoadSandboxConfig(path)
	if err == nil || err.Error() != "key file is readable by group or others (mode 0644); refusing to start" {
		t.Fatal(err)
	}
}

func TestSandboxRefresh_DeadlineIsExpMinus60s(t *testing.T) {
	exp := time.Date(2026, 12, 10, 12, 0, 0, 0, time.UTC)
	got, err := RefreshDeadline(exp)
	if err != nil {
		t.Fatal(err)
	}
	if !got.Equal(exp.Add(-60 * time.Second)) {
		t.Fatal(got)
	}
	if _, err := RefreshDeadline(time.Time{}); err == nil || err.Error() != "sandbox token expiry is empty" {
		t.Fatal(err)
	}
}

func TestSandboxRefresh_RefusedExchangeExitsNotLoops(t *testing.T) {
	calls := 0
	timer, err := StartSession(time.Now().Add(time.Hour), func() error {
		calls++
		return errSandboxRefused
	})
	if err == nil || err.Error() != "exchange refused" || timer != nil || calls != 1 {
		t.Fatalf("calls %d timer %v err %v", calls, timer, err)
	}
}

var errSandboxRefused = errString("exchange refused")

type errString string

func (e errString) Error() string { return string(e) }

func TestSandboxMode_NoReceiverNoPolling(t *testing.T) {
	home := t.TempDir()
	t.Setenv("HOME", home)
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	port := ln.Addr().(*net.TCPAddr).Port
	ln.Close()
	path := writeSandboxFixture(t, 0o600, "127.0.0.1:"+strconv.Itoa(port), "", "")
	cfg, err := LoadSandboxConfig(path)
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	if err := RunSandbox(ctx, cfg); err != nil {
		t.Fatal(err)
	}
	if _, err := os.Stat(filepath.Join(home, ".telara", "capture", "state.json")); !os.IsNotExist(err) {
		t.Fatal("sandbox mode wrote the laptop state file")
	}
	token := filepath.Join(home, "token")
	if err := os.WriteFile(token, []byte("platform-token"), 0o600); err != nil {
		t.Fatal(err)
	}
	oidc := `{
  "api_url": "https://api.telara.dev",
  "listen": "127.0.0.1:18437",
  "credential": {"method": "oidc_workload", "token_file": "` + token + `"},
  "profile": {"fail_mode": {"llm": "fail_closed", "mcp": "fail_closed", "other": "fail_closed"}, "max_offline_seconds": 600}
}`
	oidcPath := filepath.Join(home, "oidc.json")
	if err := os.WriteFile(oidcPath, []byte(oidc), 0o600); err != nil {
		t.Fatal(err)
	}
	oidcCfg, err := LoadSandboxConfig(oidcPath)
	if err != nil {
		t.Fatal(err)
	}
	if err := RunSandbox(context.Background(), oidcCfg); err == nil || err.Error() != "sandbox session exchange is not configured" {
		t.Fatal(err)
	}
}
