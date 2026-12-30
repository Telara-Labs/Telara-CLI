package capture

import (
	"context"
	"fmt"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"runtime"
	"strconv"
	"strings"
	"testing"
	"time"
)

func requireSandboxPlatform(t *testing.T) {
	t.Helper()
	if runtime.GOOS == "windows" {
		t.Skip("sandbox mode needs Unix file modes")
	}
}

func writeSandboxFixture(t *testing.T, keyMode os.FileMode, listen, method, extra string) string {
	t.Helper()
	requireSandboxPlatform(t)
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

func TestSandboxConfigRejectsTrailingJSONObject(t *testing.T) {
	path := filepath.Join(t.TempDir(), "config.json")
	if err := os.WriteFile(path, []byte("{}\n{}\n"), 0600); err != nil {
		t.Fatal(err)
	}
	if _, err := LoadSandboxConfig(path); err == nil || !strings.Contains(err.Error(), "trailing or incomplete") {
		t.Fatalf("config error %v", err)
	}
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

func TestSandboxRefresh_RearmsForTheNextExpiry(t *testing.T) {
	proxy := &Proxy{MCPKey: "service-key"}
	proxy.setSessionKey("first-session")
	var failErr error
	calls := 0
	refresher := &sessionRefresher{
		proxy:  proxy,
		onFail: func(err error) { failErr = err },
		exchange: func(context.Context) (SessionGrant, error) {
			calls++
			return SessionGrant{Token: "second-session", ExpiresAt: time.Now().Add(2 * time.Hour)}, nil
		},
	}
	refresher.refresh()
	if calls != 1 || failErr != nil {
		t.Fatalf("calls %d fail %v", calls, failErr)
	}
	if proxy.presentedKey() != "second-session" {
		t.Fatalf("presented %q", proxy.presentedKey())
	}
	refresher.mu.Lock()
	timer := refresher.timer
	refresher.mu.Unlock()
	if timer == nil || !timer.Stop() {
		t.Fatal("the refreshed session did not rearm a pending timer for its expiry")
	}
	refresher.stop()
}

func TestSandboxRefresh_FailureIsLoudAndClearsTheSession(t *testing.T) {
	proxy := &Proxy{}
	proxy.setSessionKey("expiring-session")
	var failErr error
	calls := 0
	refresher := &sessionRefresher{
		proxy:  proxy,
		onFail: func(err error) { failErr = err },
		exchange: func(context.Context) (SessionGrant, error) {
			calls++
			return SessionGrant{}, fmt.Errorf("sandbox session exchange refused (401)")
		},
	}
	refresher.refresh()
	if calls != 1 {
		t.Fatalf("calls %d, want exactly one exchange, no retry loop", calls)
	}
	if failErr == nil || failErr.Error() != "sandbox session refresh failed: sandbox session exchange refused (401)" {
		t.Fatalf("fail %v", failErr)
	}
	if proxy.presentedKey() != "" {
		t.Fatalf("presented %q, want the expired session cleared", proxy.presentedKey())
	}
	refresher.mu.Lock()
	timer := refresher.timer
	refresher.mu.Unlock()
	if timer != nil {
		t.Fatal("a failed refresh armed a timer")
	}
}

func TestSandboxRefresh_PassedDeadlineIsLoud(t *testing.T) {
	proxy := &Proxy{}
	proxy.setSessionKey("first-session")
	var failErr error
	refresher := &sessionRefresher{
		proxy:  proxy,
		onFail: func(err error) { failErr = err },
		exchange: func(context.Context) (SessionGrant, error) {
			return SessionGrant{Token: "short-session", ExpiresAt: time.Now().Add(30 * time.Second)}, nil
		},
	}
	refresher.refresh()
	if failErr == nil || !strings.Contains(failErr.Error(), "sandbox refresh deadline has passed") {
		t.Fatalf("fail %v", failErr)
	}
	if proxy.presentedKey() != "" {
		t.Fatalf("presented %q, want cleared", proxy.presentedKey())
	}
}

func TestRunSandbox_RefreshRefusalStopsServing(t *testing.T) {
	var calls int
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		calls++
		if calls == 1 {
			fmt.Fprintf(w, `{"session_token":"first-session","expires_at":%d}`, time.Now().Add(61*time.Second).Unix())
			return
		}
		w.WriteHeader(http.StatusUnauthorized)
		fmt.Fprint(w, `{"error":"revoked"}`)
	}))
	defer srv.Close()
	token := filepath.Join(t.TempDir(), "token")
	if err := os.WriteFile(token, []byte("platform-token"), 0o600); err != nil {
		t.Fatal(err)
	}
	cfg := sandboxOIDC(t, t.TempDir(), srv.URL, token)
	done := make(chan error, 1)
	go func() { done <- RunSandbox(context.Background(), cfg) }()
	select {
	case err := <-done:
		if err == nil || !strings.Contains(err.Error(), "sandbox session refresh failed") || !strings.Contains(err.Error(), "refused (401)") {
			t.Fatalf("RunSandbox err %v, want the loud refresh refusal", err)
		}
	case <-time.After(10 * time.Second):
		t.Fatal("RunSandbox kept serving with an expired session after a refused refresh")
	}
	if calls != 2 {
		t.Fatalf("exchange calls %d, want the initial exchange and one refresh", calls)
	}
}

func TestSandboxProxy_WiresResolverAndIdentify(t *testing.T) {
	path := writeSandboxFixture(t, 0o600, "", "", "")
	cfg, err := LoadSandboxConfig(path)
	if err != nil {
		t.Fatal(err)
	}
	proxy, err := sandboxProxy(cfg)
	if err != nil {
		t.Fatal(err)
	}
	if proxy.Resolve == nil {
		t.Fatal("the workload proxy has no resolver; DialTarget refuses every hostname")
	}
	if proxy.Identify == nil {
		t.Fatal("the workload proxy has no peer identification")
	}
	previous := dnsLookupIP
	dnsLookupIP = func(context.Context, string) ([]net.IP, error) {
		return []net.IP{net.ParseIP("1.1.1.1")}, nil
	}
	defer func() { dnsLookupIP = previous }()
	addr, err := DialTarget("api.example.com", 443, nil, proxy.Resolve)
	if err != nil {
		t.Fatal(err)
	}
	if addr != "1.1.1.1:443" {
		t.Fatalf("addr %s", addr)
	}
}

func TestSandboxMode_NoReceiverNoPolling(t *testing.T) {
	home := t.TempDir()
	setTestHome(t, home)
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
	refused := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		t.Fatal("a refused exchange must not be this server")
	}))
	refused.Close()
	oidc := `{
  "api_url": "` + refused.URL + `",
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
	if err := RunSandbox(context.Background(), oidcCfg); err == nil || !strings.Contains(err.Error(), "sandbox session exchange:") {
		t.Fatal(err)
	}
	if _, err := os.Stat(filepath.Join(home, ".telara", "capture", "state.json")); !os.IsNotExist(err) {
		t.Fatal("a refused exchange wrote the laptop state file")
	}
}

func TestExchangeWorkloadSession_PostsThePlatformTokenOnce(t *testing.T) {
	var gotAuth, gotPath string
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		gotAuth = r.Header.Get("Authorization")
		gotPath = r.URL.Path
		fmt.Fprintf(w, `{"session_token":"minted-session","expires_at":%d}`, time.Now().Add(time.Hour).Unix())
	}))
	defer srv.Close()
	token := filepath.Join(t.TempDir(), "token")
	if err := os.WriteFile(token, []byte("platform-token\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	grant, err := ExchangeWorkloadSession(context.Background(), srv.URL, token, sandboxExchangePost)
	if err != nil {
		t.Fatal(err)
	}
	if gotPath != "/v1/mcp/session" || gotAuth != "Bearer platform-token" {
		t.Fatalf("path %s auth %s", gotPath, gotAuth)
	}
	if grant.Token != "minted-session" || grant.Token == "platform-token" {
		t.Fatalf("grant %q", grant.Token)
	}
	home := t.TempDir()
	cfg := sandboxOIDC(t, home, srv.URL, token)
	proxy, refresher, err := prepareSandbox(context.Background(), cfg, nil)
	if err != nil {
		t.Fatal(err)
	}
	refresher.stop()
	if proxy.presentedKey() != "minted-session" {
		t.Fatalf("presented %q", proxy.presentedKey())
	}
	ctx, cancel := context.WithTimeout(context.Background(), 200*time.Millisecond)
	defer cancel()
	if err := RunSandbox(ctx, cfg); err != nil {
		t.Fatal(err)
	}
}

func TestExchangeWorkloadSession_RefusesWithoutASession(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusUnauthorized)
		fmt.Fprint(w, `{"error":"invalid token"}`)
	}))
	defer srv.Close()
	token := filepath.Join(t.TempDir(), "token")
	if err := os.WriteFile(token, []byte("platform-token"), 0o600); err != nil {
		t.Fatal(err)
	}
	_, err := ExchangeWorkloadSession(context.Background(), srv.URL, token, sandboxExchangePost)
	if err == nil || err.Error() != "sandbox session exchange refused (401)" || strings.Contains(err.Error(), "platform-token") {
		t.Fatal(err)
	}
	empty := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		fmt.Fprint(w, `{"session_token":"","expires_at":1}`)
	}))
	defer empty.Close()
	_, err = ExchangeWorkloadSession(context.Background(), empty.URL, token, sandboxExchangePost)
	if err == nil || err.Error() != "sandbox session exchange returned no session" {
		t.Fatal(err)
	}
}

func sandboxOIDC(t *testing.T, home, apiURL, token string) SandboxConfig {
	t.Helper()
	requireSandboxPlatform(t)
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	port := ln.Addr().(*net.TCPAddr).Port
	ln.Close()
	body := `{
  "api_url": "` + apiURL + `",
  "listen": "127.0.0.1:` + strconv.Itoa(port) + `",
  "credential": {"method": "oidc_workload", "token_file": "` + token + `"},
  "profile": {"fail_mode": {"llm": "fail_closed", "mcp": "fail_closed", "other": "fail_closed"}, "max_offline_seconds": 600}
}`
	path := filepath.Join(home, "oidc.json")
	if err := os.WriteFile(path, []byte(body), 0o600); err != nil {
		t.Fatal(err)
	}
	cfg, err := LoadSandboxConfig(path)
	if err != nil {
		t.Fatal(err)
	}
	return cfg
}

// fakeProcTree builds a /proc fixture: pid 4242 is the agent whose socket
// inode is 424242, pid 4241 is its parent, and pid 9999 (self) also holds a
// descriptor for the same socket. The agent binary is a temp file, so the
// path-hash identity is the hash of its bytes.
func fakeProcTree(t *testing.T, extraPeer bool) string {
	t.Helper()
	root := t.TempDir()
	binDir := t.TempDir()
	agentBin := filepath.Join(binDir, "agent")
	if err := os.WriteFile(agentBin, []byte("agent-binary"), 0o755); err != nil {
		t.Fatal(err)
	}
	shellBin := filepath.Join(binDir, "shell")
	if err := os.WriteFile(shellBin, []byte("shell-binary"), 0o755); err != nil {
		t.Fatal(err)
	}
	writeProc := func(pid int, stat, exe, status string, fds map[string]string) {
		dir := filepath.Join(root, strconv.Itoa(pid))
		if err := os.MkdirAll(filepath.Join(dir, "fd"), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(dir, "stat"), []byte(stat), 0o644); err != nil {
			t.Fatal(err)
		}
		if exe != "" {
			if err := os.WriteFile(filepath.Join(dir, "cmdline"), []byte(filepath.Base(exe)+"\x00"), 0o644); err != nil {
				t.Fatal(err)
			}
		}
		if exe != "" {
			if err := os.Symlink(exe, filepath.Join(dir, "exe")); err != nil {
				t.Fatal(err)
			}
		}
		if status != "" {
			if err := os.WriteFile(filepath.Join(dir, "status"), []byte(status), 0o644); err != nil {
				t.Fatal(err)
			}
		}
		for name, target := range fds {
			if err := os.Symlink(target, filepath.Join(dir, "fd", name)); err != nil {
				t.Fatal(err)
			}
		}
	}
	writeProc(1, "1 (systemd) S 0"+strings.Repeat(" 0", 17)+" 1", shellBin, "", nil)
	writeProc(4242, "4242 (agent) S 4241"+strings.Repeat(" 0", 17)+" 20", agentBin, "Name:\tagent\nUid:\t1000\t1000\t1000\t1000\n", map[string]string{"3": "socket:[424242]"})
	writeProc(4241, "4241 (shell) S 1"+strings.Repeat(" 0", 17)+" 10", shellBin, "Name:\tshell\nUid:\t1000\t1000\t1000\t1000\n", nil)
	writeProc(9999, "9999 (telara) S 1 9999", shellBin, "Name:\ttelara\nUid:\t1000\t1000\t1000\t1000\n", map[string]string{"3": "socket:[424242]"})
	if extraPeer {
		writeProc(4243, "4243 (other) S 1 4243", shellBin, "Name:\tother\nUid:\t1001\t1001\t1001\t1001\n", map[string]string{"3": "socket:[424242]"})
	}
	netDir := filepath.Join(root, "net")
	if err := os.MkdirAll(netDir, 0o755); err != nil {
		t.Fatal(err)
	}
	// Local port 18437 (0x4805), remote port 43826 (0xAB32), state 01.
	table := "  sl  local_address rem_address   st tx_queue rx_queue tr tm->when retrnsmt   uid  timeout inode\n" +
		"   0: 0100007F:AB32 0100007F:4805 01 00000000:00000000 00:00000000 00000000  1000        0 424242 1 00000000 100 0 0 10 0\n" +
		"   1: 0100007F:4805 0100007F:AB33 01 00000000:00000000 00:00000000 00000000  1000        0 424243 1 00000000 100 0 0 10 0\n" +
		"   2: 0100007F:4805 0100007F:AB32 06 00000000:00000000 00:00000000 00000000  1000        0 424244 1 00000000 100 0 0 10 0\n"
	if err := os.WriteFile(filepath.Join(netDir, "tcp"), []byte(table), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(netDir, "tcp6"), []byte("sl local_address rem_address st tx_queue rx_queue tr tm->when retrnsmt uid timeout inode\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	return root
}

func TestLinuxPeer_IdentityFromProcFixture(t *testing.T) {
	root := fakeProcTree(t, false)
	pid, uid, err := linuxPeerPIDUID(root, testTCP(18437), testTCP(43826), 9999)
	if err != nil {
		t.Fatal(err)
	}
	if pid != 4242 || uid != 1000 {
		t.Fatalf("pid %d uid %d", pid, uid)
	}
	self, err := linuxIdentity(pid, root)
	if err != nil {
		t.Fatal(err)
	}
	if self.ProcessIdentity != pathHashIdentity([]byte("agent-binary")) || self.Strength != "path_hash" {
		t.Fatalf("self %+v", self)
	}
	if self.ChainTruncated || len(self.ParentChain) != 2 || self.ParentChain[0] != pathHashIdentity([]byte("shell-binary")) || self.Chain.Ancestors[1].PID != 1 {
		t.Fatalf("parents %+v truncated %v", self.ParentChain, self.ChainTruncated)
	}
}

func TestLinuxPeer_UnreadableCommandMarksChainIncomplete(t *testing.T) {
	for _, contents := range [][]byte{nil, []byte("unfinished")} {
		root := fakeProcTree(t, false)
		if err := os.WriteFile(filepath.Join(root, "4241", "cmdline"), contents, 0o644); err != nil {
			t.Fatal(err)
		}
		caller, err := linuxIdentity(4242, root)
		if err != nil || !caller.ChainTruncated {
			t.Fatalf("command %q: caller %+v, err %v", contents, caller, err)
		}
	}
}

func TestLinuxPeer_TwoOtherProcessesIsAnError(t *testing.T) {
	root := fakeProcTree(t, true)
	_, _, err := linuxPeerPIDUID(root, testTCP(18437), testTCP(43826), 9999)
	if err == nil || !strings.Contains(err.Error(), "found 2 processes") {
		t.Fatalf("err %v", err)
	}
}

func TestLinuxPeer_NoEstablishedSocketIsAnError(t *testing.T) {
	root := fakeProcTree(t, false)
	_, _, err := linuxPeerPIDUID(root, testTCP(18437), testTCP(40000), 9999)
	if err == nil || err.Error() != "capture peer was not found" {
		t.Fatalf("err %v", err)
	}
}

func TestParseProcUID(t *testing.T) {
	uid, err := parseProcUID("Name:\tagent\nUid:\t1000\t1000\t1000\t1000\nGid:\t1000\n")
	if err != nil || uid != 1000 {
		t.Fatalf("uid %d err %v", uid, err)
	}
	if _, err := parseProcUID("Name:\tagent\n"); err == nil {
		t.Fatal("a status with no Uid line was accepted")
	}
	if _, err := parseProcUID("Uid:\tnotanumber\n"); err == nil {
		t.Fatal("a non-numeric uid was accepted")
	}
}

func TestTCPInodes_RequiresEstablishedAndBothPorts(t *testing.T) {
	text := "sl local_address rem_address st tx_queue rx_queue tr tm->when retrnsmt uid timeout inode\n" +
		"   0: 0100007F:4805 0100007F:AB32 01 00000000:00000000 00:00000000 00000000  1000        0 424242 1 00000000 100 0 0 10 0\n" +
		"   3: 0200007F:4805 0100007F:AB32 01 00000000:00000000 00:00000000 00000000  1000        0 424245 1 00000000 100 0 0 10 0\n" +
		"   1: 0100007F:4805 0100007F:AB32 06 00000000:00000000 00:00000000 00000000  1000        0 424244 1 00000000 100 0 0 10 0\n"
	inodes, err := tcpInodesForEndpoints(text, testTCP(18437), testTCP(43826))
	if err != nil {
		t.Fatal(err)
	}
	if len(inodes) != 1 || inodes[0] != "424242" {
		t.Fatalf("inodes %v", inodes)
	}
	if _, err := tcpInodesForEndpoints("hdr\n   0: short\n", testTCP(18437), testTCP(43826)); err == nil {
		t.Fatal("a short socket line was accepted")
	}
	if _, err := tcpInodesForEndpoints("", testTCP(18437), testTCP(43826)); err == nil {
		t.Fatal("an empty socket table was accepted")
	}
	if _, err := tcpInodesForEndpoints(strings.TrimSuffix(text, "\n"), testTCP(18437), testTCP(43826)); err == nil {
		t.Fatal("an incomplete socket table was accepted")
	}
}

func TestProcEndpointIPv6(t *testing.T) {
	got, err := procEndpoint(&net.TCPAddr{IP: net.ParseIP("::1"), Port: 80})
	if err != nil || got != "00000000000000000000000001000000:0050" {
		t.Fatalf("endpoint %q err %v", got, err)
	}
}

func TestProcEndpointIPv4MappedIPv6(t *testing.T) {
	got, err := procEndpointFamily(testTCP(80), true)
	if err != nil || got != "0000000000000000FFFF00000100007F:0050" {
		t.Fatalf("endpoint %q err %v", got, err)
	}
}

func testTCP(port int) *net.TCPAddr { return &net.TCPAddr{IP: net.ParseIP("127.0.0.1"), Port: port} }

func TestLinuxPeer_RejectsIncompleteDescriptorScan(t *testing.T) {
	root := fakeProcTree(t, false)
	if err := os.RemoveAll(filepath.Join(root, "4241", "fd")); err != nil {
		t.Fatal(err)
	}
	if _, _, err := linuxPeerPIDUID(root, testTCP(18437), testTCP(43826), 9999); err == nil || !strings.Contains(err.Error(), "incomplete") {
		t.Fatalf("err %v", err)
	}
}
