package cmd

import (
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"

	"gitlab.com/telara-labs/telara-cli/services/cli/internal/agent"
	"gitlab.com/telara-labs/telara-cli/services/cli/internal/api"
	"gitlab.com/telara-labs/telara-cli/services/cli/internal/auth"
	"gitlab.com/telara-labs/telara-cli/services/cli/internal/config"
)

func TestLoginRepairPreservesExplicitSelectionWhenAnotherClientIsMissing(t *testing.T) {
	home := t.TempDir()
	t.Setenv("HOME", home)
	t.Setenv("PATH", t.TempDir())
	for _, name := range []string{".codex", ".cursor"} {
		if err := os.Mkdir(filepath.Join(home, name), 0700); err != nil {
			t.Fatal(err)
		}
	}
	const tenant = "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"
	const configID = "11111111-1111-4111-8111-111111111111"
	writer := agent.WriterByName("codex")
	if err := writer.Write(agent.ScopeGlobal, "telara", agent.MCPEntry{
		URL:     "https://example.invalid/v1/mcp",
		Headers: map[string]string{"Authorization": "Bearer telara_mcp_" + tenant + "_0123456789abcdef0123456789abcdef"},
	}); err != nil {
		t.Fatal(err)
	}
	if err := agent.SaveWiredGlobal(configID, "Chosen configuration"); err != nil {
		t.Fatal(err)
	}
	path := filepath.Join(home, ".codex", "config.toml")
	before, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	var requests atomic.Int32
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		requests.Add(1)
		http.Error(w, "unexpected credential request", http.StatusInternalServerError)
	}))
	defer server.Close()

	ensureMCPConfig(api.NewClient(server.URL, "token"), tenant)
	after, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	if string(before) != string(after) {
		t.Fatal("login repair changed the explicitly selected client's configuration")
	}
	if requests.Load() != 0 {
		t.Fatalf("login repair requested %d credentials", requests.Load())
	}
	if _, err := os.Stat(filepath.Join(home, ".cursor", "mcp.json")); !os.IsNotExist(err) {
		t.Fatalf("missing client was unexpectedly written: %v", err)
	}
	state, err := agent.LoadWiredState()
	if err != nil || state.Global == nil || state.Global.ConfigID != configID || state.Global.IsDefault() {
		t.Fatalf("explicit global selection changed: state=%+v error=%v", state, err)
	}
}

func TestCorruptWiredStateStopsLoginRepairAndExplicitWiring(t *testing.T) {
	home := t.TempDir()
	t.Setenv("HOME", home)
	t.Setenv("XDG_CONFIG_HOME", t.TempDir())
	t.Setenv("PATH", t.TempDir())
	if err := os.Mkdir(filepath.Join(home, ".cursor"), 0700); err != nil {
		t.Fatal(err)
	}
	dir, err := config.ConfigDir()
	if err != nil {
		t.Fatal(err)
	}
	path := filepath.Join(dir, "wired-state.json")
	const corrupt = "{broken"
	if err := os.WriteFile(path, []byte(corrupt), 0600); err != nil {
		t.Fatal(err)
	}
	var requests atomic.Int32
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		requests.Add(1)
		http.Error(w, "unexpected", http.StatusInternalServerError)
	}))
	defer server.Close()
	client := api.NewClient(server.URL, "token")
	if got := checkProjectContext(); got.status != "fail" || !strings.Contains(got.message, "cannot read selected configuration") {
		t.Fatalf("doctor treated corrupt state as absent: %+v", got)
	}
	if err := runConfigStatus(); err == nil {
		t.Fatal("config status accepted corrupt state")
	}
	if _, err := selectConfigInteractive(client); err == nil {
		t.Fatal("interactive selection accepted corrupt state")
	}
	ensureMCPConfig(client, "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa")
	if err := wireTools(client, &api.MCPConfig{ID: "11111111-1111-4111-8111-111111111111"}, agent.ScopeGlobal); err == nil {
		t.Fatal("explicit wiring accepted corrupt state")
	}
	if requests.Load() != 0 {
		t.Fatalf("unexpected API requests: %d", requests.Load())
	}
	if _, err := os.Stat(filepath.Join(home, ".cursor", "mcp.json")); !os.IsNotExist(err) {
		t.Fatalf("client changed: %v", err)
	}
	got, err := os.ReadFile(path)
	if err != nil || string(got) != corrupt {
		t.Fatalf("state changed: %q %v", got, err)
	}
}

func TestWiringDoesNotRevokeOldKeysWhenStateBecomesCorrupt(t *testing.T) {
	home := t.TempDir()
	t.Setenv("HOME", home)
	t.Setenv("XDG_CONFIG_HOME", t.TempDir())
	t.Setenv("PATH", t.TempDir())
	if err := os.Mkdir(filepath.Join(home, ".cursor"), 0700); err != nil {
		t.Fatal(err)
	}
	dir, err := config.ConfigDir()
	if err != nil {
		t.Fatal(err)
	}
	path := filepath.Join(dir, "wired-state.json")
	if err := agent.SaveWiredGlobal("old-id", "Old"); err != nil {
		t.Fatal(err)
	}
	const configID = "11111111-1111-4111-8111-111111111111"
	var keyListOrRevoke atomic.Int32
	var server *httptest.Server
	server = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		switch {
		case r.Method == http.MethodGet && r.URL.Path == "/v1/cli/configs/"+configID+"/deployments":
			_, _ = w.Write([]byte(`{"deployments":[{"id":"dep","scope_type":"user","scope_id":"u"}]}`))
		case r.Method == http.MethodPost && r.URL.Path == "/v1/cli/configs/"+configID+"/keys":
			if err := os.WriteFile(path, []byte("{broken"), 0600); err != nil {
				t.Error(err)
				return
			}
			_, _ = w.Write([]byte(`{"id":"new-key","raw_key":"telara_mcp_synthetic","mcp_url":"` + server.URL + `"}`))
		case r.URL.Path == "/v1/cli/configs/"+configID+"/keys" || strings.HasPrefix(r.URL.Path, "/v1/cli/keys/"):
			keyListOrRevoke.Add(1)
			http.Error(w, "unexpected key operation", http.StatusInternalServerError)
		default:
			_, _ = w.Write([]byte(`{"jsonrpc":"2.0","id":1,"result":{"tools":[]}}`))
		}
	}))
	defer server.Close()
	err = wireTools(api.NewClient(server.URL, "token"), &api.MCPConfig{ID: configID, Name: "Chosen"}, agent.ScopeGlobal)
	if err == nil || !strings.Contains(err.Error(), "clients were updated") {
		t.Fatalf("expected explicit partial-update error: %v", err)
	}
	if keyListOrRevoke.Load() != 0 {
		t.Fatal("old keys were inspected or revoked after state save failed")
	}
	got, err := os.ReadFile(path)
	if err != nil || string(got) != "{broken" {
		t.Fatalf("corrupt state changed: %q %v", got, err)
	}
}

func TestWhoamiReportsCorruptWiredState(t *testing.T) {
	t.Setenv("HOME", t.TempDir())
	t.Setenv("XDG_CONFIG_HOME", t.TempDir())
	dir, err := config.ConfigDir()
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, "wired-state.json"), []byte("{broken"), 0600); err != nil {
		t.Fatal(err)
	}
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`{"user_id":"u","email":"test@example.invalid","display_name":"Test"}`))
	}))
	defer server.Close()
	original := prefs
	prefs = &config.Prefs{APIURL: server.URL}
	defer func() { prefs = original }()
	if err := auth.SaveToken(server.URL, "synthetic-token"); err != nil {
		t.Fatal(err)
	}
	if err := whoamiCmd.RunE(whoamiCmd, nil); err == nil || !strings.Contains(err.Error(), "parse wired state") {
		t.Fatalf("whoami hid corrupt state: %v", err)
	}
}

func TestLoginPreservesUnverifiedExistingCredential(t *testing.T) {
	for _, keyTenant := range []string{"aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa", "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb"} {
		t.Run(keyTenant, func(t *testing.T) {
			home := t.TempDir()
			t.Setenv("HOME", home)
			t.Setenv("XDG_CONFIG_HOME", t.TempDir())
			t.Setenv("PATH", t.TempDir())
			for _, name := range []string{".codex", ".cursor"} {
				if err := os.Mkdir(filepath.Join(home, name), 0700); err != nil {
					t.Fatal(err)
				}
			}
			writer := agent.WriterByName("codex")
			if err := writer.Write(agent.ScopeGlobal, "telara", agent.MCPEntry{URL: "https://example.invalid/v1/mcp", Headers: map[string]string{"Authorization": "Bearer telara_mcp_" + keyTenant + "_0123456789abcdef0123456789abcdef"}}); err != nil {
				t.Fatal(err)
			}
			path := filepath.Join(home, ".codex", "config.toml")
			before, err := os.ReadFile(path)
			if err != nil {
				t.Fatal(err)
			}
			var requests atomic.Int32
			server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { requests.Add(1); http.Error(w, "unexpected", 500) }))
			defer server.Close()
			ensureMCPConfig(api.NewClient(server.URL, "token"), "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa")
			after, err := os.ReadFile(path)
			if err != nil || string(after) != string(before) {
				t.Fatalf("existing configuration changed: %v", err)
			}
			if requests.Load() != 0 {
				t.Fatalf("unexpected requests: %d", requests.Load())
			}
			if _, err := os.Stat(filepath.Join(home, ".cursor", "mcp.json")); !os.IsNotExist(err) {
				t.Fatalf("missing client unexpectedly written: %v", err)
			}
		})
	}
}

func TestLoginBootstrapsWhenNoTelaraEntryExists(t *testing.T) {
	home := t.TempDir()
	t.Setenv("HOME", home)
	t.Setenv("XDG_CONFIG_HOME", t.TempDir())
	t.Setenv("PATH", t.TempDir())
	if err := os.Mkdir(filepath.Join(home, ".cursor"), 0700); err != nil {
		t.Fatal(err)
	}
	var issues atomic.Int32
	var server *httptest.Server
	server = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method == http.MethodPost && r.URL.Path == "/v1/cli/configs/base/key" {
			issues.Add(1)
			w.Header().Set("Content-Type", "application/json")
			_, _ = w.Write([]byte(`{"base_key":"synthetic-key","key_id":"key-77","scope_type":"user","scope_id":"user-1","mcp_config_id":"11111111-1111-4111-8111-111111111111","config_name":"Personal","mcp_url":"` + server.URL + `/mcp"}`))
			return
		}
		http.Error(w, "no discovery", http.StatusNotFound)
	}))
	defer server.Close()
	ensureMCPConfig(api.NewClient(server.URL, "token"), "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa")
	entries, err := agent.WriterByName("cursor").Read(agent.ScopeGlobal)
	if err != nil {
		t.Fatal(err)
	}
	if issues.Load() != 1 || entries["telara"].Headers["Authorization"] != "Bearer synthetic-key" {
		t.Fatalf("bootstrap did not wire issued key: issues=%d entry=%+v", issues.Load(), entries["telara"])
	}
}
