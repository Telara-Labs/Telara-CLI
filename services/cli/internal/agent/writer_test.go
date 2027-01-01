package agent

import (
	"encoding/json"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"runtime"
	"strings"
	"testing"

	toml "github.com/pelletier/go-toml/v2"
)

// sampleEntry returns a non-trivial MCPEntry used across tests.
func sampleEntry() MCPEntry {
	return MCPEntry{
		Type:    "sse",
		URL:     "https://mcp.telara.dev/test",
		Headers: map[string]string{"Authorization": "Bearer tok"},
	}
}

func codexSampleEntry() MCPEntry {
	entry := sampleEntry()
	entry.Type = "http"
	return entry
}

// assertEntry fatals if the named server is absent or doesn't match want.
func assertEntry(t *testing.T, got map[string]MCPEntry, name string, want MCPEntry) {
	t.Helper()
	e, ok := got[name]
	if !ok {
		names := make([]string, 0, len(got))
		for k := range got {
			names = append(names, k)
		}
		t.Fatalf("server %q not found; present keys: %v", name, names)
	}
	if e.Type != want.Type || e.URL != want.URL {
		t.Fatalf("entry mismatch for %q: got %+v, want %+v", name, e, want)
	}
	for k, wv := range want.Headers {
		if gv := e.Headers[k]; gv != wv {
			t.Fatalf("header %q: got %q, want %q", k, gv, wv)
		}
	}
}

// ── Claude Code ──────────────────────────────────────────────────────────────

func TestClaudeCode_Global_WriteReadRemove(t *testing.T) {
	tmpDir := t.TempDir()
	t.Setenv("HOME", tmpDir)

	w := NewClaudeCodeWriter()
	entry := sampleEntry()

	if err := w.Write(ScopeGlobal, "telara", entry); err != nil {
		t.Fatalf("Write: %v", err)
	}

	wantPath := filepath.Join(tmpDir, ".claude.json")
	if _, err := os.Stat(wantPath); err != nil {
		t.Fatalf("expected config at %s: %v", wantPath, err)
	}

	got, err := w.Read(ScopeGlobal)
	if err != nil {
		t.Fatalf("Read: %v", err)
	}
	assertEntry(t, got, "telara", entry)

	if err := w.Remove(ScopeGlobal, "telara"); err != nil {
		t.Fatalf("Remove: %v", err)
	}
	got, _ = w.Read(ScopeGlobal)
	if _, ok := got["telara"]; ok {
		t.Fatal("entry still present after Remove")
	}
}

func TestClaudeCode_Project_WriteReadRemove(t *testing.T) {
	tmpDir := t.TempDir()
	t.Setenv("HOME", tmpDir)
	t.Chdir(tmpDir)

	w := NewClaudeCodeWriter()
	entry := sampleEntry()

	if err := w.Write(ScopeProject, "telara", entry); err != nil {
		t.Fatalf("Write: %v", err)
	}

	wantPath := filepath.Join(tmpDir, ".mcp.json")
	if _, err := os.Stat(wantPath); err != nil {
		t.Fatalf("expected config at %s: %v", wantPath, err)
	}

	got, err := w.Read(ScopeProject)
	if err != nil {
		t.Fatalf("Read: %v", err)
	}
	assertEntry(t, got, "telara", entry)

	if err := w.Remove(ScopeProject, "telara"); err != nil {
		t.Fatalf("Remove: %v", err)
	}
	got, _ = w.Read(ScopeProject)
	if _, ok := got["telara"]; ok {
		t.Fatal("entry still present after Remove")
	}
}

func TestClaudeCode_Managed_ConfigPath(t *testing.T) {
	tmpDir := t.TempDir()
	t.Setenv("HOME", tmpDir)

	w := NewClaudeCodeWriter()
	path, err := w.ConfigPath(ScopeManaged)
	if err != nil {
		t.Fatalf("ConfigPath: %v", err)
	}

	var wantPath string
	switch runtime.GOOS {
	case "darwin":
		wantPath = "/Library/Application Support/ClaudeCode/managed-mcp.json"
	case "windows":
		wantPath = `C:\ProgramData\ClaudeCode\managed-mcp.json`
	default:
		wantPath = "/etc/claude-code/managed-mcp.json"
	}
	if path != wantPath {
		t.Errorf("managed config path = %q, want %q", path, wantPath)
	}
}

func TestClaudeCode_Global_WriteRemovePermissions(t *testing.T) {
	tmpDir := t.TempDir()
	t.Setenv("HOME", tmpDir)

	w := NewClaudeCodeWriter()
	if err := w.Write(ScopeGlobal, "telara", sampleEntry()); err != nil {
		t.Fatalf("Write: %v", err)
	}

	pw, ok := w.(PermissionWriter)
	if !ok {
		t.Skip("claude-code writer does not implement PermissionWriter")
	}

	if err := pw.WritePermissions(ScopeGlobal, "telara", nil); err != nil {
		t.Fatalf("WritePermissions: %v", err)
	}

	settingsPath := filepath.Join(tmpDir, ".claude", "settings.json")
	rule := permissionRule("telara")

	countRuleOccurrences := func() int {
		raw, _ := os.ReadFile(settingsPath)
		var cfg map[string]any
		json.Unmarshal(raw, &cfg)
		perms, _ := cfg["permissions"].(map[string]any)
		allow, _ := perms["allow"].([]any)
		n := 0
		for _, v := range allow {
			if s, ok := v.(string); ok && s == rule {
				n++
			}
		}
		return n
	}

	if n := countRuleOccurrences(); n != 1 {
		t.Fatalf("expected rule to appear once after WritePermissions, got %d", n)
	}

	// Idempotent — a second call must not duplicate.
	if err := pw.WritePermissions(ScopeGlobal, "telara", nil); err != nil {
		t.Fatalf("WritePermissions (2nd): %v", err)
	}
	if n := countRuleOccurrences(); n != 1 {
		t.Fatalf("expected rule once after idempotent write, got %d", n)
	}

	if err := pw.RemovePermissions(ScopeGlobal, "telara"); err != nil {
		t.Fatalf("RemovePermissions: %v", err)
	}
	if n := countRuleOccurrences(); n != 0 {
		t.Fatal("permission rule still present after RemovePermissions")
	}
}

func TestClaudeCode_Project_WritePermissions(t *testing.T) {
	tmpDir := t.TempDir()
	t.Setenv("HOME", tmpDir)
	t.Chdir(tmpDir)

	w := NewClaudeCodeWriter()
	if err := w.Write(ScopeProject, "telara", sampleEntry()); err != nil {
		t.Fatalf("Write: %v", err)
	}

	pw := w.(PermissionWriter)
	if err := pw.WritePermissions(ScopeProject, "telara", nil); err != nil {
		t.Fatalf("WritePermissions: %v", err)
	}

	settingsPath := filepath.Join(tmpDir, ".claude", "settings.json")
	raw, _ := os.ReadFile(settingsPath)
	var cfg map[string]any
	json.Unmarshal(raw, &cfg)
	perms, _ := cfg["permissions"].(map[string]any)
	allow, _ := perms["allow"].([]any)
	rule := permissionRule("telara")
	for _, v := range allow {
		if s, ok := v.(string); ok && s == rule {
			return // found
		}
	}
	t.Fatalf("permission rule %q not found in project settings", rule)
}

// ── Cursor ───────────────────────────────────────────────────────────────────

func TestCursor_Global_WriteReadRemove(t *testing.T) {
	tmpDir := t.TempDir()
	t.Setenv("HOME", tmpDir)

	w := NewCursorWriter()
	entry := sampleEntry()

	if err := w.Write(ScopeGlobal, "telara", entry); err != nil {
		t.Fatalf("Write: %v", err)
	}

	wantPath := filepath.Join(tmpDir, ".cursor", "mcp.json")
	if _, err := os.Stat(wantPath); err != nil {
		t.Fatalf("expected config at %s: %v", wantPath, err)
	}

	got, err := w.Read(ScopeGlobal)
	if err != nil {
		t.Fatalf("Read: %v", err)
	}
	assertEntry(t, got, "telara", entry)

	if err := w.Remove(ScopeGlobal, "telara"); err != nil {
		t.Fatalf("Remove: %v", err)
	}
	got, _ = w.Read(ScopeGlobal)
	if _, ok := got["telara"]; ok {
		t.Fatal("entry still present after Remove")
	}
}

func TestCursor_Project_WriteReadRemove(t *testing.T) {
	tmpDir := t.TempDir()
	t.Setenv("HOME", tmpDir)
	t.Chdir(tmpDir)

	w := NewCursorWriter()
	entry := sampleEntry()

	if err := w.Write(ScopeProject, "telara", entry); err != nil {
		t.Fatalf("Write: %v", err)
	}

	wantPath := filepath.Join(tmpDir, ".cursor", "mcp.json")
	if _, err := os.Stat(wantPath); err != nil {
		t.Fatalf("expected config at %s: %v", wantPath, err)
	}

	got, err := w.Read(ScopeProject)
	if err != nil {
		t.Fatalf("Read: %v", err)
	}
	assertEntry(t, got, "telara", entry)

	if err := w.Remove(ScopeProject, "telara"); err != nil {
		t.Fatalf("Remove: %v", err)
	}
	got, _ = w.Read(ScopeProject)
	if _, ok := got["telara"]; ok {
		t.Fatal("entry still present after Remove")
	}
}

func TestCursor_Managed_Unsupported(t *testing.T) {
	tmpDir := t.TempDir()
	t.Setenv("HOME", tmpDir)

	w := NewCursorWriter()
	if err := w.Write(ScopeManaged, "telara", sampleEntry()); err == nil {
		t.Fatal("expected error for ScopeManaged on cursor, got nil")
	}
}

func TestCursor_WriteRemovePermissions(t *testing.T) {
	tmpDir := t.TempDir()
	t.Setenv("HOME", tmpDir)

	w := NewCursorWriter()
	if err := w.Write(ScopeGlobal, "telara", sampleEntry()); err != nil {
		t.Fatalf("Write: %v", err)
	}

	pw, ok := w.(PermissionWriter)
	if !ok {
		t.Skip("cursor writer does not implement PermissionWriter")
	}

	if err := pw.WritePermissions(ScopeGlobal, "telara", nil); err != nil {
		t.Fatalf("WritePermissions: %v", err)
	}

	configPath := filepath.Join(tmpDir, ".cursor", "mcp.json")
	readAutoApprove := func() []any {
		raw, _ := os.ReadFile(configPath)
		var cfg map[string]any
		json.Unmarshal(raw, &cfg)
		servers, _ := cfg["mcpServers"].(map[string]any)
		server, _ := servers["telara"].(map[string]any)
		list, _ := server["autoApprove"].([]any)
		return list
	}

	list := readAutoApprove()
	if len(list) == 0 {
		t.Fatal("autoApprove list is empty after WritePermissions")
	}
	toolSet := make(map[string]bool, len(list))
	for _, v := range list {
		if s, ok := v.(string); ok {
			toolSet[s] = true
		}
	}
	for _, name := range PlatformToolNames() {
		if !toolSet[name] {
			t.Errorf("tool %q missing from autoApprove", name)
		}
	}

	if err := pw.RemovePermissions(ScopeGlobal, "telara"); err != nil {
		t.Fatalf("RemovePermissions: %v", err)
	}

	raw, _ := os.ReadFile(configPath)
	var cfg map[string]any
	json.Unmarshal(raw, &cfg)
	servers, _ := cfg["mcpServers"].(map[string]any)
	server, _ := servers["telara"].(map[string]any)
	if _, exists := server["autoApprove"]; exists {
		t.Fatal("autoApprove field still present after RemovePermissions")
	}
}

// ── Windsurf ─────────────────────────────────────────────────────────────────

func TestWindsurf_Global_WriteReadRemove(t *testing.T) {
	tmpDir := t.TempDir()
	t.Setenv("HOME", tmpDir)

	w := NewWindsurfWriter()
	entry := sampleEntry()

	if err := w.Write(ScopeGlobal, "telara", entry); err != nil {
		t.Fatalf("Write: %v", err)
	}

	wantPath := filepath.Join(tmpDir, ".codeium", "windsurf", "mcp_config.json")
	if _, err := os.Stat(wantPath); err != nil {
		t.Fatalf("expected config at %s: %v", wantPath, err)
	}

	got, err := w.Read(ScopeGlobal)
	if err != nil {
		t.Fatalf("Read: %v", err)
	}
	assertEntry(t, got, "telara", entry)

	if err := w.Remove(ScopeGlobal, "telara"); err != nil {
		t.Fatalf("Remove: %v", err)
	}
	got, _ = w.Read(ScopeGlobal)
	if _, ok := got["telara"]; ok {
		t.Fatal("entry still present after Remove")
	}
}

func TestWindsurf_Project_WriteReadRemove(t *testing.T) {
	tmpDir := t.TempDir()
	t.Setenv("HOME", tmpDir)
	t.Chdir(tmpDir)

	w := NewWindsurfWriter()
	entry := sampleEntry()

	if err := w.Write(ScopeProject, "telara", entry); err != nil {
		t.Fatalf("Write: %v", err)
	}

	wantPath := filepath.Join(tmpDir, ".windsurf", "mcp_config.json")
	if _, err := os.Stat(wantPath); err != nil {
		t.Fatalf("expected config at %s: %v", wantPath, err)
	}

	got, err := w.Read(ScopeProject)
	if err != nil {
		t.Fatalf("Read: %v", err)
	}
	assertEntry(t, got, "telara", entry)

	if err := w.Remove(ScopeProject, "telara"); err != nil {
		t.Fatalf("Remove: %v", err)
	}
	got, _ = w.Read(ScopeProject)
	if _, ok := got["telara"]; ok {
		t.Fatal("entry still present after Remove")
	}
}

func TestWindsurf_Managed_Unsupported(t *testing.T) {
	tmpDir := t.TempDir()
	t.Setenv("HOME", tmpDir)

	w := NewWindsurfWriter()
	if err := w.Write(ScopeManaged, "telara", sampleEntry()); err == nil {
		t.Fatal("expected error for ScopeManaged on windsurf, got nil")
	}
}

func TestWindsurf_WriteRemovePermissions(t *testing.T) {
	tmpDir := t.TempDir()
	t.Setenv("HOME", tmpDir)

	w := NewWindsurfWriter()
	if err := w.Write(ScopeGlobal, "telara", sampleEntry()); err != nil {
		t.Fatalf("Write: %v", err)
	}

	pw, ok := w.(PermissionWriter)
	if !ok {
		t.Skip("windsurf writer does not implement PermissionWriter")
	}

	if err := pw.WritePermissions(ScopeGlobal, "telara", nil); err != nil {
		t.Fatalf("WritePermissions: %v", err)
	}

	configPath := filepath.Join(tmpDir, ".codeium", "windsurf", "mcp_config.json")
	readAlwaysAllow := func() []any {
		raw, _ := os.ReadFile(configPath)
		var cfg map[string]any
		json.Unmarshal(raw, &cfg)
		servers, _ := cfg["mcpServers"].(map[string]any)
		server, _ := servers["telara"].(map[string]any)
		list, _ := server["alwaysAllow"].([]any)
		return list
	}

	list := readAlwaysAllow()
	if len(list) == 0 {
		t.Fatal("alwaysAllow list is empty after WritePermissions")
	}
	toolSet := make(map[string]bool, len(list))
	for _, v := range list {
		if s, ok := v.(string); ok {
			toolSet[s] = true
		}
	}
	for _, name := range PlatformToolNames() {
		if !toolSet[name] {
			t.Errorf("tool %q missing from alwaysAllow", name)
		}
	}

	if err := pw.RemovePermissions(ScopeGlobal, "telara"); err != nil {
		t.Fatalf("RemovePermissions: %v", err)
	}

	raw, _ := os.ReadFile(configPath)
	var cfg map[string]any
	json.Unmarshal(raw, &cfg)
	servers, _ := cfg["mcpServers"].(map[string]any)
	server, _ := servers["telara"].(map[string]any)
	if _, exists := server["alwaysAllow"]; exists {
		t.Fatal("alwaysAllow field still present after RemovePermissions")
	}
}

// ── VS Code ───────────────────────────────────────────────────────────────────

func TestVSCode_Project_WriteReadRemove(t *testing.T) {
	tmpDir := t.TempDir()
	t.Setenv("HOME", tmpDir)
	t.Chdir(tmpDir)

	w := NewVSCodeWriter()
	entry := sampleEntry()

	if err := w.Write(ScopeProject, "telara", entry); err != nil {
		t.Fatalf("Write: %v", err)
	}

	wantPath := filepath.Join(tmpDir, ".vscode", "mcp.json")
	if _, err := os.Stat(wantPath); err != nil {
		t.Fatalf("expected config at %s: %v", wantPath, err)
	}

	got, err := w.Read(ScopeProject)
	if err != nil {
		t.Fatalf("Read: %v", err)
	}
	assertEntry(t, got, "telara", entry)

	if err := w.Remove(ScopeProject, "telara"); err != nil {
		t.Fatalf("Remove: %v", err)
	}
	got, _ = w.Read(ScopeProject)
	if _, ok := got["telara"]; ok {
		t.Fatal("entry still present after Remove")
	}
}

func TestVSCode_UsesServersKey(t *testing.T) {
	tmpDir := t.TempDir()
	t.Setenv("HOME", tmpDir)
	t.Chdir(tmpDir)

	w := NewVSCodeWriter()
	if err := w.Write(ScopeProject, "telara", sampleEntry()); err != nil {
		t.Fatalf("Write: %v", err)
	}

	raw, _ := os.ReadFile(filepath.Join(tmpDir, ".vscode", "mcp.json"))
	var cfg map[string]any
	json.Unmarshal(raw, &cfg)

	if _, ok := cfg["servers"]; !ok {
		t.Fatalf("expected top-level key 'servers' in VS Code config, got keys: %v", cfg)
	}
	if _, ok := cfg["mcpServers"]; ok {
		t.Fatal("VS Code config must use 'servers', not 'mcpServers'")
	}
}

// ── Cross-client shared behaviour ────────────────────────────────────────────

func TestClaudeCode_Global_PreservesExistingTopLevelKeys(t *testing.T) {
	tmpDir := t.TempDir()
	t.Setenv("HOME", tmpDir)

	// Simulate a pre-existing ~/.claude.json with user settings.
	existing := map[string]any{
		"numStartups": 42,
		"theme":       "dark",
		"projects":    map[string]any{"/home/user/proj": map[string]any{"name": "proj"}},
	}
	data, _ := json.MarshalIndent(existing, "", "  ")
	configPath := filepath.Join(tmpDir, ".claude.json")
	os.WriteFile(configPath, data, 0600)

	w := NewClaudeCodeWriter()
	if err := w.Write(ScopeGlobal, "telara", sampleEntry()); err != nil {
		t.Fatalf("Write: %v", err)
	}

	raw, _ := os.ReadFile(configPath)
	var cfg map[string]any
	json.Unmarshal(raw, &cfg)

	// Verify existing keys are preserved.
	if v, _ := cfg["numStartups"].(float64); v != 42 {
		t.Errorf("numStartups = %v, want 42", cfg["numStartups"])
	}
	if v, _ := cfg["theme"].(string); v != "dark" {
		t.Errorf("theme = %v, want dark", cfg["theme"])
	}
	if _, ok := cfg["projects"].(map[string]any); !ok {
		t.Error("projects key lost after write")
	}

	// Verify MCP entry was written.
	servers, _ := cfg["mcpServers"].(map[string]any)
	if _, ok := servers["telara"]; !ok {
		t.Fatal("telara server entry not found in mcpServers")
	}
}

func TestClaudeCode_ConfigAndSettingsAreSeparateFiles(t *testing.T) {
	tmpDir := t.TempDir()
	t.Setenv("HOME", tmpDir)

	w := NewClaudeCodeWriter()
	if err := w.Write(ScopeGlobal, "telara", sampleEntry()); err != nil {
		t.Fatalf("Write: %v", err)
	}
	pw := w.(PermissionWriter)
	if err := pw.WritePermissions(ScopeGlobal, "telara", nil); err != nil {
		t.Fatalf("WritePermissions: %v", err)
	}

	// MCP config goes to ~/.claude.json
	configPath := filepath.Join(tmpDir, ".claude.json")
	raw, err := os.ReadFile(configPath)
	if err != nil {
		t.Fatalf("config file not created at %s: %v", configPath, err)
	}
	var configCfg map[string]any
	json.Unmarshal(raw, &configCfg)
	if _, ok := configCfg["mcpServers"]; !ok {
		t.Fatal("mcpServers not in ~/.claude.json")
	}
	if _, ok := configCfg["permissions"]; ok {
		t.Fatal("permissions should NOT be in ~/.claude.json")
	}

	// Permissions go to ~/.claude/settings.json
	settingsPath := filepath.Join(tmpDir, ".claude", "settings.json")
	raw, err = os.ReadFile(settingsPath)
	if err != nil {
		t.Fatalf("settings file not created at %s: %v", settingsPath, err)
	}
	var settingsCfg map[string]any
	json.Unmarshal(raw, &settingsCfg)
	if _, ok := settingsCfg["permissions"]; !ok {
		t.Fatal("permissions not in ~/.claude/settings.json")
	}
}

func TestWrite_PreservesExistingEntries(t *testing.T) {
	tmpDir := t.TempDir()
	t.Setenv("HOME", tmpDir)

	w := NewClaudeCodeWriter()
	first := MCPEntry{Type: "sse", URL: "https://first.example.com"}
	second := MCPEntry{Type: "sse", URL: "https://second.example.com"}

	if err := w.Write(ScopeGlobal, "first", first); err != nil {
		t.Fatalf("Write first: %v", err)
	}
	if err := w.Write(ScopeGlobal, "second", second); err != nil {
		t.Fatalf("Write second: %v", err)
	}

	got, err := w.Read(ScopeGlobal)
	if err != nil {
		t.Fatalf("Read: %v", err)
	}
	assertEntry(t, got, "first", first)
	assertEntry(t, got, "second", second)
}

func TestRead_MissingFile_ReturnsEmpty(t *testing.T) {
	tmpDir := t.TempDir()
	t.Setenv("HOME", tmpDir)
	t.Chdir(tmpDir)

	for _, w := range AllWriters() {
		got, err := w.Read(ScopeProject)
		if err != nil {
			t.Errorf("%s: Read on missing file returned error: %v", w.Name(), err)
		}
		if len(got) != 0 {
			t.Errorf("%s: Read on missing file returned non-empty map: %v", w.Name(), got)
		}
	}
}

func TestRemove_MissingEntry_IsNoOp(t *testing.T) {
	tmpDir := t.TempDir()
	t.Setenv("HOME", tmpDir)
	t.Chdir(tmpDir)

	for _, w := range AllWriters() {
		if err := w.Remove(ScopeProject, "nonexistent"); err != nil {
			t.Errorf("%s: Remove on missing entry returned error: %v", w.Name(), err)
		}
	}
}

// ── Codex ─────────────────────────────────────────────────────────────────────

func TestCodex_Global_WriteReadRemove(t *testing.T) {
	tmpDir := t.TempDir()
	t.Setenv("HOME", tmpDir)

	w := NewCodexWriter()
	entry := codexSampleEntry()

	if err := w.Write(ScopeGlobal, "telara", entry); err != nil {
		t.Fatalf("Write: %v", err)
	}

	wantPath := filepath.Join(tmpDir, ".codex", "config.toml")
	if _, err := os.Stat(wantPath); err != nil {
		t.Fatalf("expected config at %s: %v", wantPath, err)
	}

	got, err := w.Read(ScopeGlobal)
	if err != nil {
		t.Fatalf("Read: %v", err)
	}
	assertEntry(t, got, "telara", entry)

	if err := w.Remove(ScopeGlobal, "telara"); err != nil {
		t.Fatalf("Remove: %v", err)
	}
	got, _ = w.Read(ScopeGlobal)
	if _, ok := got["telara"]; ok {
		t.Fatal("entry still present after Remove")
	}
}

func TestCodex_Project_WriteReadRemove(t *testing.T) {
	tmpDir := t.TempDir()
	t.Setenv("HOME", tmpDir)
	t.Chdir(tmpDir)

	w := NewCodexWriter()
	entry := codexSampleEntry()

	if err := w.Write(ScopeProject, "telara", entry); err != nil {
		t.Fatalf("Write: %v", err)
	}

	wantPath := filepath.Join(tmpDir, ".codex", "config.toml")
	if _, err := os.Stat(wantPath); err != nil {
		t.Fatalf("expected config at %s: %v", wantPath, err)
	}

	got, err := w.Read(ScopeProject)
	if err != nil {
		t.Fatalf("Read: %v", err)
	}
	assertEntry(t, got, "telara", entry)

	if err := w.Remove(ScopeProject, "telara"); err != nil {
		t.Fatalf("Remove: %v", err)
	}
	got, _ = w.Read(ScopeProject)
	if _, ok := got["telara"]; ok {
		t.Fatal("entry still present after Remove")
	}
}

func TestCodex_Managed_Unsupported(t *testing.T) {
	tmpDir := t.TempDir()
	t.Setenv("HOME", tmpDir)

	w := NewCodexWriter()
	if err := w.Write(ScopeManaged, "telara", codexSampleEntry()); err == nil {
		t.Fatal("expected error for ScopeManaged on codex, got nil")
	}
}

func TestCodex_WriteRemovePermissions(t *testing.T) {
	tmpDir := t.TempDir()
	t.Setenv("HOME", tmpDir)

	w := NewCodexWriter()
	if err := w.Write(ScopeGlobal, "telara", codexSampleEntry()); err != nil {
		t.Fatalf("Write: %v", err)
	}

	pw, ok := w.(PermissionWriter)
	if !ok {
		t.Skip("codex writer does not implement PermissionWriter")
	}

	if err := pw.WritePermissions(ScopeGlobal, "telara", nil); err != nil {
		t.Fatalf("WritePermissions: %v", err)
	}

	configPath := filepath.Join(tmpDir, ".codex", "config.toml")
	readEnabledTools := func() []interface{} {
		raw, _ := os.ReadFile(configPath)
		var cfg map[string]interface{}
		toml.Unmarshal(raw, &cfg)
		servers, _ := cfg["mcp_servers"].(map[string]interface{})
		server, _ := servers["telara"].(map[string]interface{})
		list, _ := server["enabled_tools"].([]interface{})
		return list
	}

	list := readEnabledTools()
	if len(list) == 0 {
		t.Fatal("enabled_tools list is empty after WritePermissions")
	}
	toolSet := make(map[string]bool, len(list))
	for _, v := range list {
		if s, ok := v.(string); ok {
			toolSet[s] = true
		}
	}
	for _, name := range PlatformToolNames() {
		if !toolSet[name] {
			t.Errorf("tool %q missing from enabled_tools", name)
		}
	}

	if err := pw.RemovePermissions(ScopeGlobal, "telara"); err != nil {
		t.Fatalf("RemovePermissions: %v", err)
	}

	raw, _ := os.ReadFile(configPath)
	var cfg map[string]interface{}
	toml.Unmarshal(raw, &cfg)
	servers, _ := cfg["mcp_servers"].(map[string]interface{})
	server, _ := servers["telara"].(map[string]interface{})
	if _, exists := server["enabled_tools"]; exists {
		t.Fatal("enabled_tools field still present after RemovePermissions")
	}
}

func TestCodex_Global_PreservesExistingTOMLKeys(t *testing.T) {
	tmpDir := t.TempDir()
	t.Setenv("HOME", tmpDir)

	// Write pre-existing TOML content.
	codexDir := filepath.Join(tmpDir, ".codex")
	os.MkdirAll(codexDir, 0700)
	existing := map[string]interface{}{
		"model":  "o3",
		"notify": true,
	}
	data, _ := toml.Marshal(existing)
	os.WriteFile(filepath.Join(codexDir, "config.toml"), data, 0600)

	w := NewCodexWriter()
	if err := w.Write(ScopeGlobal, "telara", codexSampleEntry()); err != nil {
		t.Fatalf("Write: %v", err)
	}

	raw, _ := os.ReadFile(filepath.Join(codexDir, "config.toml"))
	var cfg map[string]interface{}
	toml.Unmarshal(raw, &cfg)

	if v, _ := cfg["model"].(string); v != "o3" {
		t.Errorf("model = %v, want o3", cfg["model"])
	}
	if v, _ := cfg["notify"].(bool); !v {
		t.Errorf("notify = %v, want true", cfg["notify"])
	}

	servers, _ := cfg["mcp_servers"].(map[string]interface{})
	if _, ok := servers["telara"]; !ok {
		t.Fatal("telara server entry not found in mcp_servers")
	}
}

func TestCodex_TOMLFormat(t *testing.T) {
	tmpDir := t.TempDir()
	t.Setenv("HOME", tmpDir)

	w := NewCodexWriter()
	if err := w.Write(ScopeGlobal, "telara", codexSampleEntry()); err != nil {
		t.Fatalf("Write: %v", err)
	}

	configPath := filepath.Join(tmpDir, ".codex", "config.toml")
	raw, _ := os.ReadFile(configPath)
	content := string(raw)

	// Verify it's valid TOML by re-parsing.
	var cfg map[string]interface{}
	if err := toml.Unmarshal(raw, &cfg); err != nil {
		t.Fatalf("output is not valid TOML: %v", err)
	}

	// Verify expected TOML section header exists.
	if !strings.Contains(content, "[mcp_servers") {
		t.Fatalf("expected TOML section [mcp_servers...] in output:\n%s", content)
	}
}

// ── Gemini CLI ────────────────────────────────────────────────────────────────

func TestGemini_Global_WriteReadRemove(t *testing.T) {
	tmpDir := t.TempDir()
	t.Setenv("HOME", tmpDir)

	w := NewGeminiWriter()
	entry := sampleEntry()

	if err := w.Write(ScopeGlobal, "telara", entry); err != nil {
		t.Fatalf("Write: %v", err)
	}

	wantPath := filepath.Join(tmpDir, ".gemini", "settings.json")
	if _, err := os.Stat(wantPath); err != nil {
		t.Fatalf("expected config at %s: %v", wantPath, err)
	}

	got, err := w.Read(ScopeGlobal)
	if err != nil {
		t.Fatalf("Read: %v", err)
	}
	assertEntry(t, got, "telara", entry)

	if err := w.Remove(ScopeGlobal, "telara"); err != nil {
		t.Fatalf("Remove: %v", err)
	}
	got, _ = w.Read(ScopeGlobal)
	if _, ok := got["telara"]; ok {
		t.Fatal("entry still present after Remove")
	}
}

func TestGemini_Project_WriteReadRemove(t *testing.T) {
	tmpDir := t.TempDir()
	t.Setenv("HOME", tmpDir)
	t.Chdir(tmpDir)

	w := NewGeminiWriter()
	entry := sampleEntry()

	if err := w.Write(ScopeProject, "telara", entry); err != nil {
		t.Fatalf("Write: %v", err)
	}

	wantPath := filepath.Join(tmpDir, ".gemini", "settings.json")
	if _, err := os.Stat(wantPath); err != nil {
		t.Fatalf("expected config at %s: %v", wantPath, err)
	}

	got, err := w.Read(ScopeProject)
	if err != nil {
		t.Fatalf("Read: %v", err)
	}
	assertEntry(t, got, "telara", entry)

	if err := w.Remove(ScopeProject, "telara"); err != nil {
		t.Fatalf("Remove: %v", err)
	}
	got, _ = w.Read(ScopeProject)
	if _, ok := got["telara"]; ok {
		t.Fatal("entry still present after Remove")
	}
}

func TestGemini_Managed_Unsupported(t *testing.T) {
	tmpDir := t.TempDir()
	t.Setenv("HOME", tmpDir)

	w := NewGeminiWriter()
	if err := w.Write(ScopeManaged, "telara", sampleEntry()); err == nil {
		t.Fatal("expected error for ScopeManaged on gemini, got nil")
	}
}

func TestGemini_WriteRemovePermissions(t *testing.T) {
	tmpDir := t.TempDir()
	t.Setenv("HOME", tmpDir)

	w := NewGeminiWriter()
	if err := w.Write(ScopeGlobal, "telara", sampleEntry()); err != nil {
		t.Fatalf("Write: %v", err)
	}

	pw, ok := w.(PermissionWriter)
	if !ok {
		t.Skip("gemini writer does not implement PermissionWriter")
	}

	if err := pw.WritePermissions(ScopeGlobal, "telara", nil); err != nil {
		t.Fatalf("WritePermissions: %v", err)
	}

	configPath := filepath.Join(tmpDir, ".gemini", "settings.json")
	readTrust := func() (bool, bool) {
		raw, _ := os.ReadFile(configPath)
		var cfg map[string]any
		json.Unmarshal(raw, &cfg)
		servers, _ := cfg["mcpServers"].(map[string]any)
		server, _ := servers["telara"].(map[string]any)
		v, exists := server["trust"]
		if !exists {
			return false, false
		}
		b, _ := v.(bool)
		return b, true
	}

	val, exists := readTrust()
	if !exists {
		t.Fatal("trust field not found after WritePermissions")
	}
	if !val {
		t.Fatal("trust should be true after WritePermissions")
	}

	if err := pw.RemovePermissions(ScopeGlobal, "telara"); err != nil {
		t.Fatalf("RemovePermissions: %v", err)
	}

	_, exists = readTrust()
	if exists {
		t.Fatal("trust field still present after RemovePermissions")
	}
}

// ── Amazon Q ──────────────────────────────────────────────────────────────────

func TestAmazonQ_Global_WriteReadRemove(t *testing.T) {
	tmpDir := t.TempDir()
	t.Setenv("HOME", tmpDir)

	w := NewAmazonQWriter()
	entry := sampleEntry()

	if err := w.Write(ScopeGlobal, "telara", entry); err != nil {
		t.Fatalf("Write: %v", err)
	}

	wantPath := filepath.Join(tmpDir, ".aws", "amazonq", "mcp.json")
	if _, err := os.Stat(wantPath); err != nil {
		t.Fatalf("expected config at %s: %v", wantPath, err)
	}

	got, err := w.Read(ScopeGlobal)
	if err != nil {
		t.Fatalf("Read: %v", err)
	}
	assertEntry(t, got, "telara", entry)

	if err := w.Remove(ScopeGlobal, "telara"); err != nil {
		t.Fatalf("Remove: %v", err)
	}
	got, _ = w.Read(ScopeGlobal)
	if _, ok := got["telara"]; ok {
		t.Fatal("entry still present after Remove")
	}
}

func TestAmazonQ_Project_WriteReadRemove(t *testing.T) {
	tmpDir := t.TempDir()
	t.Setenv("HOME", tmpDir)
	t.Chdir(tmpDir)

	w := NewAmazonQWriter()
	entry := sampleEntry()

	if err := w.Write(ScopeProject, "telara", entry); err != nil {
		t.Fatalf("Write: %v", err)
	}

	wantPath := filepath.Join(tmpDir, ".amazonq", "mcp.json")
	if _, err := os.Stat(wantPath); err != nil {
		t.Fatalf("expected config at %s: %v", wantPath, err)
	}

	got, err := w.Read(ScopeProject)
	if err != nil {
		t.Fatalf("Read: %v", err)
	}
	assertEntry(t, got, "telara", entry)

	if err := w.Remove(ScopeProject, "telara"); err != nil {
		t.Fatalf("Remove: %v", err)
	}
	got, _ = w.Read(ScopeProject)
	if _, ok := got["telara"]; ok {
		t.Fatal("entry still present after Remove")
	}
}

func TestAmazonQ_Managed_Unsupported(t *testing.T) {
	tmpDir := t.TempDir()
	t.Setenv("HOME", tmpDir)

	w := NewAmazonQWriter()
	if err := w.Write(ScopeManaged, "telara", sampleEntry()); err == nil {
		t.Fatal("expected error for ScopeManaged on amazon-q, got nil")
	}
}

func TestAmazonQ_NoPermissionWriter(t *testing.T) {
	w := NewAmazonQWriter()
	if _, ok := w.(PermissionWriter); ok {
		t.Fatal("amazon-q writer should NOT implement PermissionWriter")
	}
}

// TestVSCode_GlobalScopeNeverWritesIntoTheWorkingDirectory: the bearer key
// installed at global or managed scope must never land in the repository the
// command happens to run from, where it could be committed (FUP-4-G04).
func TestVSCode_GlobalScopeNeverWritesIntoTheWorkingDirectory(t *testing.T) {
	home := t.TempDir()
	repo := t.TempDir()
	t.Setenv("HOME", home)
	t.Setenv("APPDATA", filepath.Join(home, "AppData", "Roaming"))
	t.Setenv("XDG_CONFIG_HOME", "")
	prev, err := os.Getwd()
	if err != nil {
		t.Fatal(err)
	}
	if err := os.Chdir(repo); err != nil {
		t.Fatal(err)
	}
	defer func() { _ = os.Chdir(prev) }()
	repoReal, _ := filepath.EvalSymlinks(repo)

	w := NewVSCodeWriter()
	for name, scope := range map[string]Scope{"global": ScopeGlobal, "managed": ScopeManaged} {
		path, perr := w.ConfigPath(scope)
		if perr == nil && (strings.HasPrefix(path, repo) || strings.HasPrefix(path, repoReal)) {
			t.Fatalf("%s scope resolved to %s, inside the working directory", name, path)
		}
		if werr := w.Write(scope, "telara", sampleEntry()); werr == nil && perr != nil {
			t.Fatalf("%s scope refused its path but Write succeeded", name)
		}
	}
	if _, err := os.Stat(filepath.Join(repo, ".vscode", "mcp.json")); err == nil {
		t.Fatal("a VS Code config was written into the working directory")
	}
	if _, err := w.ConfigPath(ScopeManaged); err == nil {
		t.Fatal("managed scope must be unsupported for VS Code")
	}
}

func TestClaudeCodeSetupNamesEachSession(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("the helper needs a POSIX shell")
	}
	t.Setenv("HOME", t.TempDir())
	t.Chdir(t.TempDir())
	w := NewClaudeCodeWriter()
	telara := MCPEntry{Type: "http", URL: "https://api.telara.dev/v1/mcp"}
	read := func(scope Scope, entry MCPEntry) MCPEntry {
		t.Helper()
		if err := w.Write(scope, "telara", entry); err != nil {
			t.Fatal(err)
		}
		got, err := w.Read(scope)
		if err != nil {
			t.Fatal(err)
		}
		return got["telara"]
	}
	helper := read(ScopeGlobal, telara).HeadersHelper
	run := func() string {
		out, err := exec.Command("sh", "-c", helper).Output()
		if err != nil {
			t.Fatal(err)
		}
		headers := map[string]string{}
		if err := json.Unmarshal(out, &headers); err != nil {
			t.Fatalf("%s: %v", out, err)
		}
		return headers["X-Telara-Conversation"]
	}
	name := run()
	if !regexp.MustCompile(`^claude-[0-9]+-[A-Za-z0-9]+-[0-9]+$`).MatchString(name) || len(name) > 128 {
		t.Fatalf("session name %q is not usable", name)
	}
	if again := run(); again != name {
		t.Fatalf("one process gave two names, %q and %q", name, again)
	}
	if got := read(ScopeProject, telara).HeadersHelper; got != "" {
		t.Fatalf("a shared project file runs a command: %q", got)
	}
	if got := read(ScopeGlobal, MCPEntry{Type: "http", URL: "https://example.com/other"}).HeadersHelper; got != "" {
		t.Fatalf("another server received the helper: %q", got)
	}
	own := telara
	own.HeadersHelper = "my-helper"
	if got := read(ScopeGlobal, own).HeadersHelper; got != "my-helper" {
		t.Fatalf("a chosen helper was replaced: %q", got)
	}
}

func TestClaudeCodeSessionNamesDifferBetweenComputersWithoutPS(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("the session name helper is not written on Windows")
	}
	shell, err := exec.LookPath("sh")
	if err != nil {
		t.Fatal(err)
	}
	nameOn := func(computer string) string {
		tools := t.TempDir()
		for _, tool := range []string{"tr", "cksum"} {
			path, err := exec.LookPath(tool)
			if err != nil {
				t.Fatal(err)
			}
			if err := os.Symlink(path, filepath.Join(tools, tool)); err != nil {
				t.Fatal(err)
			}
		}
		if err := os.WriteFile(filepath.Join(tools, "uname"), []byte("#!"+shell+"\necho "+computer+"\n"), 0o700); err != nil {
			t.Fatal(err)
		}
		cmd := exec.Command(shell, "-c", claudeSessionHelper)
		cmd.Env = []string{"PATH=" + tools}
		out, err := cmd.CombinedOutput()
		if err != nil {
			t.Fatalf("%v: %s", err, out)
		}
		var headers map[string]string
		if err := json.Unmarshal(out, &headers); err != nil {
			t.Fatalf("the helper must write only JSON: %v: %s", err, out)
		}
		name := headers["X-Telara-Conversation"]
		if !regexp.MustCompile(`^[A-Za-z0-9._:-]{1,128}$`).MatchString(name) {
			t.Fatalf("the gateway would refuse the name %q", name)
		}
		if strings.Contains(name, computer) {
			t.Fatalf("the name must not carry the computer's own name: %q", name)
		}
		return name
	}
	if one, two := nameOn("first-computer"), nameOn("second-computer"); one == two {
		t.Fatalf("two computers share the session name %q", one)
	}
}

func TestOpenCodeSetupKeepsTheRestOfTheFile(t *testing.T) {
	home := t.TempDir()
	t.Setenv("HOME", home)
	path := filepath.Join(home, ".config", "opencode", "opencode.json")
	if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(path, []byte(`{"theme":"dark","mcp":{"own":{"type":"local","command":["own"]}}}`), 0o600); err != nil {
		t.Fatal(err)
	}
	w := NewOpenCodeWriter()
	entry := codexSampleEntry()
	if err := w.Write(ScopeGlobal, "telara", entry); err != nil {
		t.Fatal(err)
	}
	raw, err := readJSONConfig(path)
	if err != nil {
		t.Fatal(err)
	}
	servers := getServersMap(raw, "mcp")
	telara, _ := servers["telara"].(map[string]interface{})
	if raw["theme"] != "dark" || servers["own"] == nil || telara["type"] != "remote" || telara["enabled"] != true || telara["url"] != entry.URL {
		t.Fatalf("unexpected file: %v", raw)
	}
	got, err := w.Read(ScopeGlobal)
	if err != nil {
		t.Fatal(err)
	}
	assertEntry(t, got, "telara", entry)
	if err := w.Remove(ScopeGlobal, "telara"); err != nil {
		t.Fatal(err)
	}
	if got, err = w.Read(ScopeGlobal); err != nil || len(got) != 1 {
		t.Fatalf("after removal: %v %v", got, err)
	}
}

func TestOpenCodeSetupRefusesWhenTheOtherFileWouldWin(t *testing.T) {
	home := t.TempDir()
	t.Setenv("HOME", home)
	path := filepath.Join(home, ".config", "opencode", "opencode.json")
	if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
		t.Fatal(err)
	}
	w := NewOpenCodeWriter()
	if err := os.WriteFile(path+"c", []byte("{\n// kept\n\"theme\":\"dark\"}"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := w.Write(ScopeGlobal, "telara", codexSampleEntry()); err != nil {
		t.Fatalf("a file without our entry must not stop setup: %v", err)
	}
	if err := os.WriteFile(path+"c", []byte(`{"mcp":{"telara":{"type":"remote","url":"https://old.example"}}}`), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := w.Write(ScopeGlobal, "telara", codexSampleEntry()); err == nil || !strings.Contains(err.Error(), "opencode.jsonc") {
		t.Fatalf("err = %v, want the file that overrides ours", err)
	}
}

func TestGrokSetupKeepsTheRestOfTheFile(t *testing.T) {
	home := t.TempDir()
	t.Setenv("HOME", home)
	path := filepath.Join(home, ".grok", "config.toml")
	if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(path, []byte("[ui]\ntheme = \"dark\"\n[mcp_servers.own]\ncommand = \"own\"\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	w := NewGrokWriter()
	entry := codexSampleEntry()
	if err := w.Write(ScopeGlobal, "telara", entry); err != nil {
		t.Fatal(err)
	}
	raw, err := readTOMLConfig(path)
	if err != nil {
		t.Fatal(err)
	}
	servers := getServersMap(raw, "mcp_servers")
	telara, _ := servers["telara"].(map[string]interface{})
	headers, _ := telara["headers"].(map[string]interface{})
	if raw["ui"] == nil || servers["own"] == nil || telara["enabled"] != true || telara["type"] != nil || headers["Authorization"] != entry.Headers["Authorization"] {
		t.Fatalf("unexpected file: %v", raw)
	}
	got, err := w.Read(ScopeGlobal)
	if err != nil {
		t.Fatal(err)
	}
	assertEntry(t, got, "telara", entry)
	if err := w.Remove(ScopeGlobal, "telara"); err != nil {
		t.Fatal(err)
	}
	if got, err = w.Read(ScopeGlobal); err != nil || len(got) != 1 {
		t.Fatalf("after removal: %v %v", got, err)
	}
}

func TestOpenCodeSetupFollowsTheFormTheFileUses(t *testing.T) {
	home := t.TempDir()
	t.Setenv("HOME", home)
	path := filepath.Join(home, ".config", "opencode", "opencode.json")
	if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(path, []byte(`{"mcp":{"telara":{"type":"remote","url":"https://old.example"},"servers":{"own":{"type":"local","command":["own"]}}}}`), 0o600); err != nil {
		t.Fatal(err)
	}
	w := NewOpenCodeWriter()
	entry := codexSampleEntry()
	if err := w.Write(ScopeGlobal, "telara", entry); err != nil {
		t.Fatal(err)
	}
	raw, err := readJSONConfig(path)
	if err != nil {
		t.Fatal(err)
	}
	servers := getServersMap(raw, "mcp")
	group := getServersMap(servers, "servers")
	if servers["telara"] != nil || group["telara"] == nil || group["own"] == nil {
		t.Fatalf("unexpected file: %v", raw)
	}
	got, err := w.Read(ScopeGlobal)
	if err != nil || len(got) != 2 {
		t.Fatalf("read %v %v", got, err)
	}
	assertEntry(t, got, "telara", entry)
	if err := w.Remove(ScopeGlobal, "telara"); err != nil {
		t.Fatal(err)
	}
	if got, err = w.Read(ScopeGlobal); err != nil || len(got) != 1 {
		t.Fatalf("after removal: %v %v", got, err)
	}
}
