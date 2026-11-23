package discovery

import (
	"path/filepath"
	"testing"
)

func TestCurrentClientPathsAndClineOverride(t *testing.T) {
	home, cwd := t.TempDir(), t.TempDir()
	t.Setenv("HOME", home)
	t.Chdir(cwd)
	custom := filepath.Join(home, "custom", "cline-settings")
	t.Setenv("CLINE_MCP_SETTINGS_PATH", custom)
	paths := []struct{ client, scope, path, name string }{
		{"cline", ScopeGlobal, filepath.Join(home, ".cline/data/settings/cline_mcp_settings.json"), "cline-default"},
		{"cline", ScopeGlobal, custom, "cline-custom"},
		{ClientWindsurf, ScopeGlobal, filepath.Join(home, ".config/devin/mcp_config.json"), "devin-global"},
		{ClientWindsurf, ScopeProject, filepath.Join(cwd, ".devin/mcp_config.json"), "devin-project"},
		{ClientWindsurf, ScopeProject, filepath.Join(cwd, ".devin/mcp_config.local.json"), "devin-local"},
	}
	for _, p := range paths {
		writeFixture(t, p.path, `{"mcpServers":{"`+p.name+`":{"command":"test"}}}`)
	}
	for _, p := range paths {
		result := Scan(p.client, p.scope)
		requireStatus(t, result, ScanIdentityMigration)
		found := false
		for _, server := range result.Servers {
			found = found || server.ServerName == p.name
		}
		if !found {
			t.Errorf("%s missing from %s/%s: %+v", p.name, p.client, p.scope, result.Servers)
		}
	}
	quarantinable := map[string]bool{}
	for _, f := range QuarantinableMCPFiles(home) {
		quarantinable[f.Path] = true
	}
	for _, p := range paths {
		if p.scope == ScopeGlobal && !quarantinable[p.path] {
			t.Errorf("global path missing from quarantine: %s", p.path)
		}
	}
	sources, err := fileSources()
	if err != nil {
		t.Fatal(err)
	}
	foundWindows := false
	for _, src := range sources {
		if src.ClientID == ClientClaudeCode && src.Scope == ScopeManaged {
			for _, path := range src.ConfigPaths {
				foundWindows = foundWindows || path == `C:\Program Files\ClaudeCode\managed-mcp.json`
			}
		}
	}
	if !foundWindows {
		t.Fatal("Claude Code Windows managed path missing")
	}
}

func TestClineOverrideUsesJSONRegardlessOfExtension(t *testing.T) {
	home := t.TempDir()
	t.Setenv("HOME", home)
	t.Setenv("CLINE_MCP_SETTINGS_PATH", "~/settings.yaml")
	path := filepath.Join(home, "settings.yaml")
	writeFixture(t, path, `{"mcpServers":{"custom":{"command":"test"}}}`)
	result := Scan("cline", ScopeGlobal)
	requireStatus(t, result, ScanIdentityMigration)
	for _, f := range CredentialYAMLFiles(home) {
		if f.Path == path {
			t.Fatal("Cline JSON override misclassified as YAML")
		}
	}
	for _, f := range QuarantinableMCPFiles(home) {
		if f.Path == path {
			return
		}
	}
	t.Fatal("Cline JSON override missing from quarantine")
}
