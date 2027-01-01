package discovery

import (
	"errors"
	"io/fs"
	"os"
	"path/filepath"
	"runtime"
	"sort"
)

// catalogFileSource is one local configuration source that the CLI can scan.
//
// This registry is intentionally owned by the CLI. Endpoint discovery must be
// buildable from a public checkout, so it cannot depend on a private catalog
// module or on a network fetch during go mod tidy. Keep entries here in sync
// with the file formats the CLI actually supports; service-only discovery
// modes belong to their owning service, not to this binary.
type catalogFileSource struct {
	IntegrationName string
	ClientID        string
	Scope           string
	ConfigPaths     []string
	LocationKeyed   bool
	Resources       []aiEstateResourceSpec
	personalPaths   map[string]bool
}

// aiEstateResourceSpec is the small, closed subset of the integration
// catalog's resource contract executed by this CLI: local files emit a client
// configuration record and zero or more MCP server deployment records.
type aiEstateResourceSpec struct {
	Kind             string
	ItemsPath        string
	GroupKey         string
	IDField          string
	IDFallbackFields []string
	IDFallbackPrefix string
	Fields           map[string][]string
	ValueMap         map[string]map[string]string
}

// fileSources returns the CLI-owned, offline discovery registry. A fresh copy
// makes the immutable definitions safe for tests and future callers.
func fileSources() ([]catalogFileSource, error) {
	sources := cliFileSources()
	for i := range sources {
		if sources[i].IntegrationName == "vscode" && sources[i].Scope == ScopeGlobal {
			sources[i].ConfigPaths = append(sources[i].ConfigPaths, vscodeProfileConfigs(vscodeUserDir(runtime.GOOS))...)
		}
	}
	// Cline may store its CLI MCP settings outside the default location.
	// This is the vendor's existing override, not a Telara setting.
	if custom := os.Getenv("CLINE_MCP_SETTINGS_PATH"); custom != "" {
		for i := range sources {
			if sources[i].ClientID == "cline" && sources[i].Scope == ScopeGlobal {
				sources[i].ConfigPaths = append(sources[i].ConfigPaths, custom)
			}
		}
	}
	// Goose's configured directory must match the paths the device quarantine
	// and credential scanner inspect. Distinct files use migration-safe
	// per-path identities and must not authorize withdrawal of legacy IDs.
	for i := range sources {
		if sources[i].ClientID != ClientGoose || sources[i].Scope != ScopeGlobal {
			continue
		}
		seen := map[string]bool{}
		for _, path := range sources[i].ConfigPaths {
			seen[filepath.Clean(resolveConfigPath(path))] = true
		}
		for _, dir := range gooseConfigDirs() {
			path := filepath.Join(dir, "config.yaml")
			if !seen[filepath.Clean(path)] {
				sources[i].ConfigPaths = append(sources[i].ConfigPaths, path)
				seen[filepath.Clean(path)] = true
			}
		}
	}
	sortCatalogFileSources(sources)
	return sources, nil
}

func sortCatalogFileSources(sources []catalogFileSource) {
	sort.Slice(sources, func(i, j int) bool {
		if sources[i].ClientID != sources[j].ClientID {
			return sources[i].ClientID < sources[j].ClientID
		}
		return sources[i].Scope < sources[j].Scope
	})
}

func cliFileSources() []catalogFileSource {
	return []catalogFileSource{
		mcpObjectSource("amazon_q", ClientAmazonQ, ScopeGlobal, []string{"~/.aws/amazonq/mcp.json"}, "mcpServers"),
		mcpObjectSource("amazon_q", ClientAmazonQ, ScopeProject, []string{".amazonq/mcp.json"}, "mcpServers"),
		mcpObjectSource("claude_code", ClientClaudeCode, ScopeGlobal, []string{"~/.claude.json"}, "mcpServers"),
		mcpObjectSource("claude_code", ClientClaudeCode, ScopeProject, []string{".mcp.json"}, "mcpServers"),
		mcpObjectSource("claude_code", ClientClaudeCode, ScopeManaged, []string{"/Library/Application Support/ClaudeCode/managed-mcp.json", "/etc/claude-code/managed-mcp.json", "C:\\ProgramData\\ClaudeCode\\managed-mcp.json", "C:\\Program Files\\ClaudeCode\\managed-mcp.json"}, "mcpServers"),
		mcpObjectSource("cline", "cline", ScopeGlobal, []string{"~/.cline/mcp.json", "~/.cline/data/settings/cline_mcp_settings.json"}, "mcpServers"),
		mcpListSource("continue_dev", "continue_dev", ScopeGlobal, []string{"~/.continue/config.yaml"}, "mcpServers", "name"),
		mcpObjectSource("cursor", ClientCursor, ScopeGlobal, []string{"~/.cursor/mcp.json"}, "mcpServers"),
		mcpObjectSource("cursor", ClientCursor, ScopeProject, []string{".cursor/mcp.json"}, "mcpServers"),
		mcpObjectSource("factory", "factory", ScopeGlobal, []string{"~/.factory/mcp.json"}, "mcpServers"),
		mcpObjectSource("factory", "factory", ScopeProject, []string{".factory/mcp.json"}, "mcpServers"),
		gooseSource(),
		mcpObjectSource("gemini_code_assist", ClientGemini, ScopeGlobal, []string{"~/.gemini/settings.json"}, "mcpServers"),
		mcpObjectSource("gemini_code_assist", ClientGemini, ScopeProject, []string{".gemini/settings.json"}, "mcpServers"),
		mcpObjectSource("openai_codex", ClientCodex, ScopeGlobal, []string{"~/.codex/config.toml"}, "mcp_servers"),
		mcpObjectSource("openai_codex", ClientCodex, ScopeProject, []string{".codex/config.toml"}, "mcp_servers"),
		mcpObjectSource("sourcegraph_cody", "amp", ScopeGlobal, []string{"~/.config/amp/settings.json", "~/.config/amp/settings.jsonc"}, "amp.mcpServers"),
		mcpObjectSource("sourcegraph_cody", "amp", ScopeProject, []string{".amp/settings.json", ".amp/settings.jsonc"}, "amp.mcpServers"),
		mcpObjectSource("windsurf", ClientWindsurf, ScopeGlobal, []string{"~/.codeium/windsurf/mcp_config.json", "~/.config/devin/mcp_config.json"}, "mcpServers"),
		mcpObjectSource("windsurf", ClientWindsurf, ScopeProject, []string{".windsurf/mcp_config.json", ".devin/mcp_config.json", ".devin/mcp_config.local.json"}, "mcpServers"),
		mcpObjectSource("vscode", ClientVSCode, ScopeProject, []string{".vscode/mcp.json"}, "servers"),
		locationKeyed(mcpObjectSource("vscode", ClientVSCode, ScopeGlobal, []string{vscodeUserDir(runtime.GOOS) + "/mcp.json"}, "servers")),
		mcpObjectSource("claude_desktop", ClientClaudeDesktop, ScopeGlobal, []string{appConfigDir(runtime.GOOS, "Claude") + "/claude_desktop_config.json"}, "mcpServers"),
		mcpObjectSource("grok", ClientGrok, ScopeGlobal, []string{"~/.grok/config.toml"}, "mcp_servers"),
		mcpObjectSource("grok", ClientGrok, ScopeProject, []string{".grok/config.toml"}, "mcp_servers"),
		mcpObjectSource("zed", ClientZed, ScopeGlobal, []string{zedSettingsPath(runtime.GOOS)}, "context_servers"),
		mcpObjectSource("zed", ClientZed, ScopeProject, []string{".zed/settings.json"}, "context_servers"),
		openCodeSource(ScopeGlobal, []string{"~/.config/opencode/opencode.json", "~/.config/opencode/opencode.jsonc"}),
		openCodeSource(ScopeProject, []string{"opencode.json", "opencode.jsonc"}),
	}
}

func openCodeSource(scope string, paths []string) catalogFileSource {
	src := locationKeyed(mcpObjectSource("opencode", ClientOpenCode, scope, paths, "mcp"))
	for i := range src.Resources {
		if src.Resources[i].ItemsPath != "" {
			src.Resources[i].GroupKey = "servers"
		}
	}
	return src
}

func locationKeyed(src catalogFileSource) catalogFileSource {
	src.LocationKeyed = true
	return src
}

func appConfigDir(goos, app string) string {
	switch goos {
	case "darwin":
		return "~/Library/Application Support/" + app
	case "windows":
		return "~/AppData/Roaming/" + app
	}
	return "~/.config/" + app
}

func vscodeUserDir(goos string) string { return appConfigDir(goos, "Code") + "/User" }

func zedSettingsPath(goos string) string {
	if goos == "windows" {
		return "~/AppData/Roaming/Zed/settings.json"
	}
	return "~/.config/zed/settings.json"
}

func vscodeProfileConfigs(userDir string) []string {
	profiles := userDir + "/profiles"
	entries, err := os.ReadDir(resolveConfigPath(profiles))
	if errors.Is(err, fs.ErrNotExist) {
		return nil
	}
	if err != nil {
		return []string{profiles}
	}
	var out []string
	for _, entry := range entries {
		if entry.IsDir() {
			out = append(out, profiles+"/"+entry.Name()+"/mcp.json")
		}
	}
	return out
}

func mcpObjectSource(integration, client, scope string, paths []string, itemsPath string) catalogFileSource {
	return mcpSource(integration, client, scope, paths, itemsPath, "_key")
}

// gooseSource is Goose's user config (block.github.io/goose/docs/guides/config-file):
// `extensions` is a mapping keyed by extension, each with cmd/args/envs for a
// stdio server or uri/headers for a streamable_http one.
func gooseSource() catalogFileSource {
	src := mcpObjectSource("goose", ClientGoose, ScopeGlobal, []string{"~/.config/goose/config.yaml"}, "extensions")
	src.Resources[1].Fields["command"] = []string{"cmd", "args"}
	return src
}

func mcpListSource(integration, client, scope string, paths []string, itemsPath, idField string) catalogFileSource {
	return mcpSource(integration, client, scope, paths, itemsPath, idField)
}

func mcpSource(integration, client, scope string, paths []string, itemsPath, idField string) catalogFileSource {
	return catalogFileSource{
		IntegrationName: integration,
		ClientID:        client,
		Scope:           scope,
		ConfigPaths:     append([]string(nil), paths...),
		Resources: []aiEstateResourceSpec{
			{
				Kind:    "mcp_client_configuration",
				IDField: "_path",
				Fields: map[string][]string{
					"client": {"_client_id"},
					"scope":  {"_scope"},
				},
			},
			{
				Kind:      "mcp_server_deployment",
				ItemsPath: itemsPath,
				IDField:   idField,
				Fields: map[string][]string{
					"name":      {"_key"},
					"command":   {"command", "args"},
					"transport": {"type"},
				},
				ValueMap: map[string]map[string]string{
					"transport": {"": "stdio"},
				},
			},
		},
	}
}
