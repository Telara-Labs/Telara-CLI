package discovery

import (
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
)

// MCPConfigFile is one user-level MCP configuration file whose servers are an
// object keyed by server name, the shape a quarantine can remove an entry from
// and put it back (TENG-3921).
type MCPConfigFile struct {
	ClientID string
	Path     string
	Project  bool
	// ItemsKey is the top-level key holding the servers object.
	ItemsKey string
	// IDField is "_key" when servers are keyed by name, else the entry field
	// that names a server in a list (set for YAML files only).
	IDField  string
	GroupKey string
}

const itemsKeySeparator = "/"

func ItemsKeyPath(itemsKey string) []string { return strings.Split(itemsKey, itemsKeySeparator) }

func IsServerEntry(raw json.RawMessage) bool {
	var entry struct {
		Type *string `json:"type"`
	}
	return json.Unmarshal(raw, &entry) == nil && entry.Type != nil
}

func (f MCPConfigFile) IsGroup(key string, raw json.RawMessage) bool {
	return f.GroupKey != "" && key == f.GroupKey && !IsServerEntry(raw)
}

func (f MCPConfigFile) withGroup() []MCPConfigFile {
	if f.GroupKey == "" {
		return []MCPConfigFile{f}
	}
	group := f
	group.ItemsKey, group.GroupKey = f.ItemsKey+itemsKeySeparator+f.GroupKey, ""
	return []MCPConfigFile{f, group}
}

// ProjectQuarantinableMCPFiles returns object-keyed JSON and TOML candidates in the
// specific project being scanned. The caller must resolve the working directory
// and report failures; an empty or non-absolute directory is not a project.
func ProjectQuarantinableMCPFiles(projectDir string) []MCPConfigFile {
	if !filepath.IsAbs(projectDir) {
		return nil
	}
	sources, _ := fileSources()
	var out []MCPConfigFile
	seen := map[string]bool{}
	for _, src := range sources {
		if src.Scope != ScopeProject {
			continue
		}
		for _, res := range src.Resources {
			if res.Kind != "mcp_server_deployment" || res.IDField != "_key" || res.ItemsPath == "" {
				continue
			}
			for _, raw := range src.ConfigPaths {
				if filepath.IsAbs(raw) || !(strings.HasSuffix(raw, ".json") || strings.HasSuffix(raw, ".jsonc") || strings.HasSuffix(raw, ".toml")) {
					continue
				}
				path := filepath.Join(projectDir, raw)
				k := src.ClientID + "\x00" + res.ItemsPath + "\x00" + path
				if seen[k] {
					continue
				}
				seen[k] = true
				out = append(out, MCPConfigFile{ClientID: src.ClientID, Path: path, ItemsKey: res.ItemsPath, GroupKey: res.GroupKey, Project: true}.withGroup()...)
			}
		}
	}
	return out
}

// QuarantinableMCPFiles derives the files from the discovery registry, so
// discovery and quarantine never disagree about where servers live. Only
// global-scope JSON sources whose servers are a top-level object qualify.
// Project files belong to a repository, and managed files belong to the
// administrator's device policy, so neither is edited.
func QuarantinableMCPFiles(homeDir string) []MCPConfigFile {
	sources, _ := fileSources()
	var out []MCPConfigFile
	seen := map[string]bool{}
	for _, src := range sources {
		if src.Scope != ScopeGlobal {
			continue
		}
		for _, res := range src.Resources {
			// ItemsPath is a literal top-level key, including dotted names
			// such as Amp's "amp.mcpServers"; it is not a path expression.
			if res.Kind != "mcp_server_deployment" || res.IDField != "_key" || res.ItemsPath == "" {
				continue
			}
			for _, p := range src.ConfigPaths {
				customCline := src.ClientID == "cline" && p == os.Getenv("CLINE_MCP_SETTINGS_PATH") && p != ""
				if !customCline && (!strings.HasPrefix(p, "~/") || !(strings.HasSuffix(p, ".json") || strings.HasSuffix(p, ".jsonc"))) {
					continue
				}
				path := resolveConfigPath(p)
				if strings.HasPrefix(p, "~/") {
					path = filepath.Join(homeDir, filepath.FromSlash(p[2:]))
				}
				identity := src.ClientID + "\x00" + res.ItemsPath + "\x00" + path
				if seen[identity] {
					continue
				}
				seen[identity] = true
				out = append(out, MCPConfigFile{ClientID: src.ClientID, Path: path, ItemsKey: res.ItemsPath, GroupKey: res.GroupKey}.withGroup()...)
			}
		}
	}
	return out
}

// UnhandledMCPFiles names discovery candidates that server quarantine cannot
// edit. Existence is checked by the caller so access errors remain visible.
// Project paths use the same working directory as discovery.
func UnhandledMCPFiles(homeDir, projectDir string) []MCPConfigFile {
	sources, _ := fileSources()
	supported := map[string]bool{}
	key := func(f MCPConfigFile) string { return f.ClientID + "\x00" + f.Path + "\x00" + f.ItemsKey }
	for _, f := range QuarantinableMCPFiles(homeDir) {
		supported[key(f)] = true
	}
	for _, f := range ProjectQuarantinableMCPFiles(projectDir) {
		supported[key(f)] = true
	}
	for _, f := range CredentialYAMLFiles(homeDir) {
		supported[key(f)] = true
	}
	for _, f := range CredentialTOMLFiles(homeDir) {
		supported[key(f)] = true
	}
	var out []MCPConfigFile
	seen := map[string]bool{}
	add := func(f MCPConfigFile) {
		k := key(f)
		if !supported[k] && !seen[k] {
			seen[k] = true
			out = append(out, f)
		}
	}
	for _, src := range sources {
		for _, res := range src.Resources {
			if res.Kind != "mcp_server_deployment" {
				continue
			}
			for _, raw := range src.ConfigPaths {
				path := raw
				switch {
				case strings.HasPrefix(raw, "~/"):
					path = filepath.Join(homeDir, filepath.FromSlash(raw[2:]))
				case filepath.IsAbs(raw), len(raw) >= 3 && raw[1] == ':' && (raw[2] == '\\' || raw[2] == '/'):
				case src.Scope == ScopeProject:
					path = filepath.Join(projectDir, raw)
				default:
					path = resolveConfigPath(raw)
				}
				for _, f := range (MCPConfigFile{ClientID: src.ClientID, Path: path, ItemsKey: res.ItemsPath, GroupKey: res.GroupKey, IDField: res.IDField}).withGroup() {
					add(f)
				}
			}
		}
	}
	for _, f := range CredentialYAMLFiles(homeDir) {
		add(f)
	}
	return out
}
