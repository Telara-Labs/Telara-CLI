package discovery

import (
	"crypto/sha256"
	"errors"
	"fmt"
	"io/fs"
	"sort"
)

// scanClaudeProjects reads nested per-project MCP servers in ~/.claude.json.
// This scope is separate from the same file's top-level servers, so only a
// complete read of every nested project can authorize its own withdrawals.
func scanClaudeProjects() ConfigScanResult {
	result := ConfigScanResult{ClientFamily: ClientClaudeCode, Scope: ScopeClaudeProjects, Servers: []DiscoveredServer{}}
	path := resolveConfigPath("~/.claude.json")
	result.PathClass = PathClass(path)
	data, err := readConfigFile(path)
	if errors.Is(err, fs.ErrNotExist) {
		result.Status = ScanFileAbsent
		return result
	}
	if err != nil {
		result.Status = ScanPermissionDenied
		result.ErrorClass = "read_failed"
		if errors.Is(err, fs.ErrPermission) {
			result.ErrorClass = "permission_denied"
		}
		return result
	}
	top, err := parseConfig(data, configJSON)
	if err != nil {
		result.Status = ScanParseFailed
		result.ErrorClass = "parse_error"
		return result
	}
	raw, exists := top["projects"]
	if !exists {
		result.Status = ScanOK
		return result
	}
	projects, ok := raw.(map[string]interface{})
	if !ok {
		result.Status = ScanParseFailed
		result.ErrorClass = "invalid_projects"
		return result
	}
	keys := make([]string, 0, len(projects))
	for key := range projects {
		keys = append(keys, key)
	}
	sort.Strings(keys)
	ids := map[string]bool{}
	policy := LoadManagedMCPPolicy()
	for _, projectKey := range keys {
		project, ok := projects[projectKey].(map[string]interface{})
		if !ok || projectKey == "" {
			result.Status = ScanParseFailed
			result.ErrorClass = "invalid_project"
			return result
		}
		raw, exists := project["mcpServers"]
		if !exists {
			continue
		}
		servers, ok := raw.(map[string]interface{})
		if !ok {
			result.Status = ScanParseFailed
			result.ErrorClass = "invalid_project_servers"
			return result
		}
		names := make([]string, 0, len(servers))
		for name := range servers {
			names = append(names, name)
		}
		sort.Strings(names)
		digest := sha256.Sum256([]byte(projectKey))
		location := fmt.Sprintf("%x", digest[:])
		for _, name := range names {
			entry, ok := servers[name].(map[string]interface{})
			if !ok || name == "" {
				result.Status = ScanParseFailed
				result.ErrorClass = "invalid_project_server"
				return result
			}
			server := discoverServer(name, entry)
			server.sourceLocationKey = location
			server.configPath = path
			server.ManagedDenied = policy.Denies(server.ServerName, server.rawURL, server.rawCommand, server.rawArgs)
			id := serverAssertionID(sourceScopeKey(ClientClaudeCode, ScopeClaudeProjects), server)
			if ids[id] {
				result.Status = ScanParseFailed
				result.ErrorClass = "duplicate_assertion_id"
				return result
			}
			ids[id] = true
			result.Servers = append(result.Servers, server)
		}
	}
	result.Status = ScanOK
	return result
}
