package agent

import (
	"bytes"
	"fmt"
	"os"
	"path/filepath"

	"gitlab.com/telara-labs/telara-cli/services/cli/internal/clientidentity"
)

const (
	openCodeServersKey = "mcp"
	openCodeGroupKey   = "servers"
)

func openCodeGroup(servers map[string]interface{}) (map[string]interface{}, bool) {
	group, ok := servers[openCodeGroupKey].(map[string]interface{})
	if !ok {
		return nil, false
	}
	_, isServer := group["type"].(string)
	return group, !isServer
}

type openCodeWriter struct {
	homeDir string
}

func NewOpenCodeWriter() AgentWriter {
	home, _ := os.UserHomeDir()
	return &openCodeWriter{homeDir: home}
}

func (w *openCodeWriter) Name() string { return clientidentity.OpenCode }

func (w *openCodeWriter) Detect() bool {
	return dirExists(filepath.Join(w.homeDir, ".config", "opencode")) || binaryInPath("opencode")
}

func (w *openCodeWriter) ConfigPath(scope Scope) (string, error) {
	switch scope {
	case ScopeGlobal:
		return filepath.Join(w.homeDir, ".config", "opencode", "opencode.json"), nil
	case ScopeProject:
		cwd, err := os.Getwd()
		if err != nil {
			return "", fmt.Errorf("cannot determine working directory: %w", err)
		}
		return filepath.Join(cwd, "opencode.json"), nil
	default:
		return "", fmt.Errorf("opencode does not support scope %d", scope)
	}
}

func refuseOpenCodeOverride(path, serverName string) error {
	override := path + "c"
	data, err := os.ReadFile(override)
	if os.IsNotExist(err) {
		return nil
	}
	if err != nil {
		return fmt.Errorf("read %s: %w", override, err)
	}
	if bytes.Contains(data, []byte(`"`+serverName+`"`)) {
		return fmt.Errorf("%s names %q and OpenCode reads it over %s. Remove that entry, then run this again", override, serverName, path)
	}
	return nil
}

func (w *openCodeWriter) Write(scope Scope, serverName string, cfg MCPEntry) error {
	path, err := w.ConfigPath(scope)
	if err != nil {
		return err
	}
	if err := refuseOpenCodeOverride(path, serverName); err != nil {
		return err
	}
	top, err := readJSONConfig(path)
	if err != nil {
		return err
	}
	entry := entryToMap(cfg)
	entry["type"] = "remote"
	servers := getServersMap(top, openCodeServersKey)
	if group, grouped := openCodeGroup(servers); grouped {
		delete(servers, serverName)
		group[serverName] = entry
	} else {
		entry["enabled"] = true
		servers[serverName] = entry
	}
	top[openCodeServersKey] = servers
	return writeJSONConfig(path, top)
}

func (w *openCodeWriter) Read(scope Scope) (map[string]MCPEntry, error) {
	path, err := w.ConfigPath(scope)
	if err != nil {
		return nil, err
	}
	top, err := readJSONConfig(path)
	if err != nil {
		return nil, err
	}
	servers := getServersMap(top, openCodeServersKey)
	group, grouped := openCodeGroup(servers)
	entries := map[string]MCPEntry{}
	for _, source := range []map[string]interface{}{servers, group} {
		for name, raw := range source {
			if grouped && name == openCodeGroupKey {
				continue
			}
			entry, ok := mapToEntry(raw)
			if !ok {
				continue
			}
			if entry.Type == "remote" {
				entry.Type = "http"
			}
			entries[name] = entry
		}
	}
	return entries, nil
}

func (w *openCodeWriter) Remove(scope Scope, serverName string) error {
	path, err := w.ConfigPath(scope)
	if err != nil {
		return err
	}
	if err := refuseOpenCodeOverride(path, serverName); err != nil {
		return err
	}
	top, err := readJSONConfig(path)
	if err != nil {
		return err
	}
	servers := getServersMap(top, openCodeServersKey)
	group, grouped := openCodeGroup(servers)
	_, flat := servers[serverName]
	_, inGroup := group[serverName]
	if !flat && !(grouped && inGroup) {
		return nil
	}
	delete(servers, serverName)
	if grouped {
		delete(group, serverName)
	}
	return writeJSONConfig(path, top)
}
