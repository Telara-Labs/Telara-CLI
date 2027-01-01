package agent

import (
	"fmt"
	"os"
	"path/filepath"

	"gitlab.com/telara-labs/telara-cli/services/cli/internal/clientidentity"
)

const grokServersKey = "mcp_servers"

type grokWriter struct {
	homeDir string
}

func NewGrokWriter() AgentWriter {
	home, _ := os.UserHomeDir()
	return &grokWriter{homeDir: home}
}

func (w *grokWriter) Name() string { return clientidentity.Grok }

func (w *grokWriter) Detect() bool {
	return dirExists(filepath.Join(w.homeDir, ".grok")) || binaryInPath("grok")
}

func (w *grokWriter) ConfigPath(scope Scope) (string, error) {
	switch scope {
	case ScopeGlobal:
		return filepath.Join(w.homeDir, ".grok", "config.toml"), nil
	case ScopeProject:
		cwd, err := os.Getwd()
		if err != nil {
			return "", fmt.Errorf("cannot determine working directory: %w", err)
		}
		return filepath.Join(cwd, ".grok", "config.toml"), nil
	default:
		return "", fmt.Errorf("grok does not support scope %d", scope)
	}
}

func (w *grokWriter) Write(scope Scope, serverName string, cfg MCPEntry) error {
	path, err := w.ConfigPath(scope)
	if err != nil {
		return err
	}
	top, err := readTOMLConfig(path)
	if err != nil {
		return err
	}
	entry := entryToMap(cfg)
	delete(entry, "type")
	entry["enabled"] = true
	servers := getServersMap(top, grokServersKey)
	servers[serverName] = entry
	top[grokServersKey] = servers
	return writeTOMLConfig(path, top)
}

func (w *grokWriter) Read(scope Scope) (map[string]MCPEntry, error) {
	path, err := w.ConfigPath(scope)
	if err != nil {
		return nil, err
	}
	top, err := readTOMLConfig(path)
	if err != nil {
		return nil, err
	}
	entries := map[string]MCPEntry{}
	for name, raw := range getServersMap(top, grokServersKey) {
		if entry, ok := mapToEntry(raw); ok {
			if entry.URL != "" && entry.Type == "" {
				entry.Type = "http"
			}
			entries[name] = entry
		}
	}
	return entries, nil
}

func (w *grokWriter) Remove(scope Scope, serverName string) error {
	path, err := w.ConfigPath(scope)
	if err != nil {
		return err
	}
	return removeTOMLEntry(path, grokServersKey, serverName)
}
