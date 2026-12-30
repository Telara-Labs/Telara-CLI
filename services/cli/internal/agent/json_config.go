package agent

import (
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
)

// readJSONConfig reads a JSON config file at path and returns the raw top-level map.
// If the file does not exist, an empty map is returned without error.
func readJSONConfig(path string) (map[string]interface{}, error) {
	data, err := os.ReadFile(path)
	if err != nil {
		if os.IsNotExist(err) {
			return make(map[string]interface{}), nil
		}
		return nil, fmt.Errorf("read %s: %w", path, err)
	}
	var out map[string]interface{}
	if err := json.Unmarshal(data, &out); err != nil {
		// Never "start fresh" here. The caller's next move is to marshal what
		// we return and rename it over this file, so swallowing a parse error
		// silently replaces the user's config with one containing only our
		// entry. That is not a corrupt-file edge case: .vscode/mcp.json
		// documents comment support and will not round-trip through
		// encoding/json, and ~/.claude.json is not an MCP file at all — it
		// carries Claude Code's whole project history. Refusing costs one
		// unconfigured client; the alternative costs the file.
		return nil, fmt.Errorf("parse %s: %w", path, err)
	}
	return out, nil
}

// backupExisting copies path to path+".bak" before a caller replaces it, so a
// bad write is recoverable. Absent files need no backup, and a failure to back
// up is fatal to the write — proceeding anyway would defeat the point.
func backupExisting(path string) error {
	data, err := os.ReadFile(path)
	if err != nil {
		if os.IsNotExist(err) {
			return nil
		}
		return fmt.Errorf("read %s for backup: %w", path, err)
	}
	if err := os.WriteFile(path+".bak", data, 0600); err != nil {
		return fmt.Errorf("write backup %s.bak: %w", path, err)
	}
	return nil
}

// writeJSONConfig marshals cfg and writes it to path atomically via a temp file.
// Parent directories are created automatically.
func writeJSONConfig(path string, cfg map[string]interface{}) error {
	if err := os.MkdirAll(filepath.Dir(path), 0700); err != nil {
		return fmt.Errorf("create directory for %s: %w", path, err)
	}
	data, err := json.MarshalIndent(cfg, "", "  ")
	if err != nil {
		return fmt.Errorf("marshal config: %w", err)
	}
	if err := backupExisting(path); err != nil {
		return err
	}
	tmp := path + ".tmp"
	if err := os.WriteFile(tmp, data, 0600); err != nil {
		return fmt.Errorf("write temp file %s: %w", tmp, err)
	}
	if err := os.Rename(tmp, path); err != nil {
		return fmt.Errorf("rename %s → %s: %w", tmp, path, err)
	}
	return nil
}

// getServersMap extracts the servers sub-map from a top-level config map using
// the given key (e.g. "mcpServers" or "servers"). If the key is absent or has
// the wrong type, an empty map is returned.
func getServersMap(cfg map[string]interface{}, key string) map[string]interface{} {
	raw, ok := cfg[key]
	if !ok || raw == nil {
		return make(map[string]interface{})
	}
	m, ok := raw.(map[string]interface{})
	if !ok {
		return make(map[string]interface{})
	}
	return m
}

// entryToMap converts an MCPEntry to the JSON-serialisable map form.
func entryToMap(e MCPEntry) map[string]interface{} {
	m := map[string]interface{}{
		"type": e.Type,
		"url":  e.URL,
	}
	if len(e.Headers) > 0 {
		headers := make(map[string]interface{}, len(e.Headers))
		for k, v := range e.Headers {
			headers[k] = v
		}
		m["headers"] = headers
	}
	if e.HeadersHelper != "" {
		m["headersHelper"] = e.HeadersHelper
	}
	return m
}

// mapToEntry converts a raw JSON map back to an MCPEntry.
func mapToEntry(raw interface{}) (MCPEntry, bool) {
	m, ok := raw.(map[string]interface{})
	if !ok {
		return MCPEntry{}, false
	}
	entry := MCPEntry{}
	if t, ok := m["type"].(string); ok {
		entry.Type = t
	}
	if u, ok := m["url"].(string); ok {
		entry.URL = u
	}
	if helper, ok := m["headersHelper"].(string); ok {
		entry.HeadersHelper = helper
	}
	if h, ok := m["headers"].(map[string]interface{}); ok {
		entry.Headers = make(map[string]string, len(h))
		for k, v := range h {
			if s, ok := v.(string); ok {
				entry.Headers[k] = s
			}
		}
	}
	return entry, true
}

// ensureInStringList ensures that value exists in cfg[parentKey][listKey].
// It creates the parent map and list if they don't exist.
// Returns true if the value was added, false if it was already present.
func ensureInStringList(cfg map[string]interface{}, parentKey, listKey, value string) bool {
	parent, ok := cfg[parentKey].(map[string]interface{})
	if !ok || parent == nil {
		parent = make(map[string]interface{})
		cfg[parentKey] = parent
	}
	rawList, _ := parent[listKey].([]interface{})
	for _, item := range rawList {
		if s, ok := item.(string); ok && s == value {
			return false
		}
	}
	parent[listKey] = append(rawList, value)
	return true
}

// removeFromStringList removes value from cfg[parentKey][listKey] if present.
// Returns true if the value was removed, false if it was not found.
func removeFromStringList(cfg map[string]interface{}, parentKey, listKey, value string) bool {
	parent, ok := cfg[parentKey].(map[string]interface{})
	if !ok || parent == nil {
		return false
	}
	rawList, ok := parent[listKey].([]interface{})
	if !ok {
		return false
	}
	for i, item := range rawList {
		if s, ok := item.(string); ok && s == value {
			parent[listKey] = append(rawList[:i], rawList[i+1:]...)
			return true
		}
	}
	return false
}

// setServerEntryField sets a field on a server entry within the config.
// Used by Cursor (autoApprove) and Windsurf (alwaysAllow) to embed
// approval lists inside the server entry.
func setServerEntryField(path, serversKey, serverName, fieldName string, value interface{}) error {
	top, err := readJSONConfig(path)
	if err != nil {
		return err
	}
	servers := getServersMap(top, serversKey)
	entry, ok := servers[serverName].(map[string]interface{})
	if !ok || entry == nil {
		return nil // server entry doesn't exist yet — nothing to patch
	}
	entry[fieldName] = value
	servers[serverName] = entry
	top[serversKey] = servers
	return writeJSONConfig(path, top)
}

// removeServerEntryField removes a field from a server entry.
func removeServerEntryField(path, serversKey, serverName, fieldName string) error {
	top, err := readJSONConfig(path)
	if err != nil {
		return err
	}
	servers := getServersMap(top, serversKey)
	entry, ok := servers[serverName].(map[string]interface{})
	if !ok || entry == nil {
		return nil
	}
	delete(entry, fieldName)
	servers[serverName] = entry
	top[serversKey] = servers
	return writeJSONConfig(path, top)
}

// writeEntry is the shared implementation for Write across all writers that use
// a single JSON file with a map of server entries under serversKey.
func writeEntry(path, serversKey, serverName string, cfg MCPEntry) error {
	top, err := readJSONConfig(path)
	if err != nil {
		return err
	}
	servers := getServersMap(top, serversKey)
	servers[serverName] = entryToMap(cfg)
	top[serversKey] = servers
	return writeJSONConfig(path, top)
}

// readEntries is the shared implementation for Read.
func readEntries(path, serversKey string) (map[string]MCPEntry, error) {
	top, err := readJSONConfig(path)
	if err != nil {
		return nil, err
	}
	servers := getServersMap(top, serversKey)
	result := make(map[string]MCPEntry, len(servers))
	for name, raw := range servers {
		if entry, ok := mapToEntry(raw); ok {
			result[name] = entry
		}
	}
	return result, nil
}

// removeEntry is the shared implementation for Remove.
func removeEntry(path, serversKey, serverName string) error {
	top, err := readJSONConfig(path)
	if err != nil {
		return err
	}
	servers := getServersMap(top, serversKey)
	if _, exists := servers[serverName]; !exists {
		return nil
	}
	delete(servers, serverName)
	top[serversKey] = servers
	return writeJSONConfig(path, top)
}
