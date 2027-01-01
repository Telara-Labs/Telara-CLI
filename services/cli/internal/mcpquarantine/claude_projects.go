package mcpquarantine

import (
	"errors"
	"fmt"
	"os"
	"time"

	"gitlab.com/telara-labs/telara-cli/services/cli/internal/discovery"
)

// Claude stores some project servers inside the global file. Each project key
// is a separate scope and is retained in the private local record.
func quarantineClaudeProjects(home string, f discovery.MCPConfigFile, blocked map[string]bool, now time.Time) ([]Action, error) {
	var actions []Action
	for {
		data, err := os.ReadFile(f.Path)
		if errors.Is(err, os.ErrNotExist) {
			return actions, nil
		}
		if err != nil {
			return actions, err
		}
		doc, err := parseObject(data)
		if err != nil {
			return actions, fmt.Errorf("%s: Claude projects: %w", f.Path, err)
		}
		raw, ok := doc.get("projects")
		if !ok {
			return actions, nil
		}
		projects, err := parseObject(raw)
		if err != nil {
			return actions, fmt.Errorf("%s: projects is not an object: %w", f.Path, err)
		}
		var selectedProject, selectedKey, selectedName string
		for _, projectKey := range projects.keys() {
			if projectKey == "" {
				return actions, fmt.Errorf("%s: empty Claude project key", f.Path)
			}
			raw, _ := projects.get(projectKey)
			project, err := parseObject(raw)
			if err != nil {
				return actions, fmt.Errorf("%s: invalid Claude project %q: %w", f.Path, projectKey, err)
			}
			raw, ok := project.get("mcpServers")
			if !ok {
				continue
			}
			servers, err := parseObject(raw)
			if err != nil {
				return actions, fmt.Errorf("%s: invalid MCP servers for project %q: %w", f.Path, projectKey, err)
			}
			for _, key := range servers.keys() {
				entry, _ := servers.get(key)
				if name, hit := blockedEntry(key, jsonEntryAddress(entry), blocked); hit && selectedKey == "" {
					selectedProject, selectedKey, selectedName = projectKey, key, name
				}
			}
		}
		if selectedKey == "" {
			return actions, nil
		}
		raw, _ = projects.get(selectedProject)
		project, _ := parseObject(raw)
		raw, _ = project.get("mcpServers")
		servers, _ := parseObject(raw)
		entry, _ := servers.get(selectedKey)
		rec := Record{Server: selectedName, Key: selectedKey, ClientID: f.ClientID, Path: f.Path, ItemsKey: "mcpServers", Entry: entry, Project: true, ProjectKey: selectedProject, QuarantinedAt: now.UTC()}
		recPath, err := writeRecord(home, rec)
		if err != nil {
			return actions, err
		}
		servers.remove(selectedKey)
		project.set("mcpServers", servers.encode())
		projects.set(selectedProject, project.encode())
		doc.set("projects", projects.encode())
		if err = writeFileAtomic(f.Path, doc.encode()); err != nil {
			return actions, fmt.Errorf("rewrite %s (record %s retained): %w", f.Path, recPath, err)
		}
		actions = append(actions, Action{Server: selectedName, ClientID: f.ClientID, Path: f.Path, Kind: "quarantined", Record: recPath, Note: "Claude project " + selectedProject})
	}
}

func reinstateClaudeProject(rec Record, recPath string) (*Action, error) {
	act := &Action{Server: rec.Server, ClientID: rec.ClientID, Path: rec.Path, Record: recPath}
	data, err := os.ReadFile(rec.Path)
	if err != nil {
		return nil, fmt.Errorf("read %s; project entry remains quarantined: %w", rec.Path, err)
	}
	doc, err := parseObject(data)
	if err != nil {
		return nil, err
	}
	raw, ok := doc.get("projects")
	if !ok {
		return nil, fmt.Errorf("%s: projects removed; entry remains quarantined", rec.Path)
	}
	projects, err := parseObject(raw)
	if err != nil {
		return nil, err
	}
	raw, ok = projects.get(rec.ProjectKey)
	if !ok {
		return nil, fmt.Errorf("%s: project %q removed; entry remains quarantined", rec.Path, rec.ProjectKey)
	}
	project, err := parseObject(raw)
	if err != nil {
		return nil, err
	}
	raw, ok = project.get("mcpServers")
	if !ok {
		return nil, fmt.Errorf("%s: project %q MCP configuration removed; entry remains quarantined", rec.Path, rec.ProjectKey)
	}
	servers, err := parseObject(raw)
	if err != nil {
		return nil, err
	}
	if _, exists := servers.get(rec.Key); exists {
		act.Kind, act.Note = "conflict", "a project server with this name was added back by hand; the record is kept"
		return act, nil
	}
	servers.set(rec.Key, rec.Entry)
	project.set("mcpServers", servers.encode())
	projects.set(rec.ProjectKey, project.encode())
	doc.set("projects", projects.encode())
	if err = writeFileAtomic(rec.Path, doc.encode()); err != nil {
		return nil, fmt.Errorf("rewrite %s: %w", rec.Path, err)
	}
	if err = os.Remove(recPath); err != nil {
		return nil, fmt.Errorf("reinstated %s but could not remove %s: %w", rec.Server, recPath, err)
	}
	act.Kind = "reinstated"
	return act, nil
}
