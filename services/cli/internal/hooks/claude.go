package hooks

import (
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"runtime"
	"strings"
)

const telaraServerName = "telara"

type ClaudeConfig struct {
	Home string
}

type mcpServer struct {
	URL     string            `json:"url"`
	Command string            `json:"command"`
	Args    []string          `json:"args"`
	Headers map[string]string `json:"headers"`
}

type serverFile struct {
	Servers  map[string]mcpServer `json:"mcpServers"`
	Projects map[string]struct {
		Servers map[string]mcpServer `json:"mcpServers"`
	} `json:"projects"`
}

func managedDir() string {
	switch runtime.GOOS {
	case "darwin":
		return "/Library/Application Support/ClaudeCode"
	case "windows":
		return `C:\ProgramData\ClaudeCode`
	default:
		return "/etc/claude-code"
	}
}

func readServerFile(path string) (serverFile, error) {
	var out serverFile
	raw, err := os.ReadFile(path)
	if errors.Is(err, os.ErrNotExist) {
		return out, nil
	}
	if err != nil {
		return out, fmt.Errorf("read %s: %w", path, err)
	}
	if err := json.Unmarshal(raw, &out); err != nil {
		return out, fmt.Errorf("%s is not valid JSON", path)
	}
	return out, nil
}

func (c ClaudeConfig) Servers(cwd string) (map[string]mcpServer, error) {
	user, err := readServerFile(filepath.Join(c.Home, ".claude.json"))
	if err != nil {
		return nil, err
	}
	managed, err := readServerFile(filepath.Join(managedDir(), "managed-mcp.json"))
	if err != nil {
		return nil, err
	}
	layers := []map[string]mcpServer{user.Servers}
	if cwd != "" {
		repo, err := readServerFile(filepath.Join(cwd, ".mcp.json"))
		if err != nil {
			return nil, err
		}
		layers = append(layers, repo.Servers, user.Projects[cwd].Servers)
	}
	layers = append(layers, managed.Servers)
	out := map[string]mcpServer{}
	for _, layer := range layers {
		for name, server := range layer {
			out[toolServerName(name)] = server
		}
	}
	return out, nil
}

func toolServerName(name string) string {
	return strings.Map(func(r rune) rune {
		if r == '_' || r == '-' || (r >= '0' && r <= '9') || (r >= 'a' && r <= 'z') || (r >= 'A' && r <= 'Z') {
			return r
		}
		return '_'
	}, name)
}

func (c ClaudeConfig) TelaraEndpoint(cwd string) (Endpoint, bool, error) {
	servers, err := c.Servers(cwd)
	if err != nil {
		return Endpoint{}, false, err
	}
	server, found := servers[telaraServerName]
	if !found || server.URL == "" {
		return Endpoint{}, false, nil
	}
	bearer, found := strings.CutPrefix(server.Headers["Authorization"], "Bearer ")
	if !found || bearer == "" {
		return Endpoint{}, false, nil
	}
	evaluate, err := EvaluateURL(server.URL)
	if err != nil {
		return Endpoint{}, false, err
	}
	return Endpoint{URL: evaluate, Bearer: bearer}, true, nil
}

func (c ClaudeConfig) ServerURL(cwd, toolName string, endpoint Endpoint) (string, error) {
	rest, isMCP := strings.CutPrefix(toolName, "mcp__")
	if !isMCP {
		return "", nil
	}
	name, _, found := strings.Cut(rest, "__")
	if !found {
		return "", nil
	}
	servers, err := c.Servers(cwd)
	if err != nil {
		return "", err
	}
	server := servers[name]
	if server.URL == "" && strings.TrimSuffix(filepath.Base(server.Command), ".exe") == "telara" &&
		len(server.Args) >= 2 && server.Args[0] == "mcp" && server.Args[1] == "stdio" {
		return strings.TrimSuffix(endpoint.URL, "/policy/evaluate") + "/mcp", nil
	}
	return server.URL, nil
}
