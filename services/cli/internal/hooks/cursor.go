package hooks

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"path/filepath"
	"runtime"
)

const CursorClient = "cursor"

var cursorEvents = []string{"beforeShellExecution", "beforeMCPExecution", "preToolUse"}

type cursorPayload struct {
	Event          string          `json:"hook_event_name"`
	ConversationID string          `json:"conversation_id"`
	CWD            string          `json:"cwd"`
	Command        string          `json:"command"`
	ToolName       string          `json:"tool_name"`
	ToolInput      json.RawMessage `json:"tool_input"`
	ToolUseID      string          `json:"tool_use_id"`
	MCPServerName  string          `json:"mcp_server_name"`
	MCPServerURL   string          `json:"mcp_server_url"`
	URL            string          `json:"url"`
	WorkspaceRoots []string        `json:"workspace_roots"`
}

func cursorCall(p cursorPayload) (call hookPayload, serverURL string, check bool, err error) {
	call = hookPayload{SessionID: p.ConversationID, CWD: p.CWD, ToolUseID: p.ToolUseID}
	if call.CWD == "" && len(p.WorkspaceRoots) > 0 {
		call.CWD = p.WorkspaceRoots[0]
	}
	switch p.Event {
	case "beforeShellExecution":
		if p.Command == "" {
			return call, "", false, errors.New("the hook input names no command")
		}
		call.ToolName, call.ToolInput = "Shell", map[string]any{"command": p.Command}
		return call, "", true, nil
	case "beforeMCPExecution":
		if p.ToolName == "" || p.MCPServerName == "" {
			return call, "", false, errors.New("the hook input names no MCP server and tool")
		}
		input := map[string]any{}
		var encoded string
		if err := json.Unmarshal(p.ToolInput, &encoded); err != nil {
			return call, "", false, errors.New("the MCP tool input is not a JSON string")
		}
		if encoded != "" {
			if err := json.Unmarshal([]byte(encoded), &input); err != nil {
				return call, "", false, errors.New("the MCP tool input cannot be read")
			}
		}
		call.ToolName, call.ToolInput = "mcp__"+ToolServerName(p.MCPServerName)+"__"+p.ToolName, input
		serverURL = p.MCPServerURL
		if serverURL == "" {
			serverURL = p.URL
		}
		return call, serverURL, true, nil
	case "preToolUse":
		if p.ToolName == "" {
			return call, "", false, errors.New("the hook input names no tool")
		}
		if p.ToolName == "Shell" || len(p.ToolName) >= 4 && p.ToolName[:4] == "MCP:" {
			return call, "", false, nil
		}
		input := map[string]any{}
		if len(p.ToolInput) > 0 {
			if err := json.Unmarshal(p.ToolInput, &input); err != nil {
				return call, "", false, errors.New("the tool input cannot be read")
			}
		}
		call.ToolName, call.ToolInput = p.ToolName, input
		return call, "", true, nil
	}
	return call, "", false, fmt.Errorf("unknown hook event %q", p.Event)
}

func (r Runner) runCursor(ctx context.Context, stdin io.Reader, stdout, stderr io.Writer) error {
	reason, err := func() (string, error) {
		raw, err := io.ReadAll(stdin)
		if err != nil {
			return "", fmt.Errorf("read the hook input: %w", err)
		}
		var payload cursorPayload
		if err := json.Unmarshal(raw, &payload); err != nil {
			return "", errors.New("the hook input cannot be read")
		}
		call, serverURL, check, err := cursorCall(payload)
		if err != nil || !check {
			return "", err
		}
		return r.decide(ctx, call, serverURL)
	}()
	if err != nil {
		if r.FailOpen {
			fmt.Fprintf(stderr, "Telara could not check this action, allowing it: %v\n", err)
			reason = ""
		} else {
			reason = fmt.Sprintf("Telara could not check this action: %v", err)
		}
	}
	answer := map[string]any{"permission": "allow"}
	if reason != "" {
		answer = map[string]any{"permission": "deny", "user_message": reason, "agent_message": reason}
	}
	return json.NewEncoder(stdout).Encode(answer)
}

func CursorHooksPath(scope, home, cwd string) (string, error) {
	switch scope {
	case "global":
		return filepath.Join(home, ".cursor", "hooks.json"), nil
	case "project":
		return filepath.Join(cwd, ".cursor", "hooks.json"), nil
	case "managed":
		return cursorManagedPath(runtime.GOOS), nil
	}
	return "", fmt.Errorf("unknown scope %q, use global, project or managed", scope)
}

func cursorManagedPath(goos string) string {
	switch goos {
	case "darwin":
		return "/Library/Application Support/Cursor/hooks.json"
	case "windows":
		return `C:\ProgramData\Cursor\hooks.json`
	}
	return "/etc/cursor/hooks.json"
}

func cursorHooks(settings map[string]any) (map[string]any, error) {
	raw, present := settings["hooks"]
	if !present {
		return map[string]any{}, nil
	}
	hooks, ok := raw.(map[string]any)
	if !ok {
		return nil, errors.New("settings key hooks is not an object, nothing changed")
	}
	return hooks, nil
}

func withoutCursorOwn(raw any, event string) (kept []any, removed int, err error) {
	if raw == nil {
		return nil, 0, nil
	}
	list, ok := raw.([]any)
	if !ok {
		return nil, 0, fmt.Errorf("settings key hooks.%s is not a list, nothing changed", event)
	}
	for _, hook := range list {
		if isOwnHook(hook) {
			removed++
			continue
		}
		kept = append(kept, hook)
	}
	return kept, removed, nil
}

func InstallCursor(path string, failOpen bool) error {
	settings, previous, err := readSettings(path)
	if err != nil {
		return err
	}
	hooks, err := cursorHooks(settings)
	if err != nil {
		return err
	}
	command := hookCommandPrefix + " --client cursor"
	if failOpen {
		command += " --fail open"
	}
	for _, event := range cursorEvents {
		kept, _, err := withoutCursorOwn(hooks[event], event)
		if err != nil {
			return err
		}
		hooks[event] = append(kept, map[string]any{"command": command, "timeout": hookTimeoutSeconds, "failClosed": !failOpen})
	}
	settings["hooks"] = hooks
	if _, ok := settings["version"]; !ok {
		settings["version"] = 1
	}
	return writeSettings(path, settings, previous)
}

func UninstallCursor(path string) (bool, error) {
	settings, previous, err := readSettings(path)
	if err != nil {
		return false, err
	}
	hooks, err := cursorHooks(settings)
	if err != nil {
		return false, err
	}
	total := 0
	for event, raw := range hooks {
		kept, removed, err := withoutCursorOwn(raw, event)
		if err != nil {
			return false, err
		}
		total += removed
		if removed == 0 {
			continue
		}
		if len(kept) == 0 {
			delete(hooks, event)
		} else {
			hooks[event] = kept
		}
	}
	if total == 0 {
		return false, nil
	}
	settings["hooks"] = hooks
	return true, writeSettings(path, settings, previous)
}

func ReadCursorStatus(path string) (Status, error) {
	settings, _, err := readSettings(path)
	if err != nil {
		return Status{}, err
	}
	hooks, err := cursorHooks(settings)
	if err != nil {
		return Status{}, err
	}
	out := Status{}
	found := 0
	for _, event := range cursorEvents {
		list, _ := hooks[event].([]any)
		for _, hook := range list {
			if isOwnHook(hook) {
				found++
				failClosed, _ := hook.(map[string]any)["failClosed"].(bool)
				out.FailOpen = out.FailOpen || !failClosed
				break
			}
		}
	}
	out.Installed = found == len(cursorEvents)
	return out, nil
}
