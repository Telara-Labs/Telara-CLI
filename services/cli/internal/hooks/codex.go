package hooks

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"
)

const CodexClient = "codex"

const CodexLimits = "Codex runs the hook only after you trust it with /hooks. Tools the model host runs (such as web search) are not seen, and a hook that crashes lets the call through."

func CodexHooksPath(scope, home, cwd, codexHome string) (string, error) {
	switch scope {
	case "global":
		if codexHome == "" {
			codexHome = filepath.Join(home, ".codex")
		}
		return filepath.Join(codexHome, "hooks.json"), nil
	case "project":
		return filepath.Join(cwd, ".codex", "hooks.json"), nil
	case "managed":
		return "", errors.New("codex does not support managed install here, use --scope global or project")
	}
	return "", fmt.Errorf("unknown scope %q, use global or project", scope)
}

func patchPaths(patch string) ([]string, error) {
	lines := strings.Split(strings.ReplaceAll(patch, "\r\n", "\n"), "\n")
	var paths []string
	begun, ended := false, false
	for _, line := range lines {
		switch {
		case strings.TrimSpace(line) == "*** Begin Patch":
			begun = true
		case strings.TrimSpace(line) == "*** End Patch":
			ended = true
		case !begun || ended:
		default:
			for _, header := range []string{"*** Add File: ", "*** Update File: ", "*** Delete File: ", "*** Move to: "} {
				if path, ok := strings.CutPrefix(line, header); ok {
					if path = strings.TrimSpace(path); path == "" {
						return nil, errors.New("the patch names an empty path")
					}
					paths = append(paths, path)
				}
			}
		}
	}
	if !begun || !ended || len(paths) == 0 {
		return nil, errors.New("the patch cannot be read")
	}
	return paths, nil
}

func codexSeenPath(home string) string { return filepath.Join(home, ".telara", "hooks", "codex-seen") }

func MarkCodexSeen(home string) error {
	path := codexSeenPath(home)
	if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
		return err
	}
	return os.WriteFile(path, nil, 0o600)
}

func CodexSeen(home string) bool {
	_, err := os.Stat(codexSeenPath(home))
	return err == nil
}

func (r Runner) runCodex(ctx context.Context, stdin io.Reader, stdout, stderr io.Writer) error {
	reason, err := func() (string, error) {
		raw, err := io.ReadAll(stdin)
		if err != nil {
			return "", fmt.Errorf("read the hook input: %w", err)
		}
		var payload hookPayload
		if err := json.Unmarshal(raw, &payload); err != nil || payload.ToolName == "" {
			return "", errors.New("the hook input names no tool")
		}
		if payload.ToolName != "apply_patch" {
			return r.decide(ctx, payload, "")
		}
		patch, _ := payload.ToolInput["command"].(string)
		paths, err := patchPaths(patch)
		if err != nil {
			return "", err
		}
		for _, path := range paths {
			call := payload
			call.ToolInput = map[string]any{"path": path}
			if reason, err := r.decide(ctx, call, ""); err != nil || reason != "" {
				return reason, err
			}
		}
		return "", nil
	}()
	if err != nil {
		if r.FailOpen {
			fmt.Fprintf(stderr, "Telara could not check this action, allowing it: %v\n", err)
			return nil
		}
		reason = fmt.Sprintf("Telara could not check this action: %v", err)
	}
	if reason == "" {
		return nil
	}
	return json.NewEncoder(stdout).Encode(map[string]any{"hookSpecificOutput": map[string]any{
		"hookEventName":            "PreToolUse",
		"permissionDecision":       "deny",
		"permissionDecisionReason": reason,
	}})
}
