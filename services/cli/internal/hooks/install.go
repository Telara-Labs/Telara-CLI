package hooks

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strconv"
	"strings"
)

const MinimumClaudeVersion = "2.1.295"

const hookCommandPrefix = "telara hooks run"

const hookTimeoutSeconds = 30

var ErrInvalidSettings = errors.New("settings file is not valid JSON, nothing changed")

func ClaudeSettingsPath(scope, home, cwd string) (string, error) {
	switch scope {
	case "global":
		return filepath.Join(home, ".claude", "settings.json"), nil
	case "project":
		return filepath.Join(cwd, ".claude", "settings.json"), nil
	case "managed":
		return filepath.Join(managedDir(), "managed-settings.json"), nil
	}
	return "", fmt.Errorf("unknown scope %q, use global, project or managed", scope)
}

func SupportsBlockingHooks(versionOutput string) (bool, error) {
	fields := strings.Fields(versionOutput)
	if len(fields) == 0 {
		return false, errors.New("claude --version printed nothing")
	}
	have, err := parseVersion(fields[0])
	if err != nil {
		return false, err
	}
	want, err := parseVersion(MinimumClaudeVersion)
	if err != nil {
		return false, err
	}
	for i := range want {
		if have[i] != want[i] {
			return have[i] > want[i], nil
		}
	}
	return true, nil
}

func parseVersion(v string) ([3]int, error) {
	var out [3]int
	core, _, _ := strings.Cut(strings.TrimPrefix(v, "v"), "-")
	parts := strings.Split(core, ".")
	if len(parts) != len(out) {
		return out, fmt.Errorf("unreadable version %q", v)
	}
	for i, part := range parts {
		n, err := strconv.Atoi(part)
		if err != nil {
			return out, fmt.Errorf("unreadable version %q", v)
		}
		out[i] = n
	}
	return out, nil
}

func readSettings(path string) (map[string]any, []byte, error) {
	raw, err := os.ReadFile(path)
	if errors.Is(err, os.ErrNotExist) {
		return map[string]any{}, nil, nil
	}
	if err != nil {
		return nil, nil, fmt.Errorf("read %s: %w", path, err)
	}
	out := map[string]any{}
	if len(bytes.TrimSpace(raw)) == 0 {
		return out, raw, nil
	}
	dec := json.NewDecoder(bytes.NewReader(raw))
	dec.UseNumber()
	if err := dec.Decode(&out); err != nil || dec.More() || out == nil {
		return nil, nil, ErrInvalidSettings
	}
	return out, raw, nil
}

func writeSettings(path string, settings map[string]any, previous []byte) error {
	data, err := json.MarshalIndent(settings, "", "  ")
	if err != nil {
		return err
	}
	if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
		return err
	}
	mode := os.FileMode(0o600)
	if info, err := os.Stat(path); err == nil {
		mode = info.Mode().Perm()
	}
	if previous != nil {
		if err := os.WriteFile(path+".bak", previous, mode); err != nil {
			return fmt.Errorf("back up %s: %w", path, err)
		}
	}
	tmp := path + ".tmp"
	if err := os.WriteFile(tmp, append(data, '\n'), mode); err != nil {
		return err
	}
	return os.Rename(tmp, path)
}

func preToolUse(settings map[string]any) (map[string]any, []any, error) {
	hooks := map[string]any{}
	if raw, present := settings["hooks"]; present {
		typed, ok := raw.(map[string]any)
		if !ok {
			return nil, nil, errors.New("settings key hooks is not an object, nothing changed")
		}
		hooks = typed
	}
	var groups []any
	if raw, present := hooks["PreToolUse"]; present {
		typed, ok := raw.([]any)
		if !ok {
			return nil, nil, errors.New("settings key hooks.PreToolUse is not a list, nothing changed")
		}
		groups = typed
	}
	return hooks, groups, nil
}

func isOwnHook(hook any) bool {
	entry, ok := hook.(map[string]any)
	if !ok {
		return false
	}
	command, _ := entry["command"].(string)
	return strings.HasPrefix(command, hookCommandPrefix)
}

func withoutOwnHooks(groups []any) (kept []any, removed int) {
	for _, group := range groups {
		object, ok := group.(map[string]any)
		if !ok {
			kept = append(kept, group)
			continue
		}
		entries, ok := object["hooks"].([]any)
		if !ok {
			kept = append(kept, group)
			continue
		}
		var others []any
		for _, hook := range entries {
			if isOwnHook(hook) {
				removed++
				continue
			}
			others = append(others, hook)
		}
		if len(others) == len(entries) {
			kept = append(kept, group)
		} else if len(others) > 0 {
			object["hooks"] = others
			kept = append(kept, object)
		}
	}
	return kept, removed
}

func Install(path string, failOpen bool) error {
	settings, previous, err := readSettings(path)
	if err != nil {
		return err
	}
	hooks, groups, err := preToolUse(settings)
	if err != nil {
		return err
	}
	groups, _ = withoutOwnHooks(groups)
	entry := map[string]any{
		"type":    "command",
		"command": hookCommandPrefix + " --client claude-code",
		"timeout": hookTimeoutSeconds,
	}
	if failOpen {
		entry["command"] = hookCommandPrefix + " --client claude-code --fail open"
	} else {
		entry["onFailure"] = "block"
	}
	hooks["PreToolUse"] = append(groups, map[string]any{"matcher": "*", "hooks": []any{entry}})
	settings["hooks"] = hooks
	return writeSettings(path, settings, previous)
}

func Uninstall(path string) (bool, error) {
	settings, previous, err := readSettings(path)
	if err != nil {
		return false, err
	}
	hooks, groups, err := preToolUse(settings)
	if err != nil {
		return false, err
	}
	kept, removed := withoutOwnHooks(groups)
	if removed == 0 {
		return false, nil
	}
	if len(kept) == 0 {
		delete(hooks, "PreToolUse")
	} else {
		hooks["PreToolUse"] = kept
	}
	if len(hooks) == 0 {
		delete(settings, "hooks")
	} else {
		settings["hooks"] = hooks
	}
	return true, writeSettings(path, settings, previous)
}

func InstallCodex(path string, failOpen bool) error {
	settings, previous, err := readSettings(path)
	if err != nil {
		return err
	}
	hooks, groups, err := preToolUse(settings)
	if err != nil {
		return err
	}
	groups, _ = withoutOwnHooks(groups)
	command := hookCommandPrefix + " --client codex"
	if failOpen {
		command += " --fail open"
	}
	entry := map[string]any{"type": "command", "command": command, "timeout": hookTimeoutSeconds}
	hooks["PreToolUse"] = append(groups, map[string]any{"matcher": "*", "hooks": []any{entry}})
	settings["hooks"] = hooks
	return writeSettings(path, settings, previous)
}

type Status struct {
	Installed bool
	FailOpen  bool
}

func ReadStatus(path string) (Status, error) {
	settings, _, err := readSettings(path)
	if err != nil {
		return Status{}, err
	}
	_, groups, err := preToolUse(settings)
	if err != nil {
		return Status{}, err
	}
	var out Status
	for _, group := range groups {
		object, _ := group.(map[string]any)
		entries, _ := object["hooks"].([]any)
		for _, hook := range entries {
			if isOwnHook(hook) {
				command, _ := hook.(map[string]any)["command"].(string)
				out.Installed = true
				out.FailOpen = out.FailOpen || strings.Contains(command, "--fail open")
			}
		}
	}
	return out, nil
}
