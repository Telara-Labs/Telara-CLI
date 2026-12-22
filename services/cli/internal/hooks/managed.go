package hooks

import (
	"encoding/json"
	"fmt"
	"os"
	"path"
	"path/filepath"
	"strings"
)

var bundleTargets = map[string]map[string]string{
	"claude-code": {
		"macos":   "/Library/Application Support/ClaudeCode/managed-settings.json",
		"linux":   "/etc/claude-code/managed-settings.json",
		"windows": `C:\ProgramData\ClaudeCode\managed-settings.json`,
	},
	"cursor": {
		"macos":   cursorManagedPath("darwin"),
		"linux":   cursorManagedPath("linux"),
		"windows": cursorManagedPath("windows"),
	},
}

func Bundle(client, dir string) (map[string]string, error) {
	targets, ok := bundleTargets[client]
	if !ok {
		return nil, fmt.Errorf("a managed bundle for %q is not supported, use claude-code or cursor", client)
	}
	manifest := map[string]string{}
	for system, destination := range targets {
		target := filepath.Join(dir, system, path.Base(strings.ReplaceAll(destination, `\`, "/")))
		if _, err := os.Stat(target); err == nil {
			return nil, fmt.Errorf("%s already exists, choose an empty directory", target)
		}
		var err error
		if client == "cursor" {
			err = InstallCursor(target, false)
		} else {
			err = Install(target, false)
		}
		if err != nil {
			return nil, err
		}
		manifest[filepath.ToSlash(filepath.Join(system, path.Base(strings.ReplaceAll(destination, `\`, "/"))))] = destination
	}
	data, err := json.MarshalIndent(manifest, "", "  ")
	if err != nil {
		return nil, err
	}
	return manifest, os.WriteFile(filepath.Join(dir, "manifest.json"), append(data, '\n'), 0o600)
}
