package mcpguard

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func put(t *testing.T, path, body string) {
	t.Helper()
	if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(path, []byte(body), 0o600); err != nil {
		t.Fatal(err)
	}
}

func TestWrapAndRestoreEveryClientFormat(t *testing.T) {
	home, cwd := t.TempDir(), t.TempDir()
	originals := map[string]string{
		filepath.Join(home, ".cursor", "mcp.json"):             "{\n  // mine\n  \"mcpServers\": {\"fs\": {\"command\": \"npx\", \"args\": [\"-y\", \"fs\"]}, \"web\": {\"url\": \"https://x\"}},\n}\n",
		filepath.Join(home, ".claude.json"):                    `{"projects":{"/p":{"mcpServers":{"db":{"command":"db-server"}}}},"mcpServers":{}}`,
		filepath.Join(home, ".codex", "config.toml"):           "# keep\nmodel = \"m\"\n\n[mcp_servers.fs]\ncommand = \"npx\"\nargs = [\n  \"-y\",\n  \"fs\",\n]\n\n[mcp_servers.fs.env]\nA = \"1\"\n",
		filepath.Join(home, ".config", "goose", "config.yaml"): "# keep\nextensions:\n  fs:\n    cmd: npx\n    args: [-y, fs]\n",
		filepath.Join(home, ".continue", "config.yaml"):        "mcpServers:\n  - name: fs\n    command: npx\n    args: [-y, fs]\n",
	}
	for path, body := range originals {
		put(t, path, body)
	}
	states, err := Wrap(home, cwd, "/usr/local/bin/telara")
	if err != nil {
		t.Fatal(err)
	}
	guarded := map[string]bool{}
	remote := 0
	for _, s := range states {
		if s.Remote {
			remote++
			if s.Guarded || s.Server != "web" || s.Reason == "" {
				t.Errorf("remote server not reported as unguarded: %+v", s)
			}
			continue
		}
		if !s.Guarded {
			t.Errorf("not guarded: %+v", s)
		}
		guarded[s.Path] = true
	}
	if remote != 1 {
		t.Errorf("remote servers reported %d, want 1", remote)
	}
	for path := range originals {
		if !guarded[path] {
			t.Errorf("no server reported for %s", path)
		}
	}
	if _, err := Restore(home, cwd); err != nil {
		t.Fatal(err)
	}
	for path, body := range originals {
		got, err := os.ReadFile(path)
		if err != nil || string(got) != body {
			t.Errorf("%s not restored: %q %v", path, got, err)
		}
	}
}

func TestUnsupportedFormatIsListed(t *testing.T) {
	home, cwd := t.TempDir(), t.TempDir()
	path := filepath.Join(home, ".codex", "config.toml")
	body := "[mcp_servers]\nfs = { command = \"npx\" }\n"
	put(t, path, body)
	states, err := Wrap(home, cwd, "/usr/local/bin/telara")
	if err != nil {
		t.Fatal(err)
	}
	if len(states) != 1 || states[0].Guarded || states[0].Server != "fs" || states[0].Reason == "" {
		t.Fatalf("%+v", states)
	}
	if got, _ := os.ReadFile(path); string(got) != body {
		t.Fatalf("changed: %s", got)
	}
}

func TestWrapAndRestoreCommandListAndCommentedSettings(t *testing.T) {
	home, cwd := t.TempDir(), t.TempDir()
	opencode := filepath.Join(home, ".config", "opencode", "opencode.json")
	project := filepath.Join(cwd, ".zed", "settings.json")
	originals := map[string]string{
		opencode: `{"mcp":{"fs":{"type":"local","command":["npx","-y","fs"]}}}`,
		project:  "// mine\n{\n  \"context_servers\": {\"fs\": {\"command\": \"npx\", \"args\": [\"fs\"],},},\n}\n",
	}
	for path, body := range originals {
		put(t, path, body)
	}
	states, err := Wrap(home, cwd, "/usr/local/bin/telara")
	if err != nil {
		t.Fatal(err)
	}
	if len(states) != 2 || !states[0].Guarded || !states[1].Guarded {
		t.Fatalf("%+v", states)
	}
	wrapped, err := os.ReadFile(opencode)
	if err != nil {
		t.Fatal(err)
	}
	want := `{"mcp":{"fs":{"type":"local","command":["/usr/local/bin/telara","mcp","guard","--name","fs","--","npx","-y","fs"]}}}`
	if string(wrapped) != want {
		t.Fatalf("command list not wrapped: %s", wrapped)
	}
	if _, err := Restore(home, cwd); err != nil {
		t.Fatal(err)
	}
	for path, body := range originals {
		got, err := os.ReadFile(path)
		if err != nil || string(got) != body {
			t.Errorf("%s not restored: %q %v", path, got, err)
		}
	}
}

func TestWrapAndRestoreOpenCodeServersInBothForms(t *testing.T) {
	home, cwd := t.TempDir(), t.TempDir()
	path := filepath.Join(home, ".config", "opencode", "opencode.json")
	body := `{"mcp":{"one":{"type":"local","command":["npx","one"]},"servers":{"two":{"type":"local","command":["npx","two"]}}}}`
	put(t, path, body)
	states, err := Wrap(home, cwd, "/usr/local/bin/telara")
	if err != nil || len(states) != 2 || !states[0].Guarded || !states[1].Guarded {
		t.Fatalf("%+v %v", states, err)
	}
	wrapped, err := os.ReadFile(path)
	if err != nil || strings.Count(string(wrapped), `"guard"`) != 2 {
		t.Fatalf("%s %v", wrapped, err)
	}
	if _, err := Restore(home, cwd); err != nil {
		t.Fatal(err)
	}
	if got, err := os.ReadFile(path); err != nil || string(got) != body {
		t.Fatalf("restored %s %v", got, err)
	}
}
