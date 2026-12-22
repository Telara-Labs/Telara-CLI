package agent

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestClaudeCode_LLMBaseURL_BackupAndRestore(t *testing.T) {
	home := t.TempDir()
	w := &claudeCodeWriter{homeDir: home}
	original := []byte("{\n  \"permissions\": {\"allow\": [\"mcp__telara\"]},\n  \"other\": \"kept\"\n}\n")
	path := filepath.Join(home, ".claude", "settings.json")
	if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(path, original, 0o600); err != nil {
		t.Fatal(err)
	}
	token, err := w.SetLLMBaseURL(ScopeGlobal, "http://127.0.0.1:18437")
	if err != nil {
		t.Fatal(err)
	}
	body, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	text := string(body)
	if !strings.Contains(text, "ANTHROPIC_BASE_URL") || !strings.Contains(text, "http://127.0.0.1:18437") || !strings.Contains(text, "kept") || !strings.Contains(text, "mcp__telara") {
		t.Fatalf("%s", text)
	}
	if err := w.RestoreLLMBaseURL(token); err != nil {
		t.Fatal(err)
	}
	got, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	if string(got) != string(original) {
		t.Fatalf("restored %s", got)
	}
}

func TestCodexBaseURLKey(t *testing.T) {
	home := t.TempDir()
	w := &codexWriter{homeDir: home}
	if _, err := w.SetLLMBaseURL(ScopeGlobal, "http://127.0.0.1:18437/"); err != nil {
		t.Fatal(err)
	}
	body, err := os.ReadFile(filepath.Join(home, ".codex", "config.toml"))
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(body), "openai_base_url") || !strings.Contains(string(body), "http://127.0.0.1:18437/v1") ||
		strings.Contains(string(body), "OPENAI_BASE_URL") {
		t.Fatalf("%s", body)
	}
}

func TestCodex_LLMBaseURL_BackupAndRestore(t *testing.T) {
	home := t.TempDir()
	w := &codexWriter{homeDir: home}
	original := []byte("model = \"gpt\"\n")
	path := filepath.Join(home, ".codex", "config.toml")
	if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(path, original, 0o600); err != nil {
		t.Fatal(err)
	}
	token, err := w.SetLLMBaseURL(ScopeGlobal, "http://127.0.0.1:18437")
	if err != nil {
		t.Fatal(err)
	}
	body, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(body), "openai_base_url") || !strings.Contains(string(body), "gpt") {
		t.Fatalf("%s", body)
	}
	if err := w.RestoreLLMBaseURL(token); err != nil {
		t.Fatal(err)
	}
	got, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	if string(got) != string(original) {
		t.Fatalf("restored %s", got)
	}
}

func TestLLMBaseURL_UnrelatedKeysUntouched(t *testing.T) {
	home := t.TempDir()
	w := &claudeCodeWriter{homeDir: home}
	token, err := w.SetLLMBaseURL(ScopeGlobal, "http://127.0.0.1:9")
	if err != nil {
		t.Fatal(err)
	}
	if err := w.RestoreLLMBaseURL(token); err != nil {
		t.Fatal(err)
	}
	path := filepath.Join(home, ".claude", "settings.json")
	if _, err := os.Stat(path); !os.IsNotExist(err) {
		t.Fatalf("created file still present: %v", err)
	}
}

type bareWriter struct{ name string }

func (b bareWriter) Name() string                        { return b.name }
func (b bareWriter) Detect() bool                        { return false }
func (b bareWriter) ConfigPath(Scope) (string, error)    { return "", nil }
func (b bareWriter) Write(Scope, string, MCPEntry) error { return nil }
func (b bareWriter) Read(Scope) (map[string]MCPEntry, error) {
	return nil, nil
}
func (b bareWriter) Remove(Scope, string) error { return nil }

func TestCaptureBaseURLLine_UsesTheInterface(t *testing.T) {
	home := t.TempDir()
	claude := CaptureBaseURLLine(&claudeCodeWriter{homeDir: home})
	cursor := CaptureBaseURLLine(bareWriter{name: "cursor"})
	if claude != "claude-code base URL set" && !strings.HasSuffix(claude, "base URL set") {
		t.Fatalf("%s", claude)
	}
	if cursor != "cursor not covered, no documented base URL setting" {
		t.Fatalf("%s", cursor)
	}
}
