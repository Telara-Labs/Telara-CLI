package hooks

import (
	"bytes"
	"context"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func adapter(t *testing.T, client, stdin string, refuse string) (string, []Call) {
	t.Helper()
	var calls []Call
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		body, _ := io.ReadAll(r.Body)
		var call Call
		_ = json.Unmarshal(body, &call)
		calls = append(calls, call)
		answer := `{"decision":"allow"}`
		if refuse != "" && strings.Contains(string(body), refuse) {
			answer = `{"decision":"deny","reason":"blocked"}`
		}
		_, _ = w.Write([]byte(answer))
	}))
	defer server.Close()
	runner := Runner{Client: client, Endpoint: func(string) (Endpoint, error) { return Endpoint{URL: server.URL, Bearer: "k"}, nil }}
	var out bytes.Buffer
	if err := runner.Run(context.Background(), strings.NewReader(stdin), &out, io.Discard); err != nil {
		t.Fatal(err)
	}
	return out.String(), calls
}

func TestCursorEvents(t *testing.T) {
	out, calls := adapter(t, CursorClient, `{"hook_event_name":"beforeShellExecution","command":"rm -rf /","cwd":"/w","conversation_id":"c"}`, "rm -rf")
	if !strings.Contains(out, `"permission":"deny"`) || len(calls) != 1 || calls[0].Tool != "Shell" || calls[0].SessionID != "c" {
		t.Fatalf("%s %+v", out, calls)
	}
	out, calls = adapter(t, CursorClient, `{"hook_event_name":"beforeMCPExecution","tool_name":"read","mcp_server_name":"my files","url":"https://f/mcp","tool_input":"{\"a\":1}"}`, "")
	if !strings.Contains(out, `"permission":"allow"`) || calls[0].Tool != "mcp__my_files__read" || calls[0].MCPServerURL != "https://f/mcp" {
		t.Fatalf("%s %+v", out, calls)
	}
	out, calls = adapter(t, CursorClient, `{"hook_event_name":"beforeMCPExecution","tool_name":"read","mcp_server_name":"s","tool_input":"{"}`, "")
	if !strings.Contains(out, `"permission":"deny"`) || len(calls) != 0 {
		t.Fatalf("unreadable input must be refused: %s", out)
	}
	for _, name := range []string{"Shell", "MCP:read"} {
		out, calls = adapter(t, CursorClient, `{"hook_event_name":"preToolUse","tool_name":"`+name+`","tool_input":{}}`, "")
		if !strings.Contains(out, `"permission":"allow"`) || len(calls) != 0 {
			t.Fatalf("%s is checked by its own event: %s %+v", name, out, calls)
		}
	}
}

func TestCodexPatchChecksEveryFile(t *testing.T) {
	patch := `{"tool_name":"apply_patch","tool_input":{"command":"*** Begin Patch\n*** Add File: a.go\n+x\n*** Update File: secrets.env\n@@\n*** End Patch\n"}}`
	out, calls := adapter(t, CodexClient, patch, "secrets.env")
	if len(calls) != 2 || !strings.Contains(out, `"permissionDecision":"deny"`) {
		t.Fatalf("%s %+v", out, calls)
	}
	out, calls = adapter(t, CodexClient, `{"tool_name":"apply_patch","tool_input":{"command":"*** Begin Patch\n*** Add File: a.go\n"}}`, "")
	if len(calls) != 0 || !strings.Contains(out, "cannot be read") {
		t.Fatalf("a broken patch must be refused: %s", out)
	}
}

func TestCursorInstallKeepsOtherHooks(t *testing.T) {
	path := filepath.Join(t.TempDir(), "hooks.json")
	original := `{"version":1,"hooks":{"beforeShellExecution":[{"command":"./mine.sh"}],"stop":[{"command":"./s.sh"}]}}`
	if err := os.WriteFile(path, []byte(original), 0o600); err != nil {
		t.Fatal(err)
	}
	for i := 0; i < 2; i++ {
		if err := InstallCursor(path, false); err != nil {
			t.Fatal(err)
		}
	}
	raw, _ := os.ReadFile(path)
	if strings.Count(string(raw), "telara hooks run") != 3 || !strings.Contains(string(raw), "./mine.sh") {
		t.Fatalf("%s", raw)
	}
	if status, err := ReadCursorStatus(path); err != nil || !status.Installed || status.FailOpen {
		t.Fatalf("%+v %v", status, err)
	}
	removed, err := UninstallCursor(path)
	raw, _ = os.ReadFile(path)
	if err != nil || !removed || strings.Contains(string(raw), "telara") || !strings.Contains(string(raw), "./s.sh") {
		t.Fatalf("%s %v", raw, err)
	}
}

func TestBundleRefusesUnsupportedClient(t *testing.T) {
	if _, err := Bundle("codex", t.TempDir()); err == nil || !strings.Contains(err.Error(), "not supported") {
		t.Fatalf("%v", err)
	}
	dir := t.TempDir()
	manifest, err := Bundle("cursor", dir)
	if err != nil || len(manifest) != 3 {
		t.Fatalf("%v %v", manifest, err)
	}
	if status, err := ReadCursorStatus(filepath.Join(dir, "windows", "hooks.json")); err != nil || !status.Installed {
		t.Fatalf("%+v %v", status, err)
	}
	if _, err := CodexHooksPath("managed", "", "", ""); err == nil {
		t.Fatal("codex managed install must be refused")
	}
}
