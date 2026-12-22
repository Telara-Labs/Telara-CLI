package hooks

import (
	"bytes"
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func runHook(t *testing.T, failOpen bool, status int, answer, stdin string) (string, string) {
	t.Helper()
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(status)
		_, _ = w.Write([]byte(answer))
	}))
	defer server.Close()
	runner := Runner{
		Client: "claude_code", FailOpen: failOpen,
		Endpoint:  func(string) (Endpoint, error) { return Endpoint{URL: server.URL, Bearer: "k"}, nil },
		ServerURL: func(string, string, Endpoint) (string, error) { return "", nil },
	}
	var out, errOut bytes.Buffer
	if err := runner.Run(context.Background(), strings.NewReader(stdin), &out, &errOut); err != nil {
		t.Fatal(err)
	}
	return out.String(), errOut.String()
}

func TestRunAnswers(t *testing.T) {
	const call = `{"tool_name":"Bash","tool_input":{"command":"ls"}}`
	denied := func(reason string) string {
		out, _ := json.Marshal(map[string]any{"hookSpecificOutput": map[string]any{
			"hookEventName": "PreToolUse", "permissionDecision": "deny", "permissionDecisionReason": reason,
		}})
		return string(out) + "\n"
	}
	for name, tc := range map[string]struct {
		failOpen       bool
		status         int
		answer, stdin  string
		wantOut, inErr string
	}{
		"allow":    {status: 200, answer: `{"decision":"allow"}`, stdin: call},
		"deny":     {status: 200, answer: `{"decision":"deny","reason":"blocked"}`, stdin: call, wantOut: denied("Telara: blocked.")},
		"approval": {status: 200, answer: `{"decision":"approval_required","reason":"this action needs approval","approval_url":"https://app.example/a/1"}`, stdin: call, wantOut: denied("Telara: this action needs approval. Approve at https://app.example/a/1, then retry.")},
		"closed":   {status: 503, answer: `{"error":"policy could not be read"}`, stdin: call, wantOut: denied("Telara could not check this action: policy could not be read (HTTP 503)")},
		"open":     {failOpen: true, status: 503, answer: `{}`, stdin: call, inErr: "allowing it"},
		"bad json": {status: 200, answer: `{}`, stdin: `{`, wantOut: denied("Telara could not check this action: the hook input names no tool")},
	} {
		out, errOut := runHook(t, tc.failOpen, tc.status, tc.answer, tc.stdin)
		if out != tc.wantOut || !strings.Contains(errOut, tc.inErr) {
			t.Errorf("%s: out %q err %q", name, out, errOut)
		}
	}
}

func TestInstallKeepsOtherSettingsAndUninstalls(t *testing.T) {
	path := filepath.Join(t.TempDir(), "settings.json")
	original := `{"model":"x","big":12345678901234567890,"hooks":{"PreToolUse":[{"matcher":"Bash","hooks":[{"type":"command","command":"mine"}]}],"Stop":[]}}`
	if err := os.WriteFile(path, []byte(original), 0o600); err != nil {
		t.Fatal(err)
	}
	for _, failOpen := range []bool{false, true, false} {
		if err := Install(path, failOpen); err != nil {
			t.Fatal(err)
		}
		raw, _ := os.ReadFile(path)
		text := string(raw)
		if strings.Count(text, "telara hooks run") != 1 || !strings.Contains(text, `"mine"`) || !strings.Contains(text, "12345678901234567890") {
			t.Fatalf("merge: %s", text)
		}
		if strings.Contains(text, `"onFailure": "block"`) == failOpen {
			t.Fatalf("fail mode %v: %s", failOpen, text)
		}
		status, err := ReadStatus(path)
		if err != nil || !status.Installed || status.FailOpen != failOpen {
			t.Fatalf("status: %+v %v", status, err)
		}
	}
	removed, err := Uninstall(path)
	raw, _ := os.ReadFile(path)
	if err != nil || !removed || strings.Contains(string(raw), "telara") || !strings.Contains(string(raw), `"mine"`) {
		t.Fatalf("uninstall: %v %v %s", removed, err, raw)
	}
}

func TestInvalidSettingsAreLeftAlone(t *testing.T) {
	path := filepath.Join(t.TempDir(), "settings.json")
	if err := os.WriteFile(path, []byte("{ // comment\n}"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := Install(path, false); err != ErrInvalidSettings {
		t.Fatalf("got %v", err)
	}
	raw, _ := os.ReadFile(path)
	if string(raw) != "{ // comment\n}" {
		t.Fatalf("changed: %s", raw)
	}
}

func TestVersionGateAndURLs(t *testing.T) {
	for out, want := range map[string]bool{
		"2.1.294 (Claude Code)": false, "2.1.295 (Claude Code)": true, "2.2.0 (Claude Code)": true, "1.9.999": false,
	} {
		if got, err := SupportsBlockingHooks(out); err != nil || got != want {
			t.Errorf("%s: %v %v", out, got, err)
		}
	}
	for in, want := range map[string]string{
		"https://api.telara.dev/v1/mcp":     "https://api.telara.dev/v1/policy/evaluate",
		"https://api.telara.dev/v1/mcp/sse": "https://api.telara.dev/v1/policy/evaluate",
		"http://localhost:8080/mcp/sse":     "http://localhost:8080/v1/policy/evaluate",
	} {
		if got, err := EvaluateURL(in); err != nil || got != want {
			t.Errorf("%s: %s %v", in, got, err)
		}
	}
}

func TestClaudeConfigServers(t *testing.T) {
	home, cwd := t.TempDir(), t.TempDir()
	write := func(path, body string) {
		if err := os.WriteFile(path, []byte(body), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	write(filepath.Join(home, ".claude.json"), `{"mcpServers":{"telara":{"type":"http","url":"https://api.telara.dev/v1/mcp","headers":{"Authorization":"Bearer key1"}},"my files":{"url":"https://files.example/mcp"}}}`)
	write(filepath.Join(cwd, ".mcp.json"), `{"mcpServers":{"relay":{"command":"/usr/local/bin/telara","args":["mcp","stdio"]}}}`)
	config := ClaudeConfig{Home: home}
	endpoint, ok, err := config.TelaraEndpoint(cwd)
	if err != nil || !ok || endpoint.Bearer != "key1" {
		t.Fatalf("endpoint: %+v %v %v", endpoint, ok, err)
	}
	for tool, want := range map[string]string{
		"mcp__my_files__read": "https://files.example/mcp",
		"mcp__relay__x":       "https://api.telara.dev/v1/mcp",
		"mcp__unknown__x":     "",
		"Bash":                "",
	} {
		if got, err := config.ServerURL(cwd, tool, endpoint); err != nil || got != want {
			t.Errorf("%s: %q %v", tool, got, err)
		}
	}
}
