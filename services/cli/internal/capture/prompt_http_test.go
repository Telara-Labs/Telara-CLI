package capture

import (
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

type promptOriginFunc func(*http.Request) (*http.Response, error)

func (f promptOriginFunc) RoundTrip(r *http.Request) (*http.Response, error) { return f(r) }

const completionPath = "/api/organizations/o/chat_conversations/c/completion"

func runPrompt(t *testing.T, verdict string, profile Profile, path, body string) (sent string, asked string, response *httptest.ResponseRecorder) {
	t.Helper()
	policy := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		raw, _ := io.ReadAll(r.Body)
		asked = string(raw)
		if verdict == "" {
			w.WriteHeader(http.StatusServiceUnavailable)
			return
		}
		_, _ = io.WriteString(w, verdict)
	}))
	t.Cleanup(policy.Close)
	p := &Proxy{APIURL: policy.URL, Profile: func() Profile { return profile }}
	p.PromptOrigin = promptOriginFunc(func(r *http.Request) (*http.Response, error) {
		raw, err := io.ReadAll(r.Body)
		sent = string(raw)
		return &http.Response{StatusCode: http.StatusOK, Header: http.Header{}, Body: io.NopCloser(strings.NewReader("ok"))}, err
	})
	apps := []promptApp{{ID: "claude_web", Hosts: []string{"claude.ai"}, Paths: []string{"/api/organizations/*/chat_conversations/*/completion"}}}
	response = httptest.NewRecorder()
	p.servePromptHost(response, httptest.NewRequest(http.MethodPost, "https://claude.ai"+path, strings.NewReader(body)), "claude.ai", apps)
	return sent, asked, response
}

func TestPromptRedacted(t *testing.T) {
	sent, asked, _ := runPrompt(t, `{"decision":"redact","body":"cmVkYWN0ZWQ="}`, DefaultProfile(), completionPath, "secret")
	if sent != "redacted" || !strings.Contains(asked, `"host":"claude.ai"`) {
		t.Fatalf("sent %q, asked %s", sent, asked)
	}
}

func TestPromptBlockedWithTheApplicationsRefusal(t *testing.T) {
	sent, _, response := runPrompt(t, `{"decision":"deny","block":{"status":403,"content_type":"application/json","body":"{\"detail\":\"no\"}"}}`,
		DefaultProfile(), completionPath, "secret")
	if sent != "" || response.Code != http.StatusForbidden || response.Body.String() != `{"detail":"no"}` {
		t.Fatalf("sent %q, answered %d %s", sent, response.Code, response.Body)
	}
}

func TestOversizeRefused(t *testing.T) {
	large := strings.Repeat("a", maxPromptBytes+1)
	sent, asked, response := runPrompt(t, `{"decision":"deny","block":{"status":403,"content_type":"text/plain","body":"no"}}`,
		DefaultProfile(), completionPath, large)
	if sent != "" || response.Code != http.StatusForbidden || !strings.Contains(asked, `"unread":"oversize"`) {
		t.Fatalf("sent %d bytes, answered %d", len(sent), response.Code)
	}
	sent, _, _ = runPrompt(t, `{"decision":"allow"}`, DefaultProfile(), completionPath, large)
	if len(sent) != len(large) {
		t.Fatalf("sent %d of %d bytes", len(sent), len(large))
	}
}

func TestDryRunUnchanged(t *testing.T) {
	profile := DefaultProfile()
	profile.PromptDryRun = true
	sent, asked, _ := runPrompt(t, `{"decision":"allow","reason":"dry_run_prompt_redacted"}`, profile, completionPath, "secret")
	if sent != "secret" || !strings.Contains(asked, `"dry_run":true`) {
		t.Fatalf("sent %q, asked %s", sent, asked)
	}
}

func TestUndecidedPromptFollowsTheFailMode(t *testing.T) {
	sent, _, response := runPrompt(t, "", DefaultProfile(), completionPath, "secret")
	if sent != "" || response.Code != http.StatusServiceUnavailable {
		t.Fatalf("fail closed sent %q, answered %d", sent, response.Code)
	}
	open := DefaultProfile()
	open.FailMode["llm"] = FailOpen
	if sent, _, _ := runPrompt(t, "", open, completionPath, "secret"); sent != "secret" {
		t.Fatalf("fail open sent %q", sent)
	}
}

func TestUndeclaredPathIsNotRead(t *testing.T) {
	sent, asked, _ := runPrompt(t, `{"decision":"deny"}`, DefaultProfile(), "/api/account", "data")
	if sent != "data" || asked != "" {
		t.Fatalf("sent %q, asked %s", sent, asked)
	}
}
