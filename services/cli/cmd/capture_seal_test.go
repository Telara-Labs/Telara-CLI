package cmd

import (
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"gitlab.com/telara-labs/telara-cli/services/cli/internal/agent"
)

func TestCaptureSeal_WritesTheHandleAndRefusesASubscriptionOrARealKey(t *testing.T) {
	home := t.TempDir()
	t.Setenv("HOME", home)
	old := requestSealGrant
	t.Cleanup(func() { requestSealGrant = old })
	handle := "tsl_" + strings.Repeat("A", 22) + strings.Repeat("B", 32)
	var calls int
	requestSealGrant = func(req sealGrantRequest) (string, error) {
		calls++
		if req.Credential != "reg_3f1c" || len(req.Hosts) != 1 || req.Hosts[0] != "api.anthropic.com" {
			t.Fatalf("%+v", req)
		}
		return handle, nil
	}
	got, err := sealCapture("claude-code", "reg_3f1c", []string{"api.anthropic.com"}, []string{"claude-*"}, "720h")
	if err != nil {
		t.Fatal(err)
	}
	if got != handle || calls != 1 {
		t.Fatalf("calls %d", calls)
	}
	body, err := os.ReadFile(filepath.Join(home, ".claude", "settings.json"))
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(body), "ANTHROPIC_API_KEY") || !strings.Contains(string(body), handle) {
		t.Fatalf("settings %s", body)
	}
	line := agent.CaptureProviderKeyLine(agent.WriterByName("claude-code"))
	if line != "claude-code ANTHROPIC_API_KEY is sealed" || strings.Contains(line, handle) {
		t.Fatal(line)
	}

	requestSealGrant = func(sealGrantRequest) (string, error) {
		t.Fatal("a real key must not request a grant")
		return "", nil
	}
	if err := os.WriteFile(filepath.Join(home, ".claude", "settings.json"), []byte(`{"env":{"ANTHROPIC_API_KEY":"sk-real"}}`), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := sealCapture("claude-code", "reg_3f1c", nil, nil, ""); err == nil || err.Error() != "claude-code already has a provider key and was not changed" {
		t.Fatal(err)
	}
	body, err = os.ReadFile(filepath.Join(home, ".claude", "settings.json"))
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(string(body), "tsl_") || !strings.Contains(string(body), "sk-real") {
		t.Fatal(string(body))
	}
	if agent.CaptureProviderKeyLine(agent.WriterByName("claude-code")) != "claude-code ANTHROPIC_API_KEY is unsealed" {
		t.Fatal(agent.CaptureProviderKeyLine(agent.WriterByName("claude-code")))
	}

	cursor := agent.NewCursorWriter().Name()
	if _, err := sealCapture(cursor, "reg_3f1c", nil, nil, ""); err == nil || err.Error() != cursor+" uses a subscription login, which Telara cannot seal" {
		t.Fatal(err)
	}
	if _, err := sealCapture("claude-code", "", nil, nil, ""); err == nil || err.Error() != "capture seal credential is empty" {
		t.Fatal(err)
	}
	requestSealGrant = func(sealGrantRequest) (string, error) { return "sk-not-a-handle", nil }
	if err := os.Remove(filepath.Join(home, ".claude", "settings.json")); err != nil {
		t.Fatal(err)
	}
	if _, err := sealCapture("claude-code", "reg_3f1c", nil, nil, ""); err == nil || err.Error() != "handle has the wrong shape" {
		t.Fatal(err)
	}
	if _, err := os.Stat(filepath.Join(home, ".claude", "settings.json")); !os.IsNotExist(err) {
		t.Fatal("a bad handle was written")
	}
}

func TestPostSealGrant_PostsTheRequestAndRefusesAnEmptyURL(t *testing.T) {
	if _, err := postSealGrant("", sealGrantRequest{}); err == nil || err.Error() != "capture seal grant is not configured" {
		t.Fatal(err)
	}
	var got string
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/v1/cli/sealed-grants" || r.Method != http.MethodPost {
			t.Fatalf("%s %s", r.Method, r.URL.Path)
		}
		body, _ := io.ReadAll(r.Body)
		got = string(body)
		if strings.Contains(got, "sk-") {
			t.Fatal(got)
		}
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`{"handle":"tsl_` + strings.Repeat("A", 22) + strings.Repeat("B", 32) + `"}`))
	}))
	defer server.Close()
	handle, err := postSealGrant(server.URL, sealGrantRequest{
		Credential: "reg_3f1c", Hosts: []string{"api.anthropic.com"}, Models: []string{"claude-*"}, TTLSeconds: 60,
	})
	if err != nil {
		t.Fatal(err)
	}
	if !strings.HasPrefix(handle, "tsl_") || !strings.Contains(got, `"ttl_seconds":60`) || !strings.Contains(got, `"credential":"reg_3f1c"`) {
		t.Fatalf("handle %s body %s", handle, got)
	}
}

func TestRequestSealGrant_RefusesWhenNotLoggedIn(t *testing.T) {
	t.Setenv("HOME", t.TempDir())
	previous := sealAPIURL
	sealAPIURL = "https://api.telara.dev"
	t.Cleanup(func() { sealAPIURL = previous })
	_, err := requestSealGrant(sealGrantRequest{Credential: "reg_3f1c", Hosts: []string{"api.anthropic.com"}, Models: []string{"claude-*"}, TTLSeconds: 60})
	if err == nil || !strings.Contains(err.Error(), "not logged in") {
		t.Fatal(err)
	}
}
