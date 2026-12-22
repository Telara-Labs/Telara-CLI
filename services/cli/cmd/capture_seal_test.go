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
	"gitlab.com/telara-labs/telara-cli/services/cli/internal/auth"
	"gitlab.com/telara-labs/telara-cli/services/cli/internal/config"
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
	old := prefs
	prefs = nil
	t.Cleanup(func() { prefs = old })
	_, err := requestSealGrant(sealGrantRequest{Credential: "reg_3f1c", Hosts: []string{"api.anthropic.com"}, Models: []string{"claude-*"}, TTLSeconds: 60})
	if err == nil || !strings.Contains(err.Error(), "not logged in") {
		t.Fatal(err)
	}
}

func TestSealUsesConfiguredAPIURL(t *testing.T) {
	t.Setenv("HOME", t.TempDir())
	handle := "tsl_" + strings.Repeat("A", 54)
	called := false
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		called = true
		if r.Method != http.MethodPost || r.URL.Path != "/v1/cli/sealed-grants" {
			t.Errorf("unexpected request %s %s", r.Method, r.URL.Path)
		}
		if r.Header.Get("Authorization") == "" || r.Header.Get("DPoP") == "" {
			t.Error("missing authentication or proof")
		}
		w.Header().Set("Content-Type", "application/json")
		_, _ = io.WriteString(w, `{"handle":"`+handle+`"}`)
	}))
	defer server.Close()
	old := prefs
	prefs = &config.Prefs{APIURL: server.URL}
	t.Cleanup(func() { prefs = old })
	if err := auth.SaveToken(server.URL, "test-token"); err != nil {
		t.Fatal(err)
	}
	if err := config.Save(prefs); err != nil {
		t.Fatal(err)
	}
	t.Setenv("TELARA_API_URL", "")
	oldCredential, oldClient, oldCheck, oldURL := sealCredential, sealClient, disableBackgroundVersionCheck, rootAPIURL
	disableBackgroundVersionCheck = true
	rootAPIURL = ""
	t.Cleanup(func() {
		sealCredential, sealClient, disableBackgroundVersionCheck, rootAPIURL = oldCredential, oldClient, oldCheck, oldURL
		rootCmd.SetArgs(nil)
	})
	rootCmd.SetArgs([]string{"capture", "seal", "--credential", "reg_test", "--client", "claude-code"})
	if err := rootCmd.Execute(); err != nil {
		t.Fatal(err)
	}
	if !called {
		t.Fatal("configured API did not receive the grant request")
	}
	settings, err := os.ReadFile(filepath.Join(os.Getenv("HOME"), ".claude", "settings.json"))
	if err != nil || !strings.Contains(string(settings), handle) {
		t.Fatalf("handle not saved in client settings: %v", err)
	}
}

func TestCaptureSealList_RefusesAResponseWithoutGrants(t *testing.T) {
	old := sealGrantPost
	t.Cleanup(func() { sealGrantPost = old })
	sealGrantPost = func(string, any, any) error { return nil }
	var out strings.Builder
	if err := listSealGrants(&out); err == nil || out.Len() != 0 {
		t.Fatalf("err %v out %q", err, out.String())
	}
}

func TestCaptureSealRevoke_RefusesAnEmptyIDWithoutARequest(t *testing.T) {
	old := sealGrantPost
	t.Cleanup(func() { sealGrantPost = old })
	sealGrantPost = func(string, any, any) error {
		t.Fatal("an empty id must not send a request")
		return nil
	}
	var out strings.Builder
	if err := revokeSealGrant(&out, "  "); err == nil {
		t.Fatal("expected a refusal")
	}
}
