package cmd

import (
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"gitlab.com/telara-labs/telara-cli/services/cli/internal/mcpquarantine"
)

func TestIncompleteGovernanceDoesNotReinstateMCPServer(t *testing.T) {
	home := t.TempDir()
	t.Setenv("HOME", home)
	t.Chdir(t.TempDir())
	path := filepath.Join(home, ".claude.json")
	if err := os.WriteFile(path, []byte(`{"mcpServers":{"github":{"command":"server"}}}`), 0600); err != nil {
		t.Fatal(err)
	}
	actions, err := mcpquarantine.Sync(home, map[string]bool{"github": true}, time.Now())
	if err != nil || len(actions) != 1 || actions[0].Kind != "quarantined" {
		t.Fatalf("quarantine: %v, %v", actions, err)
	}
	before, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	body := `{}`
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { _, _ = w.Write([]byte(body)) }))
	defer server.Close()
	complete := `{"blocklist":"","set":false,"managed_devices_only":false,"device_escrow_enabled":false,"credential_strips":""}`
	for _, body = range []string{`{}`, complete + ` {}`, complete + ` garbage`} {
		report := enforceMCPBlocks(server.URL, "", true)
		if report.Complete || report.Checked || len(report.Errors) == 0 || !strings.Contains(report.Errors[0], "decode response") {
			t.Fatalf("unexpected report for %q: %+v", body, report)
		}
		after, err := os.ReadFile(path)
		if err != nil {
			t.Fatal(err)
		}
		if string(before) != string(after) {
			t.Fatalf("configuration changed: %s", after)
		}
		if _, err := os.Stat(actions[0].Record); err != nil {
			t.Fatalf("quarantine record changed: %v", err)
		}
	}
}
