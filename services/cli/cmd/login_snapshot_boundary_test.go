package cmd

import (
	"context"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"testing"

	"gitlab.com/telara-labs/telara-cli/services/cli/internal/agent"
	"gitlab.com/telara-labs/telara-cli/services/cli/internal/api"
	"gitlab.com/telara-labs/telara-cli/services/cli/internal/config"
)

func TestSnapshotRestoreRequiresMatchingUserAndTenant(t *testing.T) {
	home := t.TempDir()
	t.Setenv("HOME", home)
	t.Setenv("XDG_CONFIG_HOME", filepath.Join(home, "config"))
	entry := agent.SnapshotEntry{Tool: "codex", Scope: "global", ServerName: "telara", Entry: agent.MCPEntry{URL: "https://fixture.invalid/mcp"}}
	if err := agent.SaveSnapshot([]agent.SnapshotEntry{entry}, "user-1", "tenant-1"); err != nil {
		t.Fatal(err)
	}
	if restoreSnapshotAfterLogin("user-1", "tenant-2") {
		t.Fatal("different tenant snapshot was restored")
	}
	if snap, err := agent.LoadSnapshot("user-1"); err != nil || snap == nil {
		t.Fatalf("unmatched snapshot was lost: %v", err)
	}
	if _, err := os.Stat(filepath.Join(home, ".codex", "config.toml")); !os.IsNotExist(err) {
		t.Fatalf("unmatched snapshot wrote client config: %v", err)
	}
	if err := agent.SaveSnapshot([]agent.SnapshotEntry{entry}, "user-2", "tenant-1"); err != nil {
		t.Fatal(err)
	}
	dir, err := config.ConfigDir()
	if err != nil {
		t.Fatal(err)
	}
	foreign, err := os.ReadFile(filepath.Join(dir, "mcp-snapshot-user-2.enc"))
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, "mcp-snapshot-user-1.enc"), foreign, 0600); err != nil {
		t.Fatal(err)
	}
	if restoreSnapshotAfterLogin("user-1", "tenant-1") {
		t.Fatal("different user snapshot was restored")
	}
	if snap, err := agent.LoadSnapshot("user-1"); err != nil || snap == nil {
		t.Fatalf("unmatched user snapshot was lost: %v", err)
	}
}

func TestExplicitInstallReconcilesOnlySuccessfulMatchingEntries(t *testing.T) {
	home := t.TempDir()
	t.Setenv("HOME", home)
	t.Setenv("XDG_CONFIG_HOME", filepath.Join(home, "config"))
	entries := []agent.SnapshotEntry{
		{Tool: "codex", Scope: "global", ServerName: "telara"},
		{Tool: "codex", Scope: "project", ServerName: "telara", ProjectDir: "/fixture"},
		{Tool: "cursor", Scope: "global", ServerName: "telara"},
	}
	if err := agent.SaveSnapshot(entries, "user-1", "tenant-1"); err != nil {
		t.Fatal(err)
	}
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/v1/cli/auth/validate" {
			t.Errorf("unexpected path: %s", r.URL.Path)
		}
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`{"user_id":"user-1","tenant_id":"tenant-1"}`))
	}))
	defer server.Close()
	client := api.NewClient(server.URL, "fixture")
	results := []installResult{{client: "codex", status: "CONNECTED"}, {client: "cursor", status: "FAILED"}}
	if err := reconcileInstalledSnapshot(context.Background(), client, agent.ScopeGlobal, results); err != nil {
		t.Fatal(err)
	}
	snapshot, err := agent.LoadWorkspaceSnapshot("user-1", "tenant-1")
	if err != nil || snapshot == nil || len(snapshot.Entries) != 2 || snapshot.Entries[0].Scope != "project" || snapshot.Entries[1].Tool != "cursor" {
		t.Fatalf("unexpected remaining settings: %#v, %v", snapshot, err)
	}
	if err := reconcileInstalledSnapshot(context.Background(), client, agent.ScopeGlobal, []installResult{{client: "cursor", status: "CONNECTED"}}); err != nil {
		t.Fatal(err)
	}
	snapshot, err = agent.LoadWorkspaceSnapshot("user-1", "tenant-1")
	if err != nil || snapshot == nil || len(snapshot.Entries) != 1 || snapshot.Entries[0].Scope != "project" {
		t.Fatalf("project settings should remain: %#v, %v", snapshot, err)
	}
}

func TestBootstrapAfterLoginDoesNotReplaceUnresolvedSnapshot(t *testing.T) {
	home := t.TempDir()
	t.Setenv("HOME", home)
	t.Setenv("XDG_CONFIG_HOME", filepath.Join(home, "config"))
	if err := agent.SaveSnapshot([]agent.SnapshotEntry{{Tool: "codex", Scope: "global", ServerName: "telara"}}, "user-1", "tenant-1"); err != nil {
		t.Fatal(err)
	}
	requests := 0
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		requests++
		http.Error(w, "unexpected bootstrap", http.StatusInternalServerError)
	}))
	defer server.Close()
	client := api.NewClient(server.URL, "fixture")
	bootstrapAfterLogin(client, "user-1", "tenant-1")
	bootstrapAfterLogin(client, "", "tenant-1")
	if requests != 0 {
		t.Fatalf("made %d bootstrap requests despite unresolved identity or snapshot", requests)
	}
	if snap, err := agent.LoadSnapshot("user-1"); err != nil || snap == nil {
		t.Fatalf("saved selection was lost: %v", err)
	}
}

func TestSnapshotRestoreKeepsSnapshotWhenAnEntryCannotBeRestored(t *testing.T) {
	home := t.TempDir()
	t.Setenv("HOME", home)
	t.Setenv("XDG_CONFIG_HOME", filepath.Join(home, "config"))
	entries := []agent.SnapshotEntry{{Tool: "unknown-fixture-tool", Scope: "global", ServerName: "telara"}}
	if err := agent.SaveSnapshot(entries, "user-1", "tenant-1"); err != nil {
		t.Fatal(err)
	}
	if restoreSnapshotAfterLogin("user-1", "tenant-1") {
		t.Fatal("unknown tool was reported restored")
	}
	if snap, err := agent.LoadSnapshot("user-1"); err != nil || snap == nil || len(snap.Entries) != 1 {
		t.Fatalf("partial snapshot was lost: snap=%v err=%v", snap, err)
	}
}

func TestSnapshotDoesNotRestoreUnverifiedCredential(t *testing.T) {
	home := t.TempDir()
	t.Setenv("HOME", home)
	t.Setenv("XDG_CONFIG_HOME", filepath.Join(home, "config"))
	entry := agent.SnapshotEntry{Tool: "codex", Scope: "global", ServerName: "telara", Entry: agent.MCPEntry{URL: "https://fixture.invalid/mcp", Headers: map[string]string{"Authorization": "Bearer revoked-fixture"}}}
	if err := agent.SaveSnapshot([]agent.SnapshotEntry{entry}, "user-1", "tenant-1"); err != nil {
		t.Fatal(err)
	}
	if restoreSnapshotAfterLogin("user-1", "tenant-1") {
		t.Fatal("unverified credential was reported restored")
	}
	if _, err := os.Stat(filepath.Join(home, ".codex", "config.toml")); !os.IsNotExist(err) {
		t.Fatalf("unverified credential wrote client config: %v", err)
	}
	if snap, err := agent.LoadSnapshot("user-1"); err != nil || snap == nil || len(snap.Entries) != 1 {
		t.Fatalf("snapshot was not retained for recovery: snap=%v err=%v", snap, err)
	}
}
