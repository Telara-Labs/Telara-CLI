package agent

import (
	"path/filepath"
	"testing"
)

func TestSaveLogoutSnapshotRetainsOtherLocationsAndReplacesCurrent(t *testing.T) {
	home := t.TempDir()
	t.Setenv("HOME", home)
	t.Setenv("XDG_CONFIG_HOME", filepath.Join(home, "config"))
	old := []SnapshotEntry{
		{Tool: "codex", Scope: "global", ServerName: "telara", Entry: MCPEntry{URL: "old"}},
		{Tool: "codex", Scope: "project", ServerName: "telara", ProjectDir: "/project", Entry: MCPEntry{URL: "project"}},
	}
	if err := SaveSnapshot(old, "user", "tenant"); err != nil {
		t.Fatal(err)
	}
	current := []SnapshotEntry{{Tool: "codex", Scope: "global", ServerName: "telara", Entry: MCPEntry{URL: "new"}}}
	if err := SaveLogoutSnapshot(current, "user", "tenant"); err != nil {
		t.Fatal(err)
	}
	snapshot, err := LoadWorkspaceSnapshot("user", "tenant")
	if err != nil || snapshot == nil || len(snapshot.Entries) != 2 || snapshot.Entries[0].Entry.URL != "project" || snapshot.Entries[1].Entry.URL != "new" {
		t.Fatalf("unexpected snapshot: %#v, %v", snapshot, err)
	}
}

func TestSaveLogoutSnapshotKeepsDifferentTenantsSeparate(t *testing.T) {
	home := t.TempDir()
	t.Setenv("HOME", home)
	t.Setenv("XDG_CONFIG_HOME", filepath.Join(home, "config"))
	old := []SnapshotEntry{{Tool: "codex", Scope: "global", ServerName: "telara", Entry: MCPEntry{URL: "original"}}}
	if err := SaveSnapshot(old, "user", "tenant-a"); err != nil {
		t.Fatal(err)
	}
	newEntries := []SnapshotEntry{{Tool: "cursor", Scope: "global", ServerName: "telara", Entry: MCPEntry{URL: "second"}}}
	if err := SaveLogoutSnapshot(newEntries, "user", "tenant-b"); err != nil {
		t.Fatal(err)
	}
	snapshot, err := LoadWorkspaceSnapshot("user", "tenant-a")
	if err != nil || snapshot == nil || snapshot.TenantID != "tenant-a" || snapshot.Entries[0].Entry.URL != "original" {
		t.Fatalf("original snapshot changed: %#v, %v", snapshot, err)
	}
	second, err := LoadWorkspaceSnapshot("user", "tenant-b")
	if err != nil || second == nil || second.Entries[0].Entry.URL != "second" {
		t.Fatalf("second snapshot missing: %#v, %v", second, err)
	}
	if err := DeleteWorkspaceSnapshot("user", "tenant-b"); err != nil {
		t.Fatal(err)
	}
	if snapshot, err := LoadWorkspaceSnapshot("user", "tenant-a"); err != nil || snapshot == nil {
		t.Fatalf("deleting second workspace affected first: %#v, %v", snapshot, err)
	}
	if err := SaveLogoutSnapshot(old, "", "tenant-a"); err == nil {
		t.Fatal("saved snapshot without account identity")
	}
}

func TestWorkspaceSnapshotMigratesLegacyWithoutResurrectingIt(t *testing.T) {
	home := t.TempDir()
	t.Setenv("HOME", home)
	t.Setenv("XDG_CONFIG_HOME", filepath.Join(home, "config"))
	old := []SnapshotEntry{{Tool: "codex", Scope: "global", ServerName: "telara"}}
	if err := SaveSnapshot(old, "user", "tenant"); err != nil {
		t.Fatal(err)
	}
	if snapshot, err := LoadWorkspaceSnapshot("user", "tenant"); err != nil || snapshot == nil {
		t.Fatalf("legacy snapshot inaccessible: %#v, %v", snapshot, err)
	}
	if err := SaveLogoutSnapshot([]SnapshotEntry{{Tool: "cursor", Scope: "global", ServerName: "telara"}}, "user", "tenant"); err != nil {
		t.Fatal(err)
	}
	if legacy, err := LoadSnapshot("user"); err != nil || legacy != nil {
		t.Fatalf("matching legacy copy survived migration: %#v, %v", legacy, err)
	}
	if err := DeleteWorkspaceSnapshot("user", "tenant"); err != nil {
		t.Fatal(err)
	}
	if snapshot, err := LoadWorkspaceSnapshot("user", "tenant"); err != nil || snapshot != nil {
		t.Fatalf("deleted snapshot reappeared: %#v, %v", snapshot, err)
	}
}
