package mcpquarantine

import (
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"gitlab.com/telara-labs/telara-cli/services/cli/internal/discovery"
)

func TestTOMLQuarantineDiscoveryAndRestore(t *testing.T) {
	home := t.TempDir()
	t.Setenv("HOME", home)
	t.Chdir(t.TempDir())
	path := filepath.Join(home, ".codex", "config.toml")
	body := "title='kept'\n[mcp_servers.alpha]\ncommand='a'\n[mcp_servers.alpha.env]\nTOKEN='secret'\n[mcp_servers.beta]\ncommand='b'\n"
	write(t, path, body)
	check := func(count int) {
		t.Helper()
		result := discovery.Scan(discovery.ClientCodex, discovery.ScopeGlobal)
		if result.Status != discovery.ScanOK || len(result.Servers) != count {
			t.Fatalf("discovery=%+v, want %d servers", result, count)
		}
	}
	check(2)
	actions, err := Sync(home, map[string]bool{"alpha": true, "beta": true}, time.Now())
	if err != nil || len(actions) != 2 {
		t.Fatalf("quarantine=%v error=%v", actions, err)
	}
	for _, action := range actions {
		info, err := os.Stat(action.Record)
		if err != nil || info.Mode().Perm() != 0600 {
			t.Fatalf("record mode=%v err=%v", info, err)
		}
	}
	local, err := LocalOnlyRecords(home)
	if err != nil || len(local) != 2 {
		t.Fatalf("local only=%v error=%v", local, err)
	}
	check(0)
	actions, err = Sync(home, nil, time.Now())
	if err != nil || len(actions) != 2 {
		t.Fatalf("restore=%v error=%v", actions, err)
	}
	check(2)
	got, err := os.ReadFile(path)
	if err != nil || string(got) != body {
		t.Fatalf("restored=%q error=%v", got, err)
	}
}

func TestProjectTOMLQuarantineRestoresOriginalProject(t *testing.T) {
	home := t.TempDir()
	t.Setenv("HOME", home)
	project := t.TempDir()
	t.Chdir(project)
	globalPath := filepath.Join(home, ".codex", "config.toml")
	projectPath := filepath.Join(project, ".codex", "config.toml")
	global := "[mcp_servers.alpha]\ncommand='global'\n"
	projectBody := "[mcp_servers.alpha]\ncommand='project'\n"
	write(t, globalPath, global)
	write(t, projectPath, projectBody)
	before := discovery.Scan(discovery.ClientCodex, discovery.ScopeProject)
	if before.Status != discovery.ScanOK || len(before.Servers) != 1 {
		t.Fatalf("project discovery=%+v", before)
	}
	actions, err := Sync(home, map[string]bool{"alpha": true}, time.Now())
	if err != nil || len(actions) != 2 {
		t.Fatalf("quarantine=%v err=%v", actions, err)
	}
	for _, action := range actions {
		rec, err := ReadRecord(action.Record)
		if err != nil || rec.Project != (action.Path == projectPath) {
			t.Fatalf("scope record=%+v err=%v", rec, err)
		}
	}
	after := discovery.Scan(discovery.ClientCodex, discovery.ScopeProject)
	if after.Status != discovery.ScanOK || len(after.Servers) != 0 {
		t.Fatalf("post-quarantine discovery=%+v", after)
	}
	t.Chdir(t.TempDir())
	actions, err = Sync(home, nil, time.Now())
	if err != nil || len(actions) != 2 {
		t.Fatalf("restore=%v err=%v", actions, err)
	}
	for path, want := range map[string]string{globalPath: global, projectPath: projectBody} {
		got, err := os.ReadFile(path)
		if err != nil || string(got) != want {
			t.Fatalf("%s restored=%q err=%v", path, got, err)
		}
	}
}

func TestTOMLInterruptedWriteRecovery(t *testing.T) {
	for _, scenario := range []string{"retry blocked removal", "cancel before removal", "cleanup after restore"} {
		t.Run(scenario, func(t *testing.T) {
			home := t.TempDir()
			t.Chdir(t.TempDir())
			path := filepath.Join(home, ".codex", "config.toml")
			body := "[mcp_servers.alpha]\ncommand='original'\n"
			write(t, path, body)
			token := yamlRecordToken(path, "mcp_servers", "alpha")
			removed, member, err := tomlRemoveServer([]byte(body), "mcp_servers", "alpha", token)
			if err != nil {
				t.Fatal(err)
			}
			rec := Record{Server: "alpha", Key: "alpha", ClientID: discovery.ClientCodex, Path: path, ItemsKey: "mcp_servers", Entry: json.RawMessage(`{}`), TOMLMember: string(member), TOMLToken: token}
			record, err := writeRecord(home, rec)
			if err != nil {
				t.Fatal(err)
			}
			if scenario == "cleanup after restore" {
				if err := os.WriteFile(path, removed, 0600); err != nil {
					t.Fatal(err)
				}
				restored, err := tomlRestoreServer(removed, "mcp_servers", "alpha", token, member)
				if err != nil {
					t.Fatal(err)
				}
				if err := os.WriteFile(path, restored, 0600); err != nil {
					t.Fatal(err)
				}
			}
			blocked := map[string]bool{}
			if scenario == "retry blocked removal" {
				blocked["alpha"] = true
			}
			actions, err := Sync(home, blocked, time.Now())
			if err != nil || len(actions) != 1 {
				t.Fatalf("actions=%v err=%v", actions, err)
			}
			got, err := os.ReadFile(path)
			if err != nil {
				t.Fatal(err)
			}
			if scenario == "retry blocked removal" {
				if actions[0].Kind != "quarantined" || string(got) != string(removed) {
					t.Fatalf("blocked retry %v %q", actions, got)
				}
				if _, err := os.Stat(record); err != nil {
					t.Fatalf("record missing: %v", err)
				}
			} else {
				if actions[0].Kind != "reinstated" || string(got) != body {
					t.Fatalf("restore retry %v %q", actions, got)
				}
				if _, err := os.Stat(record); !os.IsNotExist(err) {
					t.Fatalf("record not removed: %v", err)
				}
			}
		})
	}
}

func TestTOMLUnsupportedLayoutRefusesWithoutMutation(t *testing.T) {
	home := t.TempDir()
	t.Chdir(t.TempDir())
	path := filepath.Join(home, ".codex", "config.toml")
	body := "mcp_servers = { alpha = { command = 'a' } }\n"
	write(t, path, body)
	_, err := Sync(home, map[string]bool{"alpha": true}, time.Now())
	if err == nil || !strings.Contains(err.Error(), path) {
		t.Fatalf("error=%v", err)
	}
	got, _ := os.ReadFile(path)
	if string(got) != body {
		t.Fatalf("file changed: %q", got)
	}
}

func TestTOMLRestoreConflictKeepsPrivateRecord(t *testing.T) {
	home := t.TempDir()
	t.Chdir(t.TempDir())
	path := filepath.Join(home, ".codex", "config.toml")
	write(t, path, "[mcp_servers.alpha]\ncommand='original'\n")
	actions, err := Sync(home, map[string]bool{"alpha": true}, time.Now())
	if err != nil || len(actions) != 1 {
		t.Fatalf("quarantine=%v error=%v", actions, err)
	}
	record := actions[0].Record
	write(t, path, "[mcp_servers.alpha]\ncommand='changed'\n")
	actions, err = Sync(home, nil, time.Now())
	if err != nil || len(actions) != 1 || actions[0].Kind != "conflict" {
		t.Fatalf("restore=%v error=%v", actions, err)
	}
	if _, err := os.Stat(record); err != nil {
		t.Fatalf("record missing: %v", err)
	}
	got, _ := os.ReadFile(path)
	if !strings.Contains(string(got), "changed") {
		t.Fatalf("manual change lost: %q", got)
	}
}

func TestTOMLCorruptRecordCannotBypassActiveBlock(t *testing.T) {
	home := t.TempDir()
	t.Chdir(t.TempDir())
	path := filepath.Join(home, ".codex", "config.toml")
	write(t, path, "[mcp_servers.alpha]\ncommand='original'\n")
	actions, err := Sync(home, map[string]bool{"alpha": true}, time.Now())
	if err != nil || len(actions) != 1 {
		t.Fatalf("quarantine=%v err=%v", actions, err)
	}
	recordPath := actions[0].Record
	rec, err := ReadRecord(recordPath)
	if err != nil {
		t.Fatal(err)
	}
	rec.Server = "other"
	raw, err := json.Marshal(rec)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(recordPath, raw, 0600); err != nil {
		t.Fatal(err)
	}
	actions, err = Sync(home, map[string]bool{"alpha": true}, time.Now())
	if err == nil || len(actions) != 0 {
		t.Fatalf("corrupt record accepted: %v %v", actions, err)
	}
	got, _ := os.ReadFile(path)
	if strings.Contains(string(got), "[mcp_servers.alpha]") {
		t.Fatalf("blocked server restored: %q", got)
	}
}
