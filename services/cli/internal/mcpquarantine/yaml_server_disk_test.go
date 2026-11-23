package mcpquarantine

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"gitlab.com/telara-labs/telara-cli/services/cli/internal/discovery"
)

func TestYAMLQuarantineIsVisibleToDiscoveryAndRestores(t *testing.T) {
	home := t.TempDir()
	t.Setenv("HOME", home)
	t.Setenv("XDG_CONFIG_HOME", filepath.Join(home, ".config"))
	t.Chdir(t.TempDir())
	for path, body := range map[string]string{
		filepath.Join(home, ".continue", "config.yaml"):        "mcpServers:\n  - name: alpha\n    command: server\n  - name: beta\n    command: other\n",
		filepath.Join(home, ".config", "goose", "config.yaml"): "extensions:\n  alpha:\n    cmd: server\n  beta:\n    cmd: other\n",
	} {
		write(t, path, body)
	}
	check := func(wantAlpha, wantBeta bool) {
		t.Helper()
		for _, client := range []string{"continue_dev", "goose"} {
			result := discovery.Scan(client, discovery.ScopeGlobal)
			if result.Status != discovery.ScanOK {
				t.Fatalf("%s: status=%s error=%s", client, result.Status, result.ErrorClass)
			}
			names := map[string]bool{}
			for _, server := range result.Servers {
				names[server.ServerName] = true
			}
			if names["alpha"] != wantAlpha || names["beta"] != wantBeta || len(names) != boolInt(wantAlpha)+boolInt(wantBeta) {
				t.Fatalf("%s: discovered %v, alpha wanted %t, beta wanted %t", client, names, wantAlpha, wantBeta)
			}
		}
	}
	check(true, true)
	if _, err := Sync(home, map[string]bool{"alpha": true}, time.Now()); err != nil {
		t.Fatal(err)
	}
	check(false, true)
	if _, err := Sync(home, map[string]bool{"alpha": true, "beta": true}, time.Now()); err != nil {
		t.Fatal(err)
	}
	check(false, false)
	if _, err := Sync(home, nil, time.Now()); err != nil {
		t.Fatal(err)
	}
	check(true, true)
}

func boolInt(value bool) int {
	if value {
		return 1
	}
	return 0
}

func TestSyncYAMLQuarantineAndRestore(t *testing.T) {
	home := t.TempDir()
	t.Chdir(t.TempDir())
	continuePath := filepath.Join(home, ".continue", "config.yaml")
	goosePath := filepath.Join(home, ".config", "goose", "config.yaml")
	inputs := map[string]string{
		continuePath: "mcpServers:\n  -\n    # description\n    name: alpha\n    command: server\n    env:\n      TOKEN: secret\n  - name: beta\n    command: other\n",
		goosePath:    "extensions:\n  alpha:\n    cmd: server\n  beta:\n    cmd: other\n",
	}
	for path, body := range inputs {
		write(t, path, body)
	}
	actions, err := Sync(home, map[string]bool{"alpha": true, "beta": true}, time.Now())
	if err != nil || len(actions) != 4 {
		t.Fatalf("quarantine: %v %v", actions, err)
	}
	for _, action := range actions {
		info, err := os.Stat(action.Record)
		if err != nil || info.Mode().Perm() != 0o600 {
			t.Fatalf("private record: %v %v", info, err)
		}
		rec, err := ReadRecord(action.Record)
		if err != nil || rec.YAMLIDField == "" || rec.Project {
			t.Fatalf("record: %+v %v", rec, err)
		}
	}
	records, err := LocalOnlyRecords(home)
	if err != nil || len(records) != 4 {
		t.Fatalf("local-only records: %v %v", records, err)
	}
	actions, err = Sync(home, map[string]bool{"beta": true}, time.Now())
	if err != nil || len(actions) != 2 {
		t.Fatalf("partial restore: %v %v", actions, err)
	}
	actions, err = Sync(home, nil, time.Now())
	if err != nil || len(actions) != 2 {
		t.Fatalf("final restore: %v %v", actions, err)
	}
	for path, body := range inputs {
		got, err := os.ReadFile(path)
		if err != nil || string(got) != body {
			t.Fatalf("restore %s: %q %v", path, got, err)
		}
	}
}

func TestYAMLInterruptedRemovalRecordCanBeCleanedUp(t *testing.T) {
	home := t.TempDir()
	path := filepath.Join(home, "config.yaml")
	body := "mcpServers:\n  - name: alpha\n    command: server\n"
	write(t, path, body)
	sum := sha256.Sum256([]byte(path + "\x00mcpServers\x00alpha"))
	token := hex.EncodeToString(sum[:])
	_, member, err := yamlRemoveServer([]byte(body), "mcpServers", "name", "alpha", token)
	if err != nil {
		t.Fatal(err)
	}
	rec := Record{Server: "alpha", Key: "alpha", ClientID: "continue", Path: path, ItemsKey: "mcpServers", Entry: json.RawMessage(`{}`), YAMLMember: string(member), YAMLIDField: "name", YAMLToken: token}
	recordPath, err := writeRecord(home, rec)
	if err != nil {
		t.Fatal(err)
	}
	action, err := reinstateYAML(rec, recordPath)
	if err != nil || action.Kind != "reinstated" {
		t.Fatalf("cleanup: %+v %v", action, err)
	}
	if _, err := os.Stat(recordPath); !os.IsNotExist(err) {
		t.Fatalf("record not removed: %v", err)
	}
	got, _ := os.ReadFile(path)
	if string(got) != body {
		t.Fatalf("original changed: %s", got)
	}
}

func TestYAMLRestoreConflictingEntryKeepsRecord(t *testing.T) {
	home := t.TempDir()
	t.Chdir(t.TempDir())
	path := filepath.Join(home, ".continue", "config.yaml")
	write(t, path, "mcpServers:\n  - name: alpha\n    command: original\n")
	actions, err := Sync(home, map[string]bool{"alpha": true}, time.Now())
	if err != nil || len(actions) != 1 {
		t.Fatalf("quarantine: %v %v", actions, err)
	}
	recordPath := actions[0].Record
	write(t, path, "mcpServers:\n  - name: alpha\n    command: changed\n")
	actions, err = Sync(home, nil, time.Now())
	if err != nil || len(actions) != 1 || actions[0].Kind != "conflict" {
		t.Fatalf("restore: %v %v", actions, err)
	}
	if _, err := os.Stat(recordPath); err != nil {
		t.Fatalf("saved record missing: %v", err)
	}
	got, _ := os.ReadFile(path)
	if !strings.Contains(string(got), "command: changed") {
		t.Fatalf("manual change lost: %s", got)
	}
}

func TestYAMLRestoreRejectsInconsistentRecordIdentityBeforeBlockCheck(t *testing.T) {
	home := t.TempDir()
	t.Chdir(t.TempDir())
	path := filepath.Join(home, ".continue", "config.yaml")
	write(t, path, "mcpServers:\n  - name: alpha\n")
	actions, err := Sync(home, map[string]bool{"alpha": true}, time.Now())
	if err != nil || len(actions) != 1 {
		t.Fatalf("quarantine: %v %v", actions, err)
	}
	recordPath := actions[0].Record
	rec, err := ReadRecord(recordPath)
	if err != nil {
		t.Fatal(err)
	}
	rec.Server = "other"
	data, err := json.Marshal(rec)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(recordPath, data, 0600); err != nil {
		t.Fatal(err)
	}
	actions, err = Sync(home, map[string]bool{"alpha": true}, time.Now())
	if err == nil || len(actions) != 0 {
		t.Fatalf("inconsistent record was accepted: %v %v", actions, err)
	}
	contents, err := os.ReadFile(path)
	if err != nil || strings.Contains(string(contents), "name: alpha") {
		t.Fatalf("blocked entry was restored: %s %v", contents, err)
	}
}

func TestSyncYAMLRejectsInvalidFileWithoutChangingIt(t *testing.T) {
	home := t.TempDir()
	t.Chdir(t.TempDir())
	path := filepath.Join(home, ".continue", "config.yaml")
	body := "mcpServers:\n  - name: a\n  - name: A\n"
	write(t, path, body)
	_, err := Sync(home, map[string]bool{"a": true}, time.Now())
	if err == nil || !strings.Contains(err.Error(), path) {
		t.Fatalf("missing error: %v", err)
	}
	got, _ := os.ReadFile(path)
	if string(got) != body {
		t.Fatalf("invalid input changed: %s", got)
	}
}
