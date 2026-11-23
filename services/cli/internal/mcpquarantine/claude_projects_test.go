package mcpquarantine

import (
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func TestClaudeProjectsKeepDistinctRecordsAndRestore(t *testing.T) {
	home := t.TempDir()
	t.Chdir(t.TempDir())
	path := filepath.Join(home, ".claude.json")
	original := `{"projects":{"/one":{"mcpServers":{"x":{"command":"one"}}},"/two":{"mcpServers":{"x":{"command":"two"},"other":{}}}}}`
	write(t, path, original)
	actions, err := Sync(home, map[string]bool{"x": true}, time.Now())
	if err != nil || len(actions) != 2 {
		t.Fatalf("quarantine: %v %v", actions, err)
	}
	seen := map[string]bool{}
	for _, a := range actions {
		r, err := ReadRecord(a.Record)
		if err != nil || !r.Project || r.ProjectKey == "" {
			t.Fatalf("record: %+v %v", r, err)
		}
		seen[r.ProjectKey] = true
	}
	if len(seen) != 2 {
		t.Fatalf("lost project identity: %v", seen)
	}
	actions, err = Sync(home, nil, time.Now())
	if err != nil || len(actions) != 2 {
		t.Fatalf("restore: %v %v", actions, err)
	}
	var want, got any
	raw, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	if json.Unmarshal([]byte(original), &want) != nil || json.Unmarshal(raw, &got) != nil {
		t.Fatal("bad JSON")
	}
	a, _ := json.Marshal(want)
	b, _ := json.Marshal(got)
	if string(a) != string(b) {
		t.Fatalf("restore differs %s", raw)
	}
}

func TestClaudeProjectRestoreRefusesMissingParentAndConflict(t *testing.T) {
	for _, replacement := range []string{`{"projects":{}}`, `{"projects":{"/one":{"mcpServers":{"x":{"command":"new"}}}}}`} {
		t.Run(replacement, func(t *testing.T) {
			home := t.TempDir()
			t.Chdir(t.TempDir())
			path := filepath.Join(home, ".claude.json")
			write(t, path, `{"projects":{"/one":{"mcpServers":{"x":{"command":"old"}}}}}`)
			actions, err := Sync(home, map[string]bool{"x": true}, time.Now())
			if err != nil || len(actions) != 1 {
				t.Fatalf("quarantine: %v %v", actions, err)
			}
			record := actions[0].Record
			write(t, path, replacement)
			actions, err = Sync(home, nil, time.Now())
			if strings.Contains(replacement, `"command":"new"`) {
				if err != nil || len(actions) != 1 || actions[0].Kind != "conflict" {
					t.Fatalf("expected conflict: %v %v", actions, err)
				}
			} else if err == nil {
				t.Fatal("expected missing parent refusal")
			}
			raw, _ := os.ReadFile(path)
			if string(raw) != replacement {
				t.Fatalf("changed replacement: %s", raw)
			}
			if _, err := os.Stat(record); err != nil {
				t.Fatalf("record lost: %v", err)
			}
		})
	}
}
