package mcpquarantine

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"gitlab.com/telara-labs/telara-cli/services/cli/internal/discovery"
)

func TestJSONCQuarantinePreservesCommentsAndRestores(t *testing.T) {
	cases := []string{
		`"target": /*inside*/ {"command":"server", "url":"https://example/x//y",}, /*after*/ "other":{"command":"keep"}`,
		`"other":{"command":"keep"}, /*before*/ "target": /*inside*/ {"command":"server", "url":"https://example/x//y",}`,
		`"target": /*inside*/ {"command":"server", "url":"https://example/x//y",},`,
		`"one":{}, "target": /*inside*/ {"command":"server", "url":"https://example/x//y",}, /*after*/ "other":{}`,
	}
	for _, members := range cases {
		t.Run(members, func(t *testing.T) {
			home := t.TempDir()
			t.Chdir(t.TempDir())
			path := filepath.Join(home, ".config", "amp", "settings.jsonc")
			original := "//top\n{\"unrelated\":true, \"amp.mcpServers\": {" + members + "}}"
			write(t, path, original)
			actions, err := Sync(home, map[string]bool{"target": true}, time.Now())
			if err != nil || len(actions) != 1 {
				t.Fatalf("take down: %v %v", actions, err)
			}
			body, err := os.ReadFile(path)
			if err != nil {
				t.Fatal(err)
			}
			if strings.Contains(string(body), `"target"`) || !strings.Contains(string(body), "//top") || !strings.Contains(string(body), `"unrelated":true`) {
				t.Fatalf("after removal: %s", body)
			}
			if strings.Contains(members, "/*after*/") && !strings.Contains(string(body), "/*after*/") {
				t.Fatalf("lost unrelated comment: %s", body)
			}
			actions, err = Sync(home, nil, time.Now())
			if err != nil || len(actions) != 1 || actions[0].Kind != "reinstated" {
				t.Fatalf("restore: %v %v", actions, err)
			}
			body, err = os.ReadFile(path)
			if err != nil || !strings.Contains(string(body), "/*inside*/") || !strings.Contains(string(body), `https://example/x//y`) {
				t.Fatalf("after restore: %s %v", body, err)
			}
			if _, _, err = discovery.CleanJSONC(body); err != nil {
				t.Fatal(err)
			}
		})
	}
}

func TestJSONCRejectsMalformedAndDuplicateMembers(t *testing.T) {
	for _, body := range []string{
		`{"amp.mcpServers":{"target":{},"target":{}}}`,
		`{"amp.mcpServers":{"target":{"env":{"TOKEN":"one","TOKEN":"two"}}}}`,
		`{"unrelated":[{"x":1,"x":2}],"amp.mcpServers":{"target":{}}}`,
		`{"amp.mcpServers":{"target":{}}} /*`,
		`{"amp.mcpServers":{"target":{}}} {}`,
		`{"unrelated":` + strings.Repeat("[", 513) + `0` + strings.Repeat("]", 513) + `,"amp.mcpServers":{"target":{}}}`,
	} {
		home := t.TempDir()
		t.Chdir(t.TempDir())
		path := filepath.Join(home, ".config", "amp", "settings.jsonc")
		write(t, path, body)
		_, err := Sync(home, map[string]bool{"target": true}, time.Now())
		if err == nil {
			t.Fatalf("accepted %s", body)
		}
		got, err := os.ReadFile(path)
		if err != nil || string(got) != body {
			t.Fatalf("modified invalid file: %s %v", got, err)
		}
	}
}

func TestJSONCRestoreDoesNotOverwriteUserEntry(t *testing.T) {
	home := t.TempDir()
	t.Chdir(t.TempDir())
	path := filepath.Join(home, ".config", "amp", "settings.jsonc")
	write(t, path, `{"amp.mcpServers":{"target":/*saved*/{"command":"old"}}}`)
	actions, err := Sync(home, map[string]bool{"target": true}, time.Now())
	if err != nil || len(actions) != 1 {
		t.Fatalf("quarantine: %v %v", actions, err)
	}
	record := actions[0].Record
	replacement := `{"amp.mcpServers":{"target":{"command":"new"}}}`
	write(t, path, replacement)
	actions, err = Sync(home, nil, time.Now())
	if err != nil || len(actions) != 1 || actions[0].Kind != "conflict" {
		t.Fatalf("restore: %v %v", actions, err)
	}
	got, err := os.ReadFile(path)
	if err != nil || string(got) != replacement {
		t.Fatalf("file changed: %s %v", got, err)
	}
	if _, err = os.Stat(record); err != nil {
		t.Fatalf("record lost: %v", err)
	}
}

func TestJSONCQuarantinesMultipleMembers(t *testing.T) {
	home := t.TempDir()
	t.Chdir(t.TempDir())
	path := filepath.Join(home, ".config", "amp", "settings.jsonc")
	write(t, path, `{"amp.mcpServers":{"first":{}, /*middle*/ "second":{}, "third":{},}}`)
	actions, err := Sync(home, map[string]bool{"first": true, "third": true}, time.Now())
	if err != nil || len(actions) != 2 {
		t.Fatalf("quarantine: %v %v", actions, err)
	}
	actions, err = Sync(home, nil, time.Now())
	if err != nil || len(actions) != 2 {
		t.Fatalf("restore: %v %v", actions, err)
	}
	got, err := os.ReadFile(path)
	if err != nil || !strings.Contains(string(got), "/*middle*/") || !strings.Contains(string(got), `"first"`) || !strings.Contains(string(got), `"third"`) {
		t.Fatalf("restored: %s %v", got, err)
	}
}

func TestJSONNestedDuplicateIsRefusedBeforeQuarantine(t *testing.T) {
	home := t.TempDir()
	t.Chdir(t.TempDir())
	path := filepath.Join(home, ".claude.json")
	body := `{"mcpServers":{"target":{"env":{"API_KEY":"one","API_KEY":"two"}}}}`
	write(t, path, body)
	_, err := Sync(home, map[string]bool{"target": true}, time.Now())
	if err == nil || !strings.Contains(err.Error(), "duplicate object key") {
		t.Fatalf("want nested duplicate refusal: %v", err)
	}
	got, err := os.ReadFile(path)
	if err != nil || string(got) != body {
		t.Fatalf("file changed: %s %v", got, err)
	}
	if _, err = os.Stat(Root(home)); !os.IsNotExist(err) {
		t.Fatalf("quarantine record unexpectedly exists: %v", err)
	}
}

func TestProjectJSONCRestoreAfterChangingDirectory(t *testing.T) {
	home := t.TempDir()
	project := t.TempDir()
	t.Chdir(project)
	path := filepath.Join(project, ".amp", "settings.jsonc")
	write(t, path, "// project\n{\"amp.mcpServers\":{\"target\":/*save*/{\"command\":\"server\"}}}")
	actions, err := Sync(home, map[string]bool{"target": true}, time.Now())
	if err != nil || len(actions) != 1 {
		t.Fatalf("quarantine: %v %v", actions, err)
	}
	record, err := ReadRecord(actions[0].Record)
	if err != nil || !record.Project || record.Path != path {
		t.Fatalf("record: %+v %v", record, err)
	}
	t.Chdir(t.TempDir())
	actions, err = Sync(home, nil, time.Now())
	if err != nil || len(actions) != 1 || actions[0].Path != path {
		t.Fatalf("restore: %v %v", actions, err)
	}
	got, err := os.ReadFile(path)
	if err != nil || !strings.Contains(string(got), "// project") || !strings.Contains(string(got), "/*save*/") {
		t.Fatalf("restored: %s %v", got, err)
	}
}
