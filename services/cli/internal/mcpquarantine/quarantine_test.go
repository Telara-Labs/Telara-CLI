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

const claudeJSON = `{
  "numStartups": 12,
  "mcpServers": {
    "github": {"command": "npx", "args": ["-y", "@modelcontextprotocol/server-github"], "env": {"GITHUB_TOKEN": "ghp_secret"}},
    "Linear": {"type": "http", "url": "https://mcp.linear.app/mcp"},
    "notes": {"command": "notes-mcp"}
  },
  "projects": {"/tmp/x": {"mcpServers": {"github": {"command": "local"}}}}
}`

func TestSyncProcessesTOMLJSONAndYAML(t *testing.T) {
	home := t.TempDir()
	tomlPath := filepath.Join(home, ".codex", "config.toml")
	yamlPath := filepath.Join(home, ".continue", "config.yaml")
	jsonPath := filepath.Join(home, ".claude.json")
	tomlBody := "[mcp_servers.github]\ncommand = 'server'\n"
	yamlBody := "mcpServers:\n  - name: github\n    command: server\n"
	write(t, tomlPath, tomlBody)
	write(t, yamlPath, yamlBody)
	write(t, jsonPath, claudeJSON)
	actions, err := Sync(home, map[string]bool{"github": true}, time.Now())
	if err != nil {
		t.Fatalf("quarantine: %v", err)
	}
	if len(actions) != 4 {
		t.Fatalf("all four entries should be quarantined, actions=%v", actions)
	}
	got, readErr := os.ReadFile(tomlPath)
	if readErr != nil || strings.Contains(string(got), "[mcp_servers.github]") {
		t.Fatalf("TOML server remains configured: %s %v", got, readErr)
	}
	yamlData, readErr := os.ReadFile(yamlPath)
	if readErr != nil || strings.Contains(string(yamlData), "name: github") {
		t.Fatalf("YAML entry still configured: %s %v", yamlData, readErr)
	}
}

func TestSyncQuarantinesGlobalAndProjectFilesSeparately(t *testing.T) {
	home := t.TempDir()
	project := t.TempDir()
	t.Chdir(project)
	globalPath := filepath.Join(home, ".config", "amp", "settings.jsonc")
	projectPath := filepath.Join(project, ".cursor", "mcp.json")
	write(t, globalPath, "// comment\n{\"amp.mcpServers\":{\"github\":{\"command\":\"server\"}}}")
	write(t, projectPath, `{"mcpServers":{"github":{"command":"server"}}}`)
	actions, err := Sync(home, map[string]bool{"github": true}, time.Now())
	if err != nil || len(actions) != 2 {
		t.Fatalf("expected global and project quarantine: actions=%v err=%v", actions, err)
	}
	for _, action := range actions {
		rec, err := ReadRecord(action.Record)
		if err != nil || rec.Project != (action.Path == projectPath) {
			t.Fatalf("wrong scope: %+v, %v", rec, err)
		}
	}
	otherProject := t.TempDir()
	t.Chdir(otherProject)
	actions, err = Sync(home, nil, time.Now())
	if err != nil || len(actions) != 2 {
		t.Fatalf("restore original paths: %v %v", actions, err)
	}
	for _, path := range []string{globalPath, projectPath} {
		data, err := os.ReadFile(path)
		if err != nil || !strings.Contains(string(data), `"github"`) {
			t.Fatalf("restore %s: %s %v", path, data, err)
		}
	}
}

func TestAmpLiteralDottedKeyQuarantineAndRestore(t *testing.T) {
	home := t.TempDir()
	path := filepath.Join(home, ".config", "amp", "settings.json")
	write(t, path, `{"amp.notifications.enabled":true,"amp.mcpServers":{"github":{"command":"server","env":{"TOKEN":"secret"}},"other":{"command":"other"}}}`)
	acts, err := Sync(home, map[string]bool{"github": true}, time.Now())
	if err != nil || len(acts) != 1 || acts[0].Kind != "quarantined" {
		t.Fatalf("quarantine actions=%v err=%v", acts, err)
	}
	read := func() map[string]json.RawMessage {
		t.Helper()
		b, readErr := os.ReadFile(path)
		if readErr != nil {
			t.Fatal(readErr)
		}
		var doc map[string]json.RawMessage
		if err := json.Unmarshal(b, &doc); err != nil {
			t.Fatal(err)
		}
		return doc
	}
	doc := read()
	var items map[string]json.RawMessage
	if err := json.Unmarshal(doc["amp.mcpServers"], &items); err != nil {
		t.Fatal(err)
	}
	if _, ok := items["github"]; ok || len(items) != 1 || string(doc["amp.notifications.enabled"]) != "true" {
		t.Fatalf("unexpected quarantined document: %s", doc["amp.mcpServers"])
	}
	acts, err = Sync(home, nil, time.Now())
	if err != nil || len(acts) != 1 || acts[0].Kind != "reinstated" {
		t.Fatalf("restore actions=%v err=%v", acts, err)
	}
	doc = read()
	if err := json.Unmarshal(doc["amp.mcpServers"], &items); err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(items["github"]), "secret") || len(items) != 2 || string(doc["amp.notifications.enabled"]) != "true" {
		t.Fatalf("unexpected restored document: %s", doc["amp.mcpServers"])
	}
}

func TestAmpStrictJSONCQuarantineAndRestore(t *testing.T) {
	home := t.TempDir()
	path := filepath.Join(home, ".config", "amp", "settings.jsonc")
	write(t, path, `{"amp.mcpServers":{"github":{"command":"server"}},"other":true}`)
	acts, err := Sync(home, map[string]bool{"github": true}, time.Now())
	if err != nil || len(acts) != 1 || acts[0].Kind != "quarantined" {
		t.Fatalf("quarantine=%v err=%v", acts, err)
	}
	acts, err = Sync(home, nil, time.Now())
	if err != nil || len(acts) != 1 || acts[0].Kind != "reinstated" {
		t.Fatalf("restore=%v err=%v", acts, err)
	}
	b, err := os.ReadFile(path)
	var doc map[string]json.RawMessage
	parseErr := json.Unmarshal(b, &doc)
	if err != nil || parseErr != nil || !strings.Contains(string(doc["amp.mcpServers"]), `"github"`) || string(doc["other"]) != "true" {
		t.Fatalf("restored=%s err=%v", b, err)
	}
}

func TestCommentedJSONCQuarantineAndRestore(t *testing.T) {
	home := t.TempDir()
	path := filepath.Join(home, ".config", "amp", "settings.jsonc")
	original := "// comment\n{\"amp.mcpServers\":{\"github\":{\"command\":\"server\"}}}"
	write(t, path, original)
	actions, err := Sync(home, map[string]bool{"github": true}, time.Now())
	if err != nil || len(actions) != 1 || actions[0].Kind != "quarantined" {
		t.Fatalf("quarantine actions=%v err=%v", actions, err)
	}
	got, err := os.ReadFile(path)
	if err != nil || !strings.Contains(string(got), "// comment") || strings.Contains(string(got), `"github"`) {
		t.Fatalf("quarantine output=%s err=%v", got, err)
	}
	actions, err = Sync(home, nil, time.Now())
	if err != nil || len(actions) != 1 || actions[0].Kind != "reinstated" {
		t.Fatalf("restore actions=%v err=%v", actions, err)
	}
	got, err = os.ReadFile(path)
	if err != nil || !strings.Contains(string(got), "// comment") || !strings.Contains(string(got), `"github"`) {
		t.Fatalf("restore output=%s err=%v", got, err)
	}
}

func write(t *testing.T, path, body string) {
	t.Helper()
	if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(path, []byte(body), 0o644); err != nil {
		t.Fatal(err)
	}
}

func servers(t *testing.T, path string) map[string]json.RawMessage {
	t.Helper()
	var doc struct {
		MCPServers map[string]json.RawMessage `json:"mcpServers"`
	}
	data, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	if err := json.Unmarshal(data, &doc); err != nil {
		t.Fatalf("file is no longer valid JSON: %v\n%s", err, data)
	}
	return doc.MCPServers
}

func TestQuarantineRoundTripNamesUnsafeForFilenames(t *testing.T) {
	for _, name := range []string{"../../outside", `..\..\outside`, "name\x00other"} {
		t.Run(name, func(t *testing.T) {
			home := t.TempDir()
			path := filepath.Join(home, ".claude.json")
			body, err := json.Marshal(map[string]any{"mcpServers": map[string]any{name: map[string]string{"command": "example"}}})
			if err != nil {
				t.Fatal(err)
			}
			write(t, path, string(body))
			actions, err := Sync(home, map[string]bool{name: true}, time.Now())
			if err != nil || len(actions) != 1 || actions[0].Kind != "quarantined" {
				t.Fatalf("expected quarantine, got actions=%+v err=%v", actions, err)
			}
			if filepath.Dir(actions[0].Record) != Root(home) {
				t.Fatalf("record outside quarantine directory: %q", actions[0].Record)
			}
			if _, ok := servers(t, path)[name]; ok {
				t.Fatal("blocked server entry remains configured")
			}
			actions, err = Sync(home, nil, time.Now())
			if err != nil || len(actions) != 1 || actions[0].Kind != "reinstated" {
				t.Fatalf("expected reinstatement, got actions=%+v err=%v", actions, err)
			}
			if _, ok := servers(t, path)[name]; !ok {
				t.Fatal("server entry was not restored")
			}
		})
	}
}

func TestQuarantineReportsOnlyEntriesActuallyRemovedOnRecordConflict(t *testing.T) {
	home := t.TempDir()
	path := filepath.Join(home, ".claude.json")
	write(t, path, `{"mcpServers":{"first":{"command":"first"},"second":{"command":"second"}}}`)
	_, err := writeRecord(home, Record{Server: "second", Key: "second", ClientID: "claude-code", Path: path, ItemsKey: "mcpServers", Entry: json.RawMessage(`{"command":"old"}`)})
	if err != nil {
		t.Fatal(err)
	}
	actions, err := Sync(home, map[string]bool{"first": true, "second": true}, time.Now())
	if err == nil || !strings.Contains(err.Error(), "already exists") {
		t.Fatalf("expected record conflict, got actions=%+v err=%v", actions, err)
	}
	if len(actions) != 1 || actions[0].Server != "first" || actions[0].Kind != "quarantined" {
		t.Fatalf("unexpected actions: %+v", actions)
	}
	got := servers(t, path)
	if _, ok := got["first"]; ok {
		t.Fatal("reported entry remains configured")
	}
	if _, ok := got["second"]; !ok {
		t.Fatal("conflicting entry was removed")
	}
}

func TestQuarantineResumesAfterRecordWrittenBeforeClientUpdate(t *testing.T) {
	home := t.TempDir()
	path := filepath.Join(home, ".claude.json")
	write(t, path, `{"mcpServers":{"github":{"command":"original"}}}`)
	_, err := writeRecord(home, Record{Server: "github", Key: "github", ClientID: "claude-code", Path: path, ItemsKey: "mcpServers", Entry: json.RawMessage(`{"command":"original"}`)})
	if err != nil {
		t.Fatal(err)
	}
	actions, err := Sync(home, map[string]bool{"github": true}, time.Now())
	if err != nil || len(actions) != 1 || actions[0].Kind != "quarantined" {
		t.Fatalf("expected resumed quarantine, got actions=%+v err=%v", actions, err)
	}
	if _, ok := servers(t, path)["github"]; ok {
		t.Fatal("blocked entry remains configured")
	}
	actions, err = Sync(home, nil, time.Now())
	if err != nil || len(actions) != 1 || actions[0].Kind != "reinstated" {
		t.Fatalf("expected reinstatement, got actions=%+v err=%v", actions, err)
	}
	var restored map[string]string
	if err := json.Unmarshal(servers(t, path)["github"], &restored); err != nil || restored["command"] != "original" {
		t.Fatal("original entry was not restored")
	}
}

func TestRecordCreationDoesNotOverwriteConcurrentWriter(t *testing.T) {
	path := filepath.Join(t.TempDir(), "record.json")
	start := make(chan struct{})
	results := make(chan error, 2)
	for _, body := range []string{"first", "second"} {
		go func(body string) {
			<-start
			results <- writeRecordExclusive(path, []byte(body))
		}(body)
	}
	close(start)
	a, b := <-results, <-results
	if (a == nil) == (b == nil) {
		t.Fatalf("want one successful writer and one refusal, got %v and %v", a, b)
	}
	data, err := os.ReadFile(path)
	if err != nil || (string(data) != "first" && string(data) != "second") {
		t.Fatalf("unexpected record %q: %v", data, err)
	}
}

func TestQuarantineAndReinstateRoundTrip(t *testing.T) {
	home := t.TempDir()
	claude := filepath.Join(home, ".claude.json")
	cursor := filepath.Join(home, ".cursor", "mcp.json")
	write(t, claude, claudeJSON)
	write(t, cursor, `{"mcpServers": {"linear": {"url": "https://mcp.linear.app/sse"}}}`)
	original, _ := os.ReadFile(claude)
	now := time.Date(2026, 11, 20, 9, 0, 0, 0, time.UTC)

	actions, err := Sync(home, map[string]bool{"github": true, "linear": true}, now)
	if err != nil {
		t.Fatal(err)
	}
	if len(actions) != 4 {
		t.Fatalf("want 4 quarantined including nested project, got %+v", actions)
	}
	got := servers(t, claude)
	if _, ok := got["github"]; ok {
		t.Fatal("github still configured")
	}
	if _, ok := got["Linear"]; ok {
		t.Fatal("Linear (case-insensitive match) still configured")
	}
	if _, ok := got["notes"]; !ok {
		t.Fatal("an unblocked server was removed")
	}
	if !strings.Contains(mustRead(t, claude), `"numStartups": 12`) || strings.Contains(mustRead(t, claude), `"command": "local"`) {
		t.Fatal("unrelated content changed or the project-level entry remained")
	}
	if len(servers(t, cursor)) != 0 {
		t.Fatal("cursor linear still configured")
	}
	recs, _ := os.ReadDir(Root(home))
	if len(recs) != 4 {
		t.Fatalf("want 4 records, got %d", len(recs))
	}
	for _, r := range recs {
		st, _ := os.Stat(filepath.Join(Root(home), r.Name()))
		if st.Mode().Perm() != 0o600 {
			t.Fatalf("record %s mode %v, want 0600 (it holds credentials)", r.Name(), st.Mode().Perm())
		}
	}
	if st, _ := os.Stat(claude); st.Mode().Perm() != 0o644 {
		t.Fatalf("client file mode changed to %v", st.Mode().Perm())
	}

	// Still blocked: a second run changes nothing.
	again, err := Sync(home, map[string]bool{"github": true, "linear": true}, now)
	if err != nil || len(again) != 0 {
		t.Fatalf("second run: %+v %v", again, err)
	}

	// Lift linear only.
	lifted, err := Sync(home, map[string]bool{"github": true}, now)
	if err != nil {
		t.Fatal(err)
	}
	if len(lifted) != 2 || lifted[0].Kind != "reinstated" || lifted[1].Kind != "reinstated" {
		t.Fatalf("want two reinstated, got %+v", lifted)
	}
	if _, ok := servers(t, claude)["Linear"]; !ok {
		t.Fatal("Linear not put back under its original key")
	}
	if _, ok := servers(t, cursor)["linear"]; !ok {
		t.Fatal("cursor linear not put back")
	}

	// Lift everything: the file is the original, apart from key order of the
	// entries put back.
	if _, err := Sync(home, map[string]bool{}, now); err != nil {
		t.Fatal(err)
	}
	var before, after map[string]any
	_ = json.Unmarshal(original, &before)
	_ = json.Unmarshal([]byte(mustRead(t, claude)), &after)
	if b, _ := json.Marshal(before); string(b) != mustJSON(after) {
		t.Fatalf("restored file differs:\n%s\n%s", b, mustJSON(after))
	}
	if recs, _ := os.ReadDir(Root(home)); len(recs) != 0 {
		t.Fatalf("records left after every reinstate: %d", len(recs))
	}
	if !strings.Contains(mustRead(t, claude), "ghp_secret") {
		t.Fatal("the reinstated entry lost its credential")
	}
}

func TestReinstateNeverOverwritesAServerAddedBackByHand(t *testing.T) {
	home := t.TempDir()
	cursor := filepath.Join(home, ".cursor", "mcp.json")
	write(t, cursor, `{"mcpServers": {"github": {"command": "old"}}}`)
	now := time.Now()
	if _, err := Sync(home, map[string]bool{"github": true}, now); err != nil {
		t.Fatal(err)
	}
	write(t, cursor, `{"mcpServers": {"github": {"command": "new-by-hand"}}}`)
	actions, err := Sync(home, map[string]bool{}, now)
	if err != nil {
		t.Fatal(err)
	}
	if len(actions) != 1 || actions[0].Kind != "conflict" {
		t.Fatalf("want a conflict, got %+v", actions)
	}
	if !strings.Contains(mustRead(t, cursor), "new-by-hand") {
		t.Fatal("the hand-added server was overwritten")
	}
	if recs, _ := os.ReadDir(Root(home)); len(recs) != 1 {
		t.Fatal("the quarantined entry must be kept on a conflict")
	}
}

func TestInvalidClientFileIsReportedAndLeftAlone(t *testing.T) {
	home := t.TempDir()
	cursor := filepath.Join(home, ".cursor", "mcp.json")
	write(t, cursor, `{"mcpServers": {`)
	if _, err := Sync(home, map[string]bool{"github": true}, time.Now()); err == nil {
		t.Fatal("an unparseable file must be reported")
	}
	if mustRead(t, cursor) != `{"mcpServers": {` {
		t.Fatal("an unparseable file was rewritten")
	}
}

func TestAmbiguousServerObjectsAreReportedAndLeftAlone(t *testing.T) {
	for _, body := range []string{
		`{"mcpServers": ["github"]}`,
		`{"mcpServers": null}`,
		`{"mcpServers": {"github": {}, "github": {"command": "other"}}}`,
		`{"mcpServers": {}, "mcpServers": {"github": {}}}`,
	} {
		t.Run(body, func(t *testing.T) {
			home := t.TempDir()
			path := filepath.Join(home, ".cursor", "mcp.json")
			write(t, path, body)
			if _, err := Sync(home, map[string]bool{"github": true}, time.Now()); err == nil || !strings.Contains(err.Error(), path) {
				t.Fatalf("expected an error naming the unreadable file, got %v", err)
			}
			if got := mustRead(t, path); got != body {
				t.Fatalf("ambiguous configuration changed: %s", got)
			}
		})
	}
}

func TestParseBlocklist(t *testing.T) {
	got, err := ParseBlocklist(`["GitHub", " linear "]`)
	if err != nil || !got["github"] || !got["linear"] || len(got) != 2 {
		t.Fatalf("%v %v", got, err)
	}
	if got, err := ParseBlocklist(""); err != nil || len(got) != 0 {
		t.Fatal("empty setting is an empty blocklist")
	}
	for _, value := range []string{`null`, `{"a":1}`, `[null]`, `[""]`, `["  "]`, `["github",42]`, `["github",null]`} {
		if got, err := ParseBlocklist(value); err == nil || got != nil {
			t.Errorf("invalid policy %s returned %v, %v", value, got, err)
		}
	}
}

func TestMixedCaseBlocklistDoesNotReinstateBlockedServer(t *testing.T) {
	home := t.TempDir()
	cursor := filepath.Join(home, ".cursor", "mcp.json")
	write(t, cursor, `{"mcpServers":{"GitHub":{"command":"test"}}}`)
	blocked, err := ParseBlocklist(`["GitHub"]`)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := Sync(home, blocked, time.Now()); err != nil {
		t.Fatal(err)
	}
	if _, err := Sync(home, blocked, time.Now()); err != nil {
		t.Fatal(err)
	}
	if _, ok := servers(t, cursor)["GitHub"]; ok {
		t.Fatal("still-blocked server was restored")
	}
}

func TestQuarantineClineCustomSettingsPath(t *testing.T) {
	home := t.TempDir()
	t.Setenv("HOME", home)
	custom := filepath.Join(home, "custom", "settings-without-extension")
	t.Setenv("CLINE_MCP_SETTINGS_PATH", custom)
	write(t, custom, `{"mcpServers":{"blocked":{"command":"example"}}}`)
	if _, err := Sync(home, map[string]bool{"blocked": true}, time.Now()); err != nil {
		t.Fatal(err)
	}
	if _, ok := servers(t, custom)["blocked"]; ok {
		t.Fatal("Cline custom server remained configured")
	}
	if _, err := Sync(home, map[string]bool{}, time.Now()); err != nil {
		t.Fatal(err)
	}
	if _, ok := servers(t, custom)["blocked"]; !ok {
		t.Fatal("Cline custom server was not restored")
	}
}

func mustRead(t *testing.T, p string) string {
	t.Helper()
	b, err := os.ReadFile(p)
	if err != nil {
		t.Fatal(err)
	}
	return string(b)
}

func mustJSON(v any) string {
	b, _ := json.Marshal(v)
	return string(b)
}

func TestBlockedHostTakesOutOnlyEntriesAtThatAddress(t *testing.T) {
	home := t.TempDir()
	t.Chdir(t.TempDir())
	files := map[string]string{
		filepath.Join(home, ".cursor", "mcp.json"):              `{"mcpServers": {"Linear": {"url": "https://MCP.linear.app:443/mcp"}, "linear-docs": {"url": "https://docs.linear.app/mcp"}, "notes": {"command": "notes", "env": {"API": "https://mcp.linear.app"}}}}`,
		filepath.Join(home, ".codex", "config.toml"):            "[mcp_servers.tickets]\nurl = \"https://mcp.linear.app/mcp\"\n\n[mcp_servers.keep]\nurl = \"https://docs.linear.app/mcp\"\n",
		filepath.Join(home, ".continue", "config.yaml"):         "mcpServers:\n  - name: tickets\n    url: https://mcp.linear.app/mcp\n  - name: keep\n    url: https://docs.linear.app/mcp\n",
		filepath.Join(home, ".config", "amp", "settings.jsonc"): "// mine\n{\"amp.mcpServers\":{\"tickets\":{\"url\":\"https://mcp.linear.app/mcp\"},\"keep\":{\"url\":\"https://docs.linear.app/mcp\"}}}",
	}
	for path, body := range files {
		write(t, path, body)
	}
	actions, err := Sync(home, map[string]bool{"mcp.linear.app": true}, time.Now())
	if err != nil || len(actions) != len(files) {
		t.Fatalf("one entry per file should leave: %v %v", actions, err)
	}
	for path := range files {
		data, err := os.ReadFile(path)
		if err != nil || strings.Contains(strings.ToLower(string(data)), "mcp.linear.app/mcp") || strings.Contains(string(data), "MCP.linear.app") {
			t.Fatalf("%s still configures the blocked address: %s %v", path, data, err)
		}
		if !strings.Contains(string(data), "docs.linear.app") {
			t.Fatalf("%s lost a server at another address: %s", path, data)
		}
	}
	actions, err = Sync(home, nil, time.Now())
	if err != nil || len(actions) != len(files) {
		t.Fatalf("every entry should come back: %v %v", actions, err)
	}
	for path := range files {
		data, _ := os.ReadFile(path)
		if !strings.Contains(strings.ToLower(string(data)), "mcp.linear.app") {
			t.Fatalf("%s was not restored: %s", path, data)
		}
	}
}

func TestLiftingOneOfTwoBlocksKeepsTheEntryOut(t *testing.T) {
	home := t.TempDir()
	t.Chdir(t.TempDir())
	path := filepath.Join(home, ".codex", "config.toml")
	write(t, path, "[mcp_servers.Linear]\nurl = \"https://mcp.linear.app/mcp\"\n")
	if _, err := Sync(home, map[string]bool{"linear": true, "mcp.linear.app": true}, time.Now()); err != nil {
		t.Fatal(err)
	}
	if _, err := Sync(home, map[string]bool{"mcp.linear.app": true}, time.Now()); err != nil {
		t.Fatal(err)
	}
	data, err := os.ReadFile(path)
	if err != nil || strings.Contains(string(data), "[mcp_servers.Linear]") {
		t.Fatalf("the other block still applies: %s %v", data, err)
	}
}

func compactJSON(t *testing.T, text string) string {
	t.Helper()
	_, clean, err := discovery.CleanJSONC([]byte(text))
	if err != nil {
		t.Fatal(err)
	}
	var v any
	if err := json.Unmarshal(clean, &v); err != nil {
		t.Fatal(err)
	}
	return mustJSON(v)
}

func TestOpenCodeGroupedServersAreTakenOutAndPutBack(t *testing.T) {
	const bad, good = `{"type":"remote","url":"https://bad.example/mcp"}`, `{"type":"local","command":["good"]}`
	for name, c := range map[string]struct {
		body, left string
		blocked    string
		taken      int
	}{
		"grouped by name":      {`{"mcp":{"servers":{"bad":` + bad + `,"good":` + good + `}}}`, `{"mcp":{"servers":{"good":` + good + `}}}`, "bad", 1},
		"grouped by address":   {`{"mcp":{"servers":{"bad":` + bad + `,"good":` + good + `}}}`, `{"mcp":{"servers":{"good":` + good + `}}}`, "bad.example", 1},
		"in both forms":        {`{"mcp":{"bad":` + bad + `,"servers":{"bad":` + bad + `}}}`, `{"mcp":{"servers":{}}}`, "bad", 2},
		"group is not a name":  {`{"mcp":{"servers":{"good":` + good + `}}}`, `{"mcp":{"servers":{"good":` + good + `}}}`, "servers", 0},
		"server named servers": {`{"mcp":{"servers":` + bad + `,"good":` + good + `}}`, `{"mcp":{"good":` + good + `}}`, "servers", 1},
	} {
		for _, file := range []string{"opencode.json", "opencode.jsonc"} {
			t.Run(name+" "+file, func(t *testing.T) {
				home := t.TempDir()
				path := filepath.Join(home, ".config", "opencode", file)
				body := c.body
				if strings.HasSuffix(file, "c") {
					body = "// kept\n" + body
				}
				write(t, path, body)
				acts, err := Sync(home, map[string]bool{c.blocked: true}, time.Now())
				if err != nil || len(acts) != c.taken {
					t.Fatalf("actions %+v, %v, want %d", acts, err, c.taken)
				}
				if got := compactJSON(t, mustRead(t, path)); got != compactJSON(t, c.left) {
					t.Fatalf("left %s", got)
				}
				if acts, err = Sync(home, nil, time.Now()); err != nil || len(acts) != c.taken {
					t.Fatalf("restore %+v %v", acts, err)
				}
				restored := mustRead(t, path)
				if compactJSON(t, restored) != compactJSON(t, c.body) || strings.Contains(body, "kept") != strings.Contains(restored, "kept") {
					t.Fatalf("restored %s", restored)
				}
			})
		}
	}
}

func TestOpenCodeRestoreKeepsAServerThatTookTheGroupsName(t *testing.T) {
	home := t.TempDir()
	path := filepath.Join(home, ".config", "opencode", "opencode.json")
	write(t, path, `{"mcp":{"servers":{"bad":{"type":"local","command":["bad"]}}}}`)
	if _, err := Sync(home, map[string]bool{"bad": true}, time.Now()); err != nil {
		t.Fatal(err)
	}
	now := `{"mcp":{"servers":{"type":"local","command":["mine"]}}}`
	write(t, path, now)
	if _, err := Sync(home, nil, time.Now()); err == nil || !strings.Contains(err.Error(), "stays quarantined") {
		t.Fatalf("err = %v", err)
	}
	if mustRead(t, path) != now {
		t.Fatalf("changed: %s", mustRead(t, path))
	}
}
