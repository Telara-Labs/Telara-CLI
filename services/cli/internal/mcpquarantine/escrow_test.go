package mcpquarantine

import (
	"encoding/json"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"testing"

	"gitlab.com/telara-labs/telara-cli/services/cli/internal/discovery"
)

func TestStripEntryLeavesNoCredential(t *testing.T) {
	raw := json.RawMessage(`{"command":"npx","args":["-y","pkg","--api-key","sk-live-1","TOKEN=abc","--verbose"],"env":{"API_TOKEN":"sk-2","REGION":"us"},"url":"https://u:p@host.example/mcp?key=sk-3","headers":{"Authorization":"Bearer x"}}`)
	out, keys, err := StripEntry(raw)
	if err != nil {
		t.Fatal(err)
	}
	for _, secret := range []string{"sk-live-1", "abc", "sk-2", "sk-3", "Bearer x", "u:p"} {
		if strings.Contains(string(out), secret) {
			t.Errorf("escrow copy still carries %q: %s", secret, out)
		}
	}
	for _, kept := range []string{`"npx"`, `"pkg"`, `"--verbose"`, `host.example/mcp`} {
		if !strings.Contains(string(out), kept) {
			t.Errorf("escrow copy lost %s: %s", kept, out)
		}
	}
	sort.Strings(keys)
	want := []string{"args[3]", "args[4]", "env.API_TOKEN", "env.REGION", "headers.Authorization", "url.query"}
	if strings.Join(keys, ",") != strings.Join(want, ",") {
		t.Errorf("stripped keys = %v, want %v", keys, want)
	}
}

func TestStripEntryCleansNestedHeadersAndGooseEnvs(t *testing.T) {
	raw := json.RawMessage(`{"requestOptions":{"headers":{"Authorization":"Bearer nested","X-Api-Key":"nested-key"}},"envs":{"REGION":"west","TOKEN":"goose-token"},"nested":[{"url":"https://u:p@host/mcp?key=query-secret#fragment-secret","client_secret":"secret-value"}],"id":9007199254740993}`)
	out, keys, err := StripEntry(raw)
	if err != nil {
		t.Fatal(err)
	}
	for _, secret := range []string{"Bearer nested", "nested-key", "goose-token", "query-secret", "fragment-secret", "secret-value", "u:p"} {
		if strings.Contains(string(out), secret) {
			t.Fatalf("secret %q remains in %s", secret, out)
		}
	}
	gotKeys := map[string]bool{}
	for _, key := range keys {
		gotKeys[key] = true
	}
	for _, key := range []string{"requestOptions.headers.Authorization", "requestOptions.headers.X-Api-Key", "envs.REGION", "envs.TOKEN", "nested[0].url.query", "nested[0].url.fragment", "nested[0].client_secret"} {
		if !gotKeys[key] {
			t.Errorf("missing stripped key %q in %v", key, keys)
		}
	}
	if !strings.Contains(string(out), `"id":9007199254740993`) {
		t.Fatalf("numeric value changed: %s", out)
	}
}

func TestStripEntryCleansURLArgumentsAndEndpointFields(t *testing.T) {
	raw := json.RawMessage(`{"args":["https://u:p@host/mcp?token=arg-secret#fragment","--endpoint=wss://host/ws?api_key=flag-secret"],"uri":"https://host/mcp?key=uri-secret","endpoint":"https://host/path#endpoint-secret"}`)
	out, keys, err := StripEntry(raw)
	if err != nil {
		t.Fatal(err)
	}
	for _, value := range []string{"u:p", "arg-secret", "fragment", "flag-secret", "uri-secret", "endpoint-secret"} {
		if strings.Contains(string(out), value) {
			t.Fatalf("sensitive URL component %q remains: %s", value, out)
		}
	}
	for _, value := range []string{"https://host/mcp", "--endpoint=wss://host/ws", "https://host/path"} {
		if !strings.Contains(string(out), value) {
			t.Fatalf("missing useful URL component %q: %s", value, out)
		}
	}
	if len(keys) != 4 {
		t.Fatalf("stripped keys=%v", keys)
	}
}

func TestStripEntryRejectsAmbiguousOrUnsupportedShapes(t *testing.T) {
	for _, raw := range []string{
		`{"requestOptions":{"headers":{"Authorization":"a","Authorization":"b"}}}`,
		`{"requestOptions":{"headers":"Bearer secret"}}`,
		`{"args":["--token"]}`,
		`{"args":["--token",{"value":"secret"}]}`,
		`{"url":"https://example/%zz?secret=x"}`,
	} {
		out, _, err := StripEntry(json.RawMessage(raw))
		if err == nil || out != nil {
			t.Fatalf("accepted unsafe entry %s: %s %v", raw, out, err)
		}
	}
}

func TestRestoreFromEscrowPutsTheEntryBackWithoutOverwriting(t *testing.T) {
	home := t.TempDir()
	var target *discovery.MCPConfigFile
	for _, f := range discovery.QuarantinableMCPFiles(home) {
		if f.ClientID == "cursor" {
			f := f
			target = &f
		}
	}
	if target == nil {
		t.Skip("no cursor user-level MCP file in the catalog")
	}
	act, err := RestoreFromEscrow(home, target.ClientID, target.ItemsKey, "gh", json.RawMessage(`{"url":"https://x.example/mcp","headers":{"Authorization":""}}`))
	if err != nil || act.Kind != "reinstated_from_escrow" {
		t.Fatalf("restore: %+v %v", act, err)
	}
	data, _ := os.ReadFile(target.Path)
	if !strings.Contains(string(data), `"gh"`) {
		t.Fatalf("entry not written: %s", data)
	}
	act, err = RestoreFromEscrow(home, target.ClientID, target.ItemsKey, "gh", json.RawMessage(`{"url":"https://other"}`))
	if err != nil || act.Kind != "conflict" {
		t.Fatalf("second restore over an existing entry: %+v %v", act, err)
	}
	if found, err := HasRecord(home, target.ClientID, "gh"); err != nil || found {
		t.Error("no local record was written")
	}
	_ = filepath.Join
}

func TestRestoreFromEscrowRefusesAmbiguousPaths(t *testing.T) {
	home := t.TempDir()
	_, err := RestoreFromEscrow(home, "amp", "amp.mcpServers", "gh", json.RawMessage(`{"command":"server"}`))
	if err == nil || !strings.Contains(err.Error(), "multiple candidate") {
		t.Fatalf("want ambiguity error: %v", err)
	}
	if _, err := os.Stat(filepath.Join(home, ".config", "amp")); !os.IsNotExist(err) {
		t.Fatalf("restore wrote a candidate path: %v", err)
	}
}

func TestHasRecordRequiresCompleteReadableRecords(t *testing.T) {
	home := t.TempDir()
	found, err := HasRecord(home, "cursor", "gh")
	if err != nil || found {
		t.Fatalf("missing root: found=%v err=%v", found, err)
	}
	_, err = writeRecord(home, Record{Server: "gh", Key: "gh", ClientID: "cursor", Path: "/config", ItemsKey: "mcpServers", Entry: json.RawMessage(`{"command":"server"}`)})
	if err != nil {
		t.Fatal(err)
	}
	found, err = HasRecord(home, "cursor", "gh")
	if err != nil || !found {
		t.Fatalf("expected matching record: found=%v err=%v", found, err)
	}
	write(t, filepath.Join(Root(home), "zz-corrupt.json"), `{`)
	found, err = HasRecord(home, "cursor", "gh")
	if err == nil || found {
		t.Fatalf("corrupt later record must refuse lookup: found=%v err=%v", found, err)
	}
}

func TestHasRecordRejectsUnreadableRecord(t *testing.T) {
	home := t.TempDir()
	if err := os.MkdirAll(Root(home), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(filepath.Join(home, "missing"), filepath.Join(Root(home), "bad.json")); err != nil {
		t.Skipf("symlink unavailable: %v", err)
	}
	found, err := HasRecord(home, "cursor", "gh")
	if err == nil || found {
		t.Fatalf("unreadable record must refuse lookup: found=%v err=%v", found, err)
	}
}
