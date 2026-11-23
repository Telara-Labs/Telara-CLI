package cmd

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"gitlab.com/telara-labs/telara-cli/services/cli/internal/api"
	"gitlab.com/telara-labs/telara-cli/services/cli/internal/mcpquarantine"
)

func TestLocalReinstatementDoesNotCloseAmbiguousEscrow(t *testing.T) {
	t.Setenv("HOME", t.TempDir())
	var posts []string
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method == http.MethodGet && r.URL.Path == "/v1/cli/estate-escrow" {
			w.Header().Set("Content-Type", "application/json")
			fmt.Fprint(w, `{"entries":[{"escrow_id":"other-file","client_id":"client","server":"example","entry_key":"example","items_key":"mcpServers","entry_json":"{}"}]}`)
			return
		}
		posts = append(posts, r.Method+" "+r.URL.Path)
		w.WriteHeader(http.StatusNoContent)
	}))
	defer srv.Close()
	rep := &mcpEnforcementReport{Actions: []mcpquarantine.Action{{Kind: "reinstated", ClientID: "client", Server: "example", Path: "/different/file"}}}
	var warnings []string
	escrowMCPEntries(context.Background(), api.NewClient(srv.URL, "test"), t.TempDir(), nil, false, rep, true, func(format string, args ...interface{}) {
		warnings = append(warnings, fmt.Sprintf(format, args...))
	})
	if len(posts) != 0 {
		t.Fatalf("ambiguous escrow must stay open; sent %v", posts)
	}
	if len(warnings) != 1 || !strings.Contains(warnings[0], "original file") {
		t.Fatalf("expected an ambiguity warning, got %v", warnings)
	}
}

func TestProjectQuarantineNeverEntersPathlessEscrow(t *testing.T) {
	home := t.TempDir()
	t.Setenv("HOME", home)
	if err := os.MkdirAll(mcpquarantine.Root(home), 0700); err != nil {
		t.Fatal(err)
	}
	record := filepath.Join(mcpquarantine.Root(home), "record.json")
	body, err := json.Marshal(mcpquarantine.Record{Server: "example", Key: "example", ClientID: "cursor", Path: "/project/.cursor/mcp.json", ItemsKey: "mcpServers", Entry: json.RawMessage(`{"command":"server"}`), Project: true})
	if err != nil {
		t.Fatal(err)
	}
	if err = os.WriteFile(record, body, 0600); err != nil {
		t.Fatal(err)
	}
	var posts []string
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method == http.MethodGet {
			fmt.Fprint(w, `{"entries":[]}`)
			return
		}
		posts = append(posts, r.Method+" "+r.URL.Path)
	}))
	defer srv.Close()
	rep := &mcpEnforcementReport{Actions: []mcpquarantine.Action{{Kind: "quarantined", Server: "example", Record: record}}}
	var warnings []string
	escrowMCPEntries(context.Background(), api.NewClient(srv.URL, "test"), home, map[string]bool{"example": true}, true, rep, true, func(format string, args ...interface{}) { warnings = append(warnings, fmt.Sprintf(format, args...)) })
	if len(posts) != 0 || len(warnings) != 1 || !strings.Contains(warnings[0], "project file identity") {
		t.Fatalf("posts=%v warnings=%v", posts, warnings)
	}
	warnings = nil
	rep.Actions = nil
	escrowMCPEntries(context.Background(), api.NewClient(srv.URL, "test"), home, map[string]bool{"example": true}, true, rep, true, func(format string, args ...interface{}) { warnings = append(warnings, fmt.Sprintf(format, args...)) })
	if len(warnings) != 1 || !strings.Contains(warnings[0], "project file identity") {
		t.Fatalf("later scan lost warning: %v", warnings)
	}
}

func TestYAMLQuarantineNeverEntersPathlessEscrow(t *testing.T) {
	home := t.TempDir()
	t.Setenv("HOME", home)
	if err := os.MkdirAll(mcpquarantine.Root(home), 0700); err != nil {
		t.Fatal(err)
	}
	record := filepath.Join(mcpquarantine.Root(home), "record.json")
	body, err := json.Marshal(mcpquarantine.Record{Server: "example", Key: "example", ClientID: "continue", Path: "/config.yaml", ItemsKey: "mcpServers", Entry: json.RawMessage(`{}`), YAMLIDField: "name", YAMLMember: "  - name: example\n"})
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(record, body, 0600); err != nil {
		t.Fatal(err)
	}
	var posts []string
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method == http.MethodGet {
			fmt.Fprint(w, `{"entries":[]}`)
			return
		}
		posts = append(posts, r.Method+" "+r.URL.Path)
	}))
	defer srv.Close()
	rep := &mcpEnforcementReport{Actions: []mcpquarantine.Action{{Kind: "quarantined", Server: "example", Record: record}}}
	for i := 0; i < 2; i++ {
		var warnings []string
		escrowMCPEntries(context.Background(), api.NewClient(srv.URL, "test"), home, map[string]bool{"example": true}, true, rep, true, func(format string, args ...interface{}) { warnings = append(warnings, fmt.Sprintf(format, args...)) })
		if len(posts) != 0 || len(warnings) != 1 || !strings.Contains(warnings[0], "YAML") {
			t.Fatalf("posts=%v warnings=%v", posts, warnings)
		}
		rep.Actions = nil
	}
}

func TestTOMLQuarantineNeverEntersPathlessEscrow(t *testing.T) {
	home := t.TempDir()
	t.Setenv("HOME", home)
	if err := os.MkdirAll(mcpquarantine.Root(home), 0700); err != nil {
		t.Fatal(err)
	}
	record := filepath.Join(mcpquarantine.Root(home), "record.json")
	body, err := json.Marshal(mcpquarantine.Record{Server: "example", Key: "example", ClientID: "openai_codex", Path: "/config.toml", ItemsKey: "mcp_servers", Entry: json.RawMessage(`{}`), TOMLMember: "[mcp_servers.example]\ncommand='x'\n"})
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(record, body, 0600); err != nil {
		t.Fatal(err)
	}
	var posts []string
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method == http.MethodGet {
			fmt.Fprint(w, `{"entries":[]}`)
			return
		}
		posts = append(posts, r.Method+" "+r.URL.Path)
	}))
	defer srv.Close()
	rep := &mcpEnforcementReport{Actions: []mcpquarantine.Action{{Kind: "quarantined", Server: "example", Record: record}}}
	for i := 0; i < 2; i++ {
		var warnings []string
		escrowMCPEntries(context.Background(), api.NewClient(srv.URL, "test"), home, map[string]bool{"example": true}, true, rep, true, func(format string, args ...interface{}) { warnings = append(warnings, fmt.Sprintf(format, args...)) })
		if len(posts) != 0 || len(warnings) != 1 || !strings.Contains(warnings[0], "TOML") {
			t.Fatalf("posts=%v warnings=%v", posts, warnings)
		}
		rep.Actions = nil
	}
}
