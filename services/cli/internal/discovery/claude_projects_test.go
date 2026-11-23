package discovery

import (
	"encoding/json"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"testing"
	"time"
)

func TestClaudeNestedProjectsHavePrivateDistinctIdentities(t *testing.T) {
	home := t.TempDir()
	t.Setenv("HOME", home)
	path := filepath.Join(home, ".claude.json")
	body := `{"mcpServers":{"x":{"command":"global"}},"projects":{"/private/alpha":{"mcpServers":{"x":{"command":"alpha","env":{"TOKEN":"secret-one"}}}},"/private/beta":{"mcpServers":{"x":{"command":"beta"}}}}}`
	if err := os.WriteFile(path, []byte(body), 0600); err != nil {
		t.Fatal(err)
	}
	global := Scan(ClientClaudeCode, ScopeGlobal)
	nested := Scan(ClientClaudeCode, ScopeClaudeProjects)
	if global.Status != ScanOK || len(global.Servers) != 1 || nested.Status != ScanOK || len(nested.Servers) != 2 {
		t.Fatalf("global=%+v nested=%+v", global, nested)
	}
	report := BuildReport(CollectorIdentity{}, "test", time.Now(), time.Now(), []ConfigScanResult{global, nested})
	if len(report.Scopes) != 2 || len(report.ResourceAssertions) != 3 {
		t.Fatalf("report: %+v", report)
	}
	var nestedIDs []string
	for _, assertion := range report.ResourceAssertions {
		if assertion.SourceScope == sourceScopeKey(ClientClaudeCode, ScopeClaudeProjects) {
			nestedIDs = append(nestedIDs, assertion.SourceAssertionID)
		}
	}
	if len(nestedIDs) != 2 || nestedIDs[0] == nestedIDs[1] {
		t.Fatalf("project identities collided: %+v", report.ResourceAssertions)
	}
	again := Scan(ClientClaudeCode, ScopeClaudeProjects)
	var againIDs []string
	for _, server := range again.Servers {
		againIDs = append(againIDs, serverAssertionID(sourceScopeKey(ClientClaudeCode, ScopeClaudeProjects), server))
	}
	sort.Strings(nestedIDs)
	sort.Strings(againIDs)
	if len(againIDs) != 2 || strings.Join(againIDs, "\n") != strings.Join(nestedIDs, "\n") {
		t.Fatalf("project identities changed: %+v", again.Servers)
	}
	b, err := json.Marshal(report)
	if err != nil {
		t.Fatal(err)
	}
	for _, secret := range []string{"/private/alpha", "/private/beta", "secret-one"} {
		if strings.Contains(string(b), secret) {
			t.Fatalf("report exposed %q: %s", secret, b)
		}
	}
}

func TestClaudeNestedProjectsFailureDoesNotAssertAbsence(t *testing.T) {
	for _, body := range []string{`{"projects":[]}`, `{"projects":{"/a":{"mcpServers":{"a":{}}},"/b":{"mcpServers":[]}}}`, `{"projects":{"/a":{"mcpServers":{"a":1}}}}`, `{"projects":{"/a":null}}`, `{"projects":{"/a":{},"/a":{}}}`} {
		t.Run(body, func(t *testing.T) {
			home := t.TempDir()
			t.Setenv("HOME", home)
			if err := os.WriteFile(filepath.Join(home, ".claude.json"), []byte(body), 0600); err != nil {
				t.Fatal(err)
			}
			result := Scan(ClientClaudeCode, ScopeClaudeProjects)
			if result.Status != ScanParseFailed || AuthorizesTombstone(result.Status) {
				t.Fatalf("bad coverage: %+v", result)
			}
			report := BuildReport(CollectorIdentity{}, "test", time.Now(), time.Now(), []ConfigScanResult{result})
			if len(report.ResourceAssertions) != 0 || len(report.Scopes) != 1 || report.Scopes[0].CollectionStatus != WireCollectionFailed {
				t.Fatalf("partial report: %+v", report)
			}
		})
	}
}

func TestClaudeNestedProjectsAbsentAndScanAll(t *testing.T) {
	home := t.TempDir()
	t.Setenv("HOME", home)
	r := Scan(ClientClaudeCode, ScopeClaudeProjects)
	if r.Status != ScanFileAbsent || !AuthorizesTombstone(r.Status) {
		t.Fatalf("missing file: %+v", r)
	}
	found := 0
	for _, result := range ScanAll() {
		if result.ClientFamily == ClientClaudeCode && result.Scope == ScopeClaudeProjects {
			found++
		}
	}
	if found != 1 {
		t.Fatalf("nested scope count=%d", found)
	}
}
