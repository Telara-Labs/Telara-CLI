package capture

import (
	"context"
	"path/filepath"
	"strings"
	"testing"
)

func TestPSParent_WalksToInitAndSignsTheLeaf(t *testing.T) {
	ppid, comm, err := parsePSParent("  1 /sbin/launchd\n")
	if err != nil || ppid != 1 || comm != "/sbin/launchd" {
		t.Fatalf("%d %q %v", ppid, comm, err)
	}
	rows := map[int]string{
		20: "10 /Applications/Claude.app/Contents/MacOS/claude",
		10: "1 /sbin/launchd",
	}
	read := func(pid int) (int, string, error) { return parsePSParent(rows[pid]) }
	sign := func(path string) (string, string, error) {
		if path != "/Applications/Claude.app/Contents/MacOS/claude" {
			t.Fatal(path)
		}
		return "Identifier=com.anthropic.claude\nTeamIdentifier=TEAM123\n", "sha256:unused", nil
	}
	self, parents, truncated, err := attributeProcess(20, read, sign)
	if err != nil {
		t.Fatal(err)
	}
	if self.ProcessIdentity != "TEAM123:com.anthropic.claude" || self.Strength != "signed" || truncated {
		t.Fatalf("%+v truncated %v", self, truncated)
	}
	if len(parents) != 1 || parents[0].ProcessIdentity != "/sbin/launchd" {
		t.Fatalf("%+v", parents)
	}
}

func TestPSParent_TruncatesAt16AndRefusesACycle(t *testing.T) {
	read := func(pid int) (int, string, error) {
		return pid - 1, "/bin/proc", nil
	}
	sign := func(string) (string, string, error) {
		return "code object is not signed at all", "sha256:abc", nil
	}
	self, parents, truncated, err := attributeProcess(40, read, sign)
	if err != nil {
		t.Fatal(err)
	}
	if !truncated || len(parents) != 16 || self.ProcessIdentity != "sha256:abc" || self.ProcessKind != "unsigned" {
		t.Fatalf("self %+v parents %d truncated %v", self, len(parents), truncated)
	}
	cycle := func(pid int) (int, string, error) {
		if pid == 7 {
			return 8, "/bin/a", nil
		}
		return 7, "/bin/b", nil
	}
	if _, _, _, err := attributeProcess(8, cycle, sign); err == nil || !strings.Contains(err.Error(), "repeated pid") {
		t.Fatal(err)
	}
	if _, _, _, err := attributeProcess(4, func(int) (int, string, error) { return 1, "claude", nil }, sign); err == nil || !strings.Contains(err.Error(), "not an absolute path") {
		t.Fatal(err)
	}
}

func TestPrepareSight_UsesTheConnectionIdentity(t *testing.T) {
	dir := t.TempDir()
	store, err := OpenObservedStore(filepath.Join(dir, "obs.json"))
	if err != nil {
		t.Fatal(err)
	}
	proxy := &Proxy{
		Profile: func() Profile {
			return Profile{KnownAIDestinations: []string{"api.openai.com"}}
		},
		Observations: store,
	}
	ctx := context.WithValue(context.Background(), attrKey{}, recordedCaller{
		ProcessIdentity: "TEAM123:com.anthropic.claude",
		Strength:        "signed",
		ClientKind:      "claude-code",
	})
	sight, err := proxy.prepareSight(ctx, "api.openai.com", 443)
	if err != nil {
		t.Fatal(err)
	}
	if sight.Pair.ProcessIdentity != "TEAM123:com.anthropic.claude" || sight.Pair.Strength != "signed" || sight.Pair.ClientKind != "claude-code" {
		t.Fatalf("%+v", sight.Pair)
	}
}
