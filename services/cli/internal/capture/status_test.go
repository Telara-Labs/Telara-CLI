package capture

import (
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestStatusSentences_ShowsThePinAndDoesNotEnforceIt(t *testing.T) {
	absent := strings.Join(StatusSentences(StatusSnapshot{}), "\n")
	if !strings.Contains(absent, "pinned version is not set") || !strings.Contains(absent, UpdatesSentence) {
		t.Fatal(absent)
	}
	shown := strings.Join(StatusSentences(StatusSnapshot{PinnedVersion: "9.9.9"}), "\n")
	if !strings.Contains(shown, "pinned version 9.9.9") || strings.Contains(shown, "refused") || strings.Contains(shown, "enforced") {
		t.Fatal(shown)
	}
}

func TestAcceptProfileUpdate_WritesThePinAndStillAppliesIt(t *testing.T) {
	path := filepath.Join(t.TempDir(), "capture", "status.json")
	proxy := &Proxy{Profile: DefaultProfile, StatusPath: path}
	raw := json.RawMessage(`{"fail_mode":{"llm":"fail_closed","mcp":"fail_closed","other":"fail_closed"},"max_offline_seconds":600,"pinned_version":"9.9.9","blocked_destinations":["api.moonshot.cn"]}`)
	var cursor profileCursor
	if !cursor.accept(proxy, ProfileUpdate{Version: "v1", Raw: raw}) {
		t.Fatal("a pinned version stopped the profile")
	}
	if len(proxy.profile().BlockedDestinations) != 1 || proxy.profile().PinnedVersion != "9.9.9" {
		t.Fatalf("%+v", proxy.profile())
	}
	snap, err := ReadStatus(path)
	if err != nil || snap.PinnedVersion != "9.9.9" {
		t.Fatalf("%+v %v", snap, err)
	}
	info, err := os.Stat(path)
	if err != nil || info.Mode().Perm() != 0o600 {
		t.Fatalf("mode %v %v", info, err)
	}
}

func TestDecideOffline_ClosedClassIsNamedOnce(t *testing.T) {
	path := filepath.Join(t.TempDir(), "capture", "status.json")
	if err := writeStatusSnapshot(path, StatusSnapshot{PinnedVersion: "1.2.3"}); err != nil {
		t.Fatal(err)
	}
	proxy := &Proxy{StatusPath: path}
	proxy.queue.pending = offlineQueueCap - 1
	first := proxy.decideOffline("llm", FailOpen)
	if !first.Bypass || !first.Forward {
		t.Fatalf("the last open bypass %+v", first)
	}
	snap, err := ReadStatus(path)
	if err != nil || snap.PinnedVersion != "1.2.3" || len(snap.Closed) != 1 || snap.Closed[0] != "llm" {
		t.Fatalf("%+v %v", snap, err)
	}
	second := proxy.decideOffline("llm", FailOpen)
	if second.Forward || second.Bypass {
		t.Fatalf("a closed class was still open %+v", second)
	}
	again, err := ReadStatus(path)
	if err != nil || len(again.Closed) != 1 {
		t.Fatalf("%+v %v", again, err)
	}
	text := strings.Join(StatusSentences(again), "\n")
	if !strings.Contains(text, "llm is closed, bypass queue is full") || !strings.Contains(text, "pinned version 1.2.3") {
		t.Fatal(text)
	}
}
