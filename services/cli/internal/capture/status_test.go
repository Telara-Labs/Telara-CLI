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

func TestFlushBypasses_ClearsTheClosedClassAndKeepsThePin(t *testing.T) {
	dir := t.TempDir()
	bypass := filepath.Join(dir, "bypass.json")
	status := filepath.Join(dir, "status.json")
	if err := writeBypassFile(bypass, []BypassRecord{{Class: "llm", Dest: "/mcp"}}); err != nil {
		t.Fatal(err)
	}
	if err := writeStatusSnapshot(status, StatusSnapshot{PinnedVersion: "1.2.3", Closed: []string{"llm"}}); err != nil {
		t.Fatal(err)
	}
	proxy := &Proxy{
		BypassPath: bypass,
		StatusPath: status,
		Upload: func(records []BypassRecord) error {
			if len(records) != 1 || records[0].Dest != "/mcp" {
				t.Fatalf("%+v", records)
			}
			return nil
		},
	}
	proxy.queue.closed = map[string]bool{"llm": true}
	proxy.queue.pending = 1
	if err := proxy.flushBypasses(); err != nil {
		t.Fatal(err)
	}
	snap, err := ReadStatus(status)
	if err != nil || snap.PinnedVersion != "1.2.3" || len(snap.Closed) != 0 || proxy.queue.closed["llm"] {
		t.Fatalf("%+v closed %v %v", snap, proxy.queue.closed, err)
	}
	kept, err := readBypassFile(bypass)
	if err != nil || len(kept) != 0 {
		t.Fatalf("queue %v %v", kept, err)
	}
}

func TestFlushBypasses_FailedUploadKeepsTheClosedClass(t *testing.T) {
	dir := t.TempDir()
	bypass := filepath.Join(dir, "bypass.json")
	status := filepath.Join(dir, "status.json")
	if err := writeBypassFile(bypass, []BypassRecord{{Class: "llm", Dest: "/mcp"}}); err != nil {
		t.Fatal(err)
	}
	if err := writeStatusSnapshot(status, StatusSnapshot{PinnedVersion: "1.2.3", Closed: []string{"llm"}}); err != nil {
		t.Fatal(err)
	}
	proxy := &Proxy{
		BypassPath: bypass,
		StatusPath: status,
		Upload:     func([]BypassRecord) error { return os.ErrClosed },
	}
	proxy.queue.closed = map[string]bool{"llm": true}
	if err := proxy.flushBypasses(); err == nil {
		t.Fatal("a failed upload was treated as sent")
	}
	snap, err := ReadStatus(status)
	if err != nil || snap.PinnedVersion != "1.2.3" || len(snap.Closed) != 1 || !proxy.queue.closed["llm"] {
		t.Fatalf("%+v %v", snap, err)
	}
	kept, err := readBypassFile(bypass)
	if err != nil || len(kept) != 1 || kept[0].Class != "llm" || kept[0].Dest != "/mcp" {
		t.Fatalf("queue %v %v", kept, err)
	}
}

func TestLoadBypass_FullQueueNamesEveryClass(t *testing.T) {
	dir := t.TempDir()
	bypass := filepath.Join(dir, "bypass.json")
	status := filepath.Join(dir, "status.json")
	records := make([]BypassRecord, offlineQueueCap)
	for i := range records {
		records[i] = BypassRecord{Class: "llm", Dest: "/mcp"}
	}
	if err := writeBypassFile(bypass, records); err != nil {
		t.Fatal(err)
	}
	if err := writeStatusSnapshot(status, StatusSnapshot{PinnedVersion: "1.2.3"}); err != nil {
		t.Fatal(err)
	}
	proxy := &Proxy{BypassPath: bypass, StatusPath: status}
	if err := proxy.loadBypass(); err != nil {
		t.Fatal(err)
	}
	if err := proxy.loadBypass(); err != nil {
		t.Fatal(err)
	}
	snap, err := ReadStatus(status)
	if err != nil || snap.PinnedVersion != "1.2.3" || len(snap.Closed) != 3 {
		t.Fatalf("%+v %v", snap, err)
	}
	text := strings.Join(StatusSentences(snap), "\n")
	for _, class := range []string{"llm", "mcp", "other"} {
		if !strings.Contains(text, class+" is closed, bypass queue is full") || !proxy.queue.closed[class] {
			t.Fatalf("%s\n%v", text, proxy.queue.closed)
		}
	}
}
