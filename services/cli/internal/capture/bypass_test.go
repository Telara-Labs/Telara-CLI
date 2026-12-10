package capture

import (
	"encoding/json"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"testing"
	"time"
)

func TestOffline_DeadlineResetOnContact(t *testing.T) {
	var clock contactClock
	start := time.Date(2026, 12, 9, 12, 0, 0, 0, time.UTC)
	limit := 600 * time.Second
	if clock.Offline(start) {
		t.Fatal("a clock with no contact is not past a deadline")
	}
	clock.Note(start, limit)
	if clock.Offline(start.Add(599 * time.Second)) {
		t.Fatal("the deadline fired early")
	}
	if !clock.Offline(start.Add(limit)) {
		t.Fatal("the deadline did not fire at the limit")
	}
	clock.Note(start.Add(limit), limit)
	if clock.Offline(start.Add(limit)) {
		t.Fatal("a new contact did not reset the deadline")
	}
	if !clock.Offline(start.Add(2 * limit)) {
		t.Fatal("the reset deadline did not fire")
	}
}

func TestOffline_FileKeepsBypassUntilUpload(t *testing.T) {
	path := filepath.Join(t.TempDir(), "capture", "bypass.json")
	record := BypassRecord{Class: "llm", Dest: "/mediated/v1/messages", At: time.Unix(30, 0).UTC(), Bytes: 12}
	if err := appendBypass(path, record); err != nil {
		t.Fatal(err)
	}
	info, err := os.Stat(path)
	if err != nil {
		t.Fatal(err)
	}
	if info.Mode().Perm() != 0o600 {
		t.Fatalf("mode %o", info.Mode().Perm())
	}
	dirInfo, err := os.Stat(filepath.Dir(path))
	if err != nil {
		t.Fatal(err)
	}
	if dirInfo.Mode().Perm() != 0o700 {
		t.Fatalf("dir mode %o", dirInfo.Mode().Perm())
	}
	again, err := readBypassFile(path)
	if err != nil || len(again) != 1 || again[0] != record {
		t.Fatalf("%+v %v", again, err)
	}
	raw, _ := json.Marshal(again)
	if strings.Contains(string(raw), "secret prompt") {
		t.Fatalf("stored %s", raw)
	}
	for _, field := range reflect.VisibleFields(reflect.TypeOf(BypassRecord{})) {
		name := strings.ToLower(field.Name)
		for _, banned := range []string{"body", "prompt", "content", "query"} {
			if strings.Contains(name, banned) {
				t.Fatalf("field %s", field.Name)
			}
		}
	}
	if err := os.WriteFile(path, []byte("{"), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := readBypassFile(path); err == nil || err.Error() != "capture bypass queue is not valid JSON" {
		t.Fatalf("%v", err)
	}
	if err := writeBypassFile(path, []BypassRecord{record}); err != nil {
		t.Fatal(err)
	}
	if err := flushBypassFile(path, nil); err == nil || err.Error() != "bypass upload is not configured" {
		t.Fatalf("%v", err)
	}
	kept, err := readBypassFile(path)
	if err != nil || len(kept) != 1 {
		t.Fatalf("upload gap dropped the queue: %+v %v", kept, err)
	}
	if err := flushBypassFile(path, func([]BypassRecord) error { return os.ErrPermission }); err == nil {
		t.Fatal("a failed upload cleared the queue")
	}
	var uploaded []BypassRecord
	if err := flushBypassFile(path, func(records []BypassRecord) error {
		uploaded = records
		return nil
	}); err != nil {
		t.Fatal(err)
	}
	left, err := readBypassFile(path)
	if err != nil || len(left) != 0 || len(uploaded) != 1 {
		t.Fatalf("left %+v uploaded %d err %v", left, len(uploaded), err)
	}
}

func TestOffline_FileCapRefusesTheNext(t *testing.T) {
	path := filepath.Join(t.TempDir(), "bypass.json")
	full := make([]BypassRecord, offlineQueueCap)
	for i := range full {
		full[i] = BypassRecord{Class: "llm", Dest: "/mcp", Bytes: 1}
	}
	if err := writeBypassFile(path, full); err != nil {
		t.Fatal(err)
	}
	if err := appendBypass(path, BypassRecord{Class: "mcp", Dest: "/mcp/message"}); err == nil || err.Error() != "bypass queue is full" {
		t.Fatalf("%v", err)
	}
	got, err := readBypassFile(path)
	if err != nil || len(got) != offlineQueueCap {
		t.Fatalf("len %d err %v", len(got), err)
	}
}
