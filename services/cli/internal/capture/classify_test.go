package capture

import (
	"path/filepath"
	"testing"
	"time"

	"gitlab.com/telara-labs/telara-cli/services/cli/internal/discovery"
)

func TestHostSet_ExactAndSuffix(t *testing.T) {
	set, err := NewHostSet([]string{"api.openai.com", "*.anthropic.com"})
	if err != nil {
		t.Fatal(err)
	}
	for _, host := range []string{"api.openai.com", "API.OpenAI.com.", "anthropic.com", "api.anthropic.com"} {
		if !set.Match(host) {
			t.Fatalf("%s did not match", host)
		}
	}
	if set.Match("not-ai.example") || set.Match("evilanthropic.com") || set.Match("") {
		t.Fatal("an unknown host matched")
	}
}

func TestHostSet_IPLiteralNeverMatches(t *testing.T) {
	if _, err := NewHostSet([]string{"1.1.1.1"}); err == nil {
		t.Fatal("an IP pattern was accepted")
	}
	set, err := NewHostSet([]string{"*.example.com", "api.example.com"})
	if err != nil {
		t.Fatal(err)
	}
	if set.Match("1.1.1.1") || set.Match("127.0.0.1") {
		t.Fatal("an IP literal matched")
	}
}

func TestHostSet_RefusesABadPattern(t *testing.T) {
	if _, err := NewHostSet([]string{"*"}); err == nil {
		t.Fatal("a bare star was accepted")
	}
	if _, err := NewHostSet([]string{""}); err == nil {
		t.Fatal("an empty pattern was accepted")
	}
}

func TestNoteKnown_RecordsAKnownHostAndLeavesAnUnknownHostUnseen(t *testing.T) {
	set, err := NewHostSet([]string{"api.openai.com"})
	if err != nil {
		t.Fatal(err)
	}
	store, err := OpenObservedStore(filepath.Join(t.TempDir(), "observed.json"))
	if err != nil {
		t.Fatal(err)
	}
	now := time.Date(2026, 12, 9, 3, 0, 0, 0, time.UTC)
	pair := Pair{Host: "api.openai.com", Port: 443, ProcessIdentity: "sha256:abc", Strength: "path_hash"}
	unseen, err := NoteKnown(set, store, Pair{Host: "example.com", Port: 443, ProcessIdentity: pair.ProcessIdentity}, 10, false, now)
	if err != nil || unseen.Sight != SightUnseen {
		t.Fatalf("%v %+v", err, unseen)
	}
	if obs, _, _ := store.Snapshot(); len(obs) != 0 {
		t.Fatalf("an unseen host was stored: %+v", obs)
	}
	if _, err := NoteKnown(nil, store, pair, 1, false, now); err == nil || err.Error() != "capture classification is not configured" {
		t.Fatalf("%v", err)
	}
	if _, err := NoteKnown(set, nil, pair, 1, false, now); err == nil || err.Error() != "capture observation store is not configured" {
		t.Fatalf("%v", err)
	}
	if _, err := NoteKnown(set, store, Pair{Host: "api.openai.com", Port: 443}, 1, false, now); err == nil || err.Error() != "capture observation has no process identity" {
		t.Fatalf("%v", err)
	}
	first, err := NoteKnown(set, store, pair, 20, false, now)
	if err != nil || !first.First || first.Sight != SightKnown {
		t.Fatalf("%v %+v", err, first)
	}
	again, err := NoteKnown(set, store, pair, 5, true, now)
	if err != nil || again.First {
		t.Fatalf("%v %+v", err, again)
	}
	obs, _, _ := store.Snapshot()
	if len(obs) != 1 || obs[0].Connections != 2 || obs[0].Bytes != 25 || obs[0].Blocked != 1 {
		t.Fatalf("%+v", obs)
	}
	reports, err := BuildReports(discovery.CollectorIdentity{InstallationKey: "device-1", CollectorKind: "capture_proxy"}, "2026-12-09", obs, 0, false)
	if err != nil {
		t.Fatal(err)
	}
	if len(reports) != 1 || len(reports[0].ResourceAssertions) != 1 || reports[0].ResourceAssertions[0].EndpointHost != "api.openai.com" {
		t.Fatalf("%+v", reports)
	}
	if reports[0].Scopes[0].CollectionStatus != discovery.WireCollectionPartial {
		t.Fatalf("an unseen host became a complete estate: %+v", reports[0].Scopes[0])
	}
}
