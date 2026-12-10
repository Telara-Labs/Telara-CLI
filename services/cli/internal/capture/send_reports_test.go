package capture

import (
	"errors"
	"path/filepath"
	"testing"
	"time"

	"gitlab.com/telara-labs/telara-cli/services/cli/internal/discovery"
)

func TestSendReports_KeepsObservationsWhenUploadFails(t *testing.T) {
	store, err := OpenObservedStore(filepath.Join(t.TempDir(), "observed.json"))
	if err != nil {
		t.Fatal(err)
	}
	now := time.Date(2026, 12, 9, 12, 0, 0, 0, time.UTC)
	if _, err := store.Record(Pair{Host: "api.moonshot.cn", Port: 443, ProcessIdentity: "sha256:abc", Strength: "path_hash"}, 12, false, now); err != nil {
		t.Fatal(err)
	}
	if err := store.SendReports("", func([]discovery.DiscoveryReport) error { t.Fatal("upload was called"); return nil }); err == nil {
		t.Fatal("an empty installation key was accepted")
	}
	if err := store.SendReports("device-1", nil); err == nil || err.Error() != "capture report upload is not configured" {
		t.Fatalf("%v", err)
	}
	if err := store.SendReports("device-1", func([]discovery.DiscoveryReport) error { return errors.New("upstream down") }); err == nil || err.Error() != "upstream down" {
		t.Fatalf("%v", err)
	}
	left, _, _ := store.Snapshot()
	if len(left) != 1 || left[0].Host != "api.moonshot.cn" {
		t.Fatalf("a failed upload dropped the observation: %+v", left)
	}
	var got []discovery.DiscoveryReport
	if err := store.SendReports("device-1", func(reports []discovery.DiscoveryReport) error {
		got = reports
		return nil
	}); err != nil {
		t.Fatal(err)
	}
	if len(got) != 1 || got[0].Scopes[0].CollectionStatus != discovery.WireCollectionPartial || len(got[0].ResourceAssertions) != 1 {
		t.Fatalf("%+v", got)
	}
	left, _, _ = store.Snapshot()
	if len(left) != 1 {
		t.Fatalf("a successful upload removed the observation: %+v", left)
	}
}
