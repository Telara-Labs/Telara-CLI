package capture

import (
	"context"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"gitlab.com/telara-labs/telara-cli/services/cli/internal/api"
	"gitlab.com/telara-labs/telara-cli/services/cli/internal/discovery"
	"gitlab.com/telara-labs/telara-cli/services/cli/internal/version"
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
	if got[0].Collector.CollectorVersion != version.Version || got[0].ResourceAssertions[0].CredentialClass != discovery.WireCredentialUnknown {
		t.Fatalf("the gateway refuses a report without these: %+v", got[0])
	}
	left, _, _ = store.Snapshot()
	if len(left) != 1 {
		t.Fatalf("a successful upload removed the observation: %+v", left)
	}
}

func TestUploadReports_PostsEveryPageAndStopsOnFailure(t *testing.T) {
	if err := UploadReports(context.Background(), nil, []discovery.DiscoveryReport{{ScanID: "capture-2026-12-09-1"}}); err == nil || err.Error() != "capture report upload is not configured" {
		t.Fatalf("%v", err)
	}
	var paths []string
	var bodies []string
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		paths = append(paths, r.URL.Path)
		body, _ := io.ReadAll(r.Body)
		bodies = append(bodies, string(body))
		if len(paths) == 2 {
			http.Error(w, `{"error":"ingest failed"}`, http.StatusInternalServerError)
			return
		}
		w.Header().Set("Content-Type", "application/json")
		_, _ = io.WriteString(w, `{"collection_run_id":"run-1","duplicate":false,"accepted_assertion_count":1,"rejected_assertion_count":0,"scope_count":1}`)
	}))
	defer server.Close()
	client := api.NewClient(server.URL, "test-token")
	// Three pages, with the middle one failing. Page 3 must never be posted:
	// with only two pages a stop after page 2 proves nothing about later pages.
	reports := []discovery.DiscoveryReport{{ScanID: "capture-2026-12-09-1"}, {ScanID: "capture-2026-12-09-2"}, {ScanID: "capture-2026-12-09-3"}}
	err := UploadReports(context.Background(), client, reports)
	var apiErr *api.APIError
	if err == nil || !errors.As(err, &apiErr) || apiErr.StatusCode != 500 || len(paths) != 2 {
		t.Fatalf("%v paths %v", err, paths)
	}
	if paths[0] != "/v1/cli/ai-estate/discovery-reports" || !strings.Contains(bodies[0], "capture-2026-12-09-1") || !strings.Contains(bodies[1], "capture-2026-12-09-2") {
		t.Fatalf("paths %v bodies %v", paths, bodies)
	}
	for _, body := range bodies {
		if strings.Contains(body, "capture-2026-12-09-3") {
			t.Fatalf("page 3 was posted after page 2 failed: %v", bodies)
		}
	}
	if !strings.Contains(err.Error(), "capture report page 2") {
		t.Fatalf("%v", err)
	}
}
