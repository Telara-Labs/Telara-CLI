package capture

import (
	"io"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"gitlab.com/telara-labs/telara-cli/services/cli/internal/discovery"
)

func sightingProxy(t *testing.T) (*Proxy, *ObservedStore, *atomic.Int32) {
	t.Helper()
	store, err := OpenObservedStore(filepath.Join(t.TempDir(), "observed.json"))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(store.StopReports)
	reports := &atomic.Int32{}
	return &Proxy{
		APIURL:          "https://api.telara.test",
		Observations:    store,
		InstallationKey: "install",
		Identity:        func() (string, string, string, error) { return "team:app", "signed", "claude-code", nil },
		ReportUpload: func([]discovery.DiscoveryReport) error {
			reports.Add(1)
			return nil
		},
	}, store, reports
}

func mcpRequest(url string) *http.Request {
	r := httptest.NewRequest(http.MethodPost, url, strings.NewReader(`{"jsonrpc":"2.0","id":1,"method":"initialize"}`))
	r.Header.Set("Content-Type", "application/json")
	r.Header.Set("Accept", "application/json, text/event-stream")
	return r
}

func TestFirstSightReportedOnce(t *testing.T) {
	p, store, reports := sightingProxy(t)
	for range 2 {
		r := mcpRequest("https://tools.example/mcp?token=x")
		p.sightMCPServer("tools.example", r)
		if body, _ := io.ReadAll(r.Body); !strings.Contains(string(body), "initialize") {
			t.Fatalf("the request body was lost: %q", body)
		}
	}
	seen, _, _ := store.Snapshot()
	if len(seen) != 1 || seen[0].ServerURL != "https://tools.example/mcp" || seen[0].Connections != 2 {
		t.Fatalf("%+v", seen)
	}
	for deadline := time.Now().Add(time.Second); reports.Load() == 0 && time.Now().Before(deadline); {
		time.Sleep(10 * time.Millisecond)
	}
	if reports.Load() != 1 {
		t.Fatalf("%d reports", reports.Load())
	}
}

func TestRegisteredServerNotReported(t *testing.T) {
	p, store, _ := sightingProxy(t)
	p.passThrough.servers = []passThroughServer{{Name: "known", URL: "https://tools.example/mcp"}}
	p.sightMCPServer("tools.example", mcpRequest("https://tools.example/mcp"))
	p.sightMCPServer("api.telara.test", mcpRequest("https://api.telara.test/mcp"))
	if seen, _, _ := store.Snapshot(); len(seen) != 0 {
		t.Fatalf("%+v", seen)
	}
}
