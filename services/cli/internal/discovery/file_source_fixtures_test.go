package discovery

import (
	"encoding/json"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"testing"
)

// TENG-4300 DI-03 / DI-04 for discover:file sources.
//
// Every source in the CLI file-source registry must have a fixture under
// testdata/file_sources and the real scanner must read it end to end: parse
// the file, find the declared items_path, resolve every server's identity and
// emit both servers. The registry is derived at test time (fileSources()), so
// a new source without a fixture fails here, loudly, listing the sources.
//
// The fixtures are AUTHORED from each client's documented config shape. They
// are not recordings of a real machine. provenance.json states that for every
// file and the test refuses a fixture without it, so nobody mistakes one for
// a capture.
const fileSourceProvenance = "authored from documented config shape, not a recorded file from a real machine"

// fileSourceFixtureLedger lists registry sources that have no fixture. It may
// only shrink. It is empty today; a stale entry fails the test.
var fileSourceFixtureLedger = map[string]string{}

type fileSourceProvenanceEntry struct {
	DocumentedFormat string `json:"documented_format"`
	Provenance       string `json:"provenance"`
}

func fileSourceKey(src catalogFileSource) string {
	return src.IntegrationName + "__" + src.Scope
}

func TestEveryFileSourceHasADocumentedShapeFixtureTheScannerReads(t *testing.T) {
	dir, err := filepath.Abs(filepath.Join("testdata", "file_sources"))
	if err != nil {
		t.Fatal(err)
	}
	rawProv, err := os.ReadFile(filepath.Join(dir, "provenance.json"))
	if err != nil {
		t.Fatalf("provenance sidecar: %v", err)
	}
	var prov map[string]fileSourceProvenanceEntry
	if err := json.Unmarshal(rawProv, &prov); err != nil {
		t.Fatalf("provenance sidecar: %v", err)
	}
	entries, err := os.ReadDir(dir)
	if err != nil {
		t.Fatal(err)
	}
	onDisk := map[string]bool{}
	for _, e := range entries {
		if e.Name() != "provenance.json" {
			onDisk[e.Name()] = true
		}
	}

	// Registry, with the vendor path override cleared so the path set is the
	// declared one.
	t.Setenv("CLINE_MCP_SETTINGS_PATH", "")
	t.Setenv("XDG_CONFIG_HOME", "")
	sources, err := fileSources()
	if err != nil {
		t.Fatal(err)
	}

	used := map[string]bool{}
	var missing []string
	for _, src := range sources {
		key := fileSourceKey(src)
		ext := filepath.Ext(src.ConfigPaths[0])
		name := key + ext
		if _, ledgered := fileSourceFixtureLedger[key]; ledgered {
			if onDisk[name] {
				t.Errorf("ledger entry %s is stale: a fixture now exists, remove it from fileSourceFixtureLedger", key)
			}
			continue
		}
		if !onDisk[name] {
			missing = append(missing, name)
			continue
		}
		used[name] = true
		entry, ok := prov[name]
		if !ok || entry.Provenance != fileSourceProvenance || entry.DocumentedFormat == "" {
			t.Errorf("fixture %s needs a provenance.json entry reading %q and a documented_format", name, fileSourceProvenance)
		}

		t.Run(key, func(t *testing.T) {
			data, err := os.ReadFile(filepath.Join(dir, name))
			if err != nil {
				t.Fatal(err)
			}
			home, cwd := t.TempDir(), t.TempDir()
			t.Setenv("HOME", home)
			t.Chdir(cwd)
			scan := src
			scan.ConfigPaths = append([]string(nil), src.ConfigPaths...)
			dest := resolveConfigPath(src.ConfigPaths[0])
			if strings.HasPrefix(dest, "/Library") || filepath.IsAbs(src.ConfigPaths[0]) {
				// Managed locations are machine-wide absolute paths a test cannot
				// write. Only the location is redirected; the parse path is real.
				dest = filepath.Join(cwd, "managed"+ext)
				scan.ConfigPaths = []string{dest}
			}
			if err := os.MkdirAll(filepath.Dir(dest), 0o755); err != nil {
				t.Fatal(err)
			}
			if err := os.WriteFile(dest, data, 0o600); err != nil {
				t.Fatal(err)
			}
			result := scanCatalogSource(scan)
			want := ScanOK
			if len(scan.ConfigPaths) > 1 && !scan.LocationKeyed {
				want = ScanIdentityMigration
			}
			if result.Status != want || result.DroppedRecords != 0 {
				t.Fatalf("status=%s class=%s dropped=%d, want %s with no dropped records", result.Status, result.ErrorClass, result.DroppedRecords, want)
			}
			byName := map[string]DiscoveredServer{}
			for _, s := range result.Servers {
				byName[s.ServerName] = s
			}
			if len(result.Servers) != 2 || len(byName) != 2 {
				t.Fatalf("want exactly the 2 fixture servers, got %+v", result.Servers)
			}
			gh, remote := byName["github"], byName["remote-docs"]
			if gh.Transport != "stdio" || gh.CommandIdentity != "stdio:@modelcontextprotocol/server-github" {
				t.Errorf("stdio server mapped wrongly: %+v", gh)
			}
			if remote.Transport != "http" || remote.EndpointHost != "https://mcp.example.com" {
				t.Errorf("remote server mapped wrongly: %+v", remote)
			}
			var hasConfigRecord bool
			for _, rec := range result.records {
				if rec.Kind == "mcp_client_configuration" && rec.Fields["client"] == src.ClientID && rec.Fields["scope"] == src.Scope {
					hasConfigRecord = true
				}
			}
			if !hasConfigRecord {
				t.Errorf("no mcp_client_configuration record carrying client=%s scope=%s", src.ClientID, src.Scope)
			}
		})
	}
	if len(missing) > 0 {
		sort.Strings(missing)
		t.Errorf("%d file sources have no fixture and are not on the ledger: %v", len(missing), missing)
	}
	for name := range onDisk {
		if !used[name] {
			t.Errorf("fixture %s matches no registry source", name)
		}
	}
	for name := range prov {
		if !onDisk[name] {
			t.Errorf("provenance entry %s has no fixture file", name)
		}
	}
}
