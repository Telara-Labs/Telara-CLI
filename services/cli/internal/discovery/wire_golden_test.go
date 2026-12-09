package discovery

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"flag"
	"os"
	"path/filepath"
	"testing"
)

// TENG-4300 DI-24. The CLI report is decoded by the Gateway from JSON into a
// struct that module re-declares, because the two modules cannot import each
// other. Nothing but a real payload shows they agree, and the Gateway's
// captured fixture predates skills, credential bindings, tap refs and managed
// policy fields. This test pins what BuildReport emits TODAY, for every kind of
// assertion, as testdata/wire/cli_report_current.json. The same bytes are
// checked in at telara-middleware services/Gateway/src/testdata/cli_report_current.json
// where the Gateway decodes them strictly and converts them to the proto. Both
// sides assert the same SHA-256, so changing the wire shape on either side fails
// a test until the other copy is replaced.
//
//	go test ./internal/discovery -run TestWireGolden -update-wire-golden
//
// writes the file (a test flag, not a configuration switch).
var updateWireGolden = flag.Bool("update-wire-golden", false, "rewrite testdata/wire/cli_report_current.json")

func wireGoldenReport() DiscoveryReport {
	results := []ConfigScanResult{
		{
			ClientFamily: "cursor", Scope: "global", PathClass: "user_home_dotfile", Status: ScanOK,
			Servers: []DiscoveredServer{
				{ServerName: "local-tool", Transport: TransportStdio, CommandIdentity: "npx", RawArgCount: 2, CredentialClass: CredentialEnvReferenced, CredentialHint: "API_KEY", ManagedDenied: true},
				{ServerName: "remote", Transport: TransportHTTP, EndpointHost: "mcp.example.com", CredentialClass: CredentialInline, CredentialHint: "Authorization"},
				{ServerName: "oauth-server", Transport: TransportHTTP, EndpointHost: "oauth.example.com", CredentialClass: CredentialOAuthManaged},
			},
			Skills: []DiscoveredSkill{{
				SkillName: "reviewer", Description: "Reviews diffs", ContentHash: "3f2b8c1d9a7e4f60112233445566778899aabbccddeeff00112233445566778",
				ReferencedFileCount: 3, HasExecutable: true, SourceLocationKey: "project:app",
			}},
		},
		{ClientFamily: "claude", Scope: "global", PathClass: "user_home_dotfile", Status: ScanParseFailed, ErrorClass: "json_parse"},
		{ClientFamily: "gemini", Scope: "global", PathClass: "user_home_dotfile", Status: ScanFileAbsent},
		{ClientFamily: "vscode", Scope: "global", PathClass: "managed_system", Status: ScanUnsupported, ErrorClass: "scope_unsupported"},
	}
	report := BuildReport(testCollector(), "scan-wire-golden", fixedStarted, fixedCompleted, results)
	AppendCredentialBindings(&report, []CredentialBinding{
		{Client: "claude-code", Server: "calendar", OAuthClientID: "client-123.apps.example.com", State: CredentialStatePresent, Locations: []string{"env.GOOGLE_REFRESH_TOKEN"}},
		{Client: "openai-codex", Server: "drive", OAuthClientID: "client-456.apps.example.com", State: CredentialStateQuarantined, Locations: []string{"env.TOKEN"}},
	}, true, fixedCompleted.UTC().Format("2006-01-02T15:04:05.999999999Z07:00"))
	return report
}

func TestWireGoldenMatchesWhatBuildReportEmits(t *testing.T) {
	raw, err := json.MarshalIndent(wireGoldenReport(), "", "  ")
	if err != nil {
		t.Fatal(err)
	}
	raw = append(raw, '\n')
	path := filepath.Join("testdata", "wire", "cli_report_current.json")
	if *updateWireGolden {
		if err := os.WriteFile(path, raw, 0o644); err != nil {
			t.Fatal(err)
		}
	}
	golden, err := os.ReadFile(path)
	if err != nil {
		t.Fatalf("%v (write it with -update-wire-golden)", err)
	}
	if string(golden) != string(raw) {
		t.Fatalf("BuildReport output differs from %s; if the wire shape changed on purpose, rewrite it with -update-wire-golden and copy it to the Gateway testdata", path)
	}
	sum := sha256.Sum256(golden)
	t.Logf("wire golden sha256 %s", hex.EncodeToString(sum[:]))
}

// wireGoldenSHA256 is the hash the Gateway's copy of this file must also carry
// (telara-middleware services/Gateway/src ai_estate_cli_wire_current_test.go).
func TestWireGoldenHashIsTheOneTheGatewayPins(t *testing.T) {
	golden, err := os.ReadFile(filepath.Join("testdata", "wire", "cli_report_current.json"))
	if err != nil {
		t.Fatal(err)
	}
	sum := sha256.Sum256(golden)
	if got := hex.EncodeToString(sum[:]); got != gatewayPinnedWireGoldenSHA256 {
		t.Fatalf("golden hash is %s but the Gateway pins %s; copy the file to the Gateway testdata and update both constants", got, gatewayPinnedWireGoldenSHA256)
	}
}

const gatewayPinnedWireGoldenSHA256 = "e78b2753c2211103e99d0d86d150b7ca58a1b7dee7c23ae954da1abc8ddd2a92"
