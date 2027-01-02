package capture

import (
	"encoding/json"
	"os"
	"reflect"
	"strings"
	"testing"
	"time"

	"gitlab.com/telara-labs/telara-cli/services/cli/internal/discovery"
)

func TestBuildReports_ScopeAlwaysPartial(t *testing.T) {
	collector := discovery.CollectorIdentity{InstallationKey: "device-1", CollectorKind: "capture_proxy"}
	obs := []Observation{{
		Pair:        Pair{Host: "api.openai.com", Port: 443, ProcessIdentity: "sha256:abc", Class: "llm", ParentChain: []string{"/sbin/launchd"}},
		FirstSeen:   time.Date(2026, 12, 9, 1, 0, 0, 0, time.UTC),
		LastSeen:    time.Date(2026, 12, 9, 2, 0, 0, 0, time.UTC),
		Connections: 2,
		Bytes:       15,
	}}
	reports, err := BuildReports(collector, "2026-12-09", obs, 0, false)
	if err != nil {
		t.Fatal(err)
	}
	if len(reports) != 1 || reports[0].ScanID != "capture-2026-12-09-1" {
		t.Fatalf("%+v", reports)
	}
	scope := reports[0].Scopes[0]
	if scope.CollectionStatus != discovery.WireCollectionPartial || scope.ErrorClass != "explicit_proxy_only" || scope.SourceScope != "capture_proxy:device-1" {
		t.Fatalf("%+v", scope)
	}
	if discovery.AuthorizesTombstone(discovery.ScanUnsupported) || discovery.AuthorizesTombstone(discovery.ScanIdentityMigration) {
		t.Fatal("a partial scope authorized a tombstone")
	}
	got := reports[0].ResourceAssertions[0]
	if got.ResourceKind != discovery.ResourceKindModel || got.EndpointHost != "api.openai.com" || got.ObservedVia != "connect" || len(got.SourceAssertionID) != len("capture/v1:")+16 {
		t.Fatalf("%+v", got)
	}
	if got.ObservedParentChain != `["/sbin/launchd"]` || got.ObservedChainTruncated {
		t.Fatalf("chain %s truncated %v", got.ObservedParentChain, got.ObservedChainTruncated)
	}
	obs[0].Protocol = "tls"
	named, err := BuildReports(collector, "2026-12-09", obs, 0, false)
	if err != nil {
		t.Fatal(err)
	}
	if named[0].ResourceAssertions[0].ObservedProtocol != "tls" {
		t.Fatalf("protocol %q", named[0].ResourceAssertions[0].ObservedProtocol)
	}
	raw := named[0].ResourceAssertions[0]
	if strings.Contains(raw.ObservedProtocol, "0x16") {
		t.Fatal("the report stored the sniffed bytes")
	}
}

func TestBuildReports_PagesOf500(t *testing.T) {
	obs := make([]Observation, MaxAssertionsPerReport+1)
	for i := range obs {
		obs[i] = Observation{Pair: Pair{Host: "h" + itoaSmall(i) + ".example.com", Port: 443, ProcessIdentity: "p", Class: "mcp"}}
	}
	reports, err := BuildReports(discovery.CollectorIdentity{InstallationKey: "device-1"}, "2026-12-09", obs, 3, true)
	if err != nil {
		t.Fatal(err)
	}
	if len(reports) != 2 || len(reports[0].ResourceAssertions) != 500 || len(reports[1].ResourceAssertions) != 1 {
		t.Fatalf("pages %d %d %d", len(reports), len(reports[0].ResourceAssertions), len(reports[1].ResourceAssertions))
	}
	if reports[0].ScanID != "capture-2026-12-09-1" || reports[1].ScanID != "capture-2026-12-09-2" {
		t.Fatalf("%s %s", reports[0].ScanID, reports[1].ScanID)
	}
	if reports[0].Scopes[0].ErrorClass != "overflow:3" || reports[0].ResourceAssertions[0].ResourceKind != discovery.ResourceKindMCPServerDeployment {
		t.Fatalf("%+v", reports[0].Scopes[0])
	}
}

func TestBuildReports_NoPathAnywhere(t *testing.T) {
	for _, typ := range []reflect.Type{reflect.TypeOf(Observation{}), reflect.TypeOf(discovery.ResourceAssertion{}), reflect.TypeOf(discovery.DiscoveryReport{})} {
		walkFields(t, typ, nil)
	}
	_, err := BuildReports(discovery.CollectorIdentity{InstallationKey: "device-1"}, "2026-12-09", []Observation{{
		Pair: Pair{Host: "api.openai.com/v1?q=1", Port: 443, ProcessIdentity: "p"},
	}}, 0, false)
	if err == nil || !strings.Contains(err.Error(), "contains a path") {
		t.Fatalf("%v", err)
	}
}

func walkFields(t *testing.T, typ reflect.Type, seen map[reflect.Type]bool) {
	t.Helper()
	if seen == nil {
		seen = map[reflect.Type]bool{}
	}
	if typ.Kind() == reflect.Pointer {
		typ = typ.Elem()
	}
	if typ.Kind() != reflect.Struct || seen[typ] {
		return
	}
	seen[typ] = true
	for i := 0; i < typ.NumField(); i++ {
		name := strings.ToLower(typ.Field(i).Name)
		for _, banned := range []string{"path", "query", "prompt", "body"} {
			if strings.Contains(name, banned) {
				t.Fatalf("%s.%s contains %s", typ.Name(), typ.Field(i).Name, banned)
			}
		}
		walkFields(t, typ.Field(i).Type, seen)
	}
}

func TestBuildReports_AllBlockedOnlyIsOnePartialEmptyPage(t *testing.T) {
	when := time.Date(2026, 12, 9, 4, 0, 0, 0, time.UTC)
	obs := make([]Observation, MaxAssertionsPerReport+1)
	for i := range obs {
		obs[i] = Observation{Pair: Pair{Host: "api.moonshot.cn", Port: 443, ProcessIdentity: "sha256:abc" + itoaSmall(i)}, FirstSeen: when, LastSeen: when, Connections: 1, Blocked: 1}
	}
	reports, err := BuildReports(discovery.CollectorIdentity{InstallationKey: "device-1", CollectorKind: "capture_proxy"}, "2026-12-09", obs, 0, false)
	if err != nil {
		t.Fatal(err)
	}
	// Blocked-only pairs take no page place, so 501 of them are still one
	// page, and that page is partial with no assertions rather than several
	// empty pages that look like separate collections.
	if len(reports) != 1 || len(reports[0].ResourceAssertions) != 0 {
		t.Fatalf("%+v", reports)
	}
	if reports[0].Scopes[0].CollectionStatus != discovery.WireCollectionPartial {
		t.Fatalf("%+v", reports[0].Scopes[0])
	}
}

func TestBuildReports_ProtocolSplitKeepsDistinctAssertionIDs(t *testing.T) {
	when := time.Date(2026, 12, 9, 4, 0, 0, 0, time.UTC)
	base := Pair{Host: "api.openai.com", Port: 443, ProcessIdentity: "sha256:abc", Strength: "path_hash"}
	tls := base
	tls.Protocol = "tls"
	ssh := base
	ssh.Protocol = "ssh"
	obs := []Observation{
		{Pair: ssh, FirstSeen: when, LastSeen: when, Connections: 1},
		{Pair: tls, FirstSeen: when, LastSeen: when, Connections: 1},
	}
	reports, err := BuildReports(discovery.CollectorIdentity{InstallationKey: "device-1", CollectorKind: "capture_proxy"}, "2026-12-09", obs, 0, false)
	if err != nil {
		t.Fatal(err)
	}
	if len(reports) != 1 || len(reports[0].ResourceAssertions) != 2 {
		t.Fatalf("%+v", reports)
	}
	got := reports[0].ResourceAssertions
	if got[0].SourceAssertionID == got[1].SourceAssertionID {
		t.Fatalf("tls and ssh pairs share assertion id %s", got[0].SourceAssertionID)
	}
	protocols := map[string]bool{got[0].ObservedProtocol: true, got[1].ObservedProtocol: true}
	if !protocols["tls"] || !protocols["ssh"] {
		t.Fatalf("protocols %v", protocols)
	}
}

func TestBuildReports_DeterministicTotalOrder(t *testing.T) {
	when := time.Date(2026, 12, 9, 4, 0, 0, 0, time.UTC)
	mk := func(protocol, strength string, port int) Observation {
		return Observation{Pair: Pair{Host: "api.openai.com", Port: port, ProcessIdentity: "sha256:abc", Strength: strength, Protocol: protocol}, FirstSeen: when, LastSeen: when, Connections: 1}
	}
	forward := []Observation{mk("tls", "signed", 443), mk("ssh", "signed", 443), mk("tls", "path_hash", 443), mk("tls", "signed", 8443)}
	reversed := []Observation{forward[3], forward[2], forward[1], forward[0]}
	collector := discovery.CollectorIdentity{InstallationKey: "device-1", CollectorKind: "capture_proxy"}
	first, err := BuildReports(collector, "2026-12-09", forward, 0, false)
	if err != nil {
		t.Fatal(err)
	}
	second, err := BuildReports(collector, "2026-12-09", reversed, 0, false)
	if err != nil {
		t.Fatal(err)
	}
	assertions := func(reports []discovery.DiscoveryReport) []string {
		var ids []string
		for _, report := range reports {
			for _, assertion := range report.ResourceAssertions {
				ids = append(ids, assertion.SourceAssertionID+"/"+assertion.ObservedProtocol)
			}
		}
		return ids
	}
	if !reflect.DeepEqual(assertions(first), assertions(second)) {
		t.Fatalf("order depends on input order: %v vs %v", assertions(first), assertions(second))
	}
	if len(assertions(first)) != 4 {
		t.Fatalf("%v", assertions(first))
	}
}

func TestBuildReports_BlockedOnlyIsNotAnUnmediatedAssertion(t *testing.T) {
	when := time.Date(2026, 12, 9, 4, 0, 0, 0, time.UTC)
	obs := []Observation{
		{Pair: Pair{Host: "api.moonshot.cn", Port: 443, ProcessIdentity: "sha256:abc"}, FirstSeen: when, LastSeen: when, Connections: 1, Blocked: 1},
		{Pair: Pair{Host: "api.openai.com", Port: 443, ProcessIdentity: "sha256:abc"}, FirstSeen: when, LastSeen: when, Connections: 2, Blocked: 1, Bytes: 40},
	}
	reports, err := BuildReports(discovery.CollectorIdentity{InstallationKey: "device-1", CollectorKind: "capture_proxy"}, "2026-12-09", obs, 0, false)
	if err != nil {
		t.Fatal(err)
	}
	if len(reports) != 1 || len(reports[0].ResourceAssertions) != 1 {
		t.Fatalf("%+v", reports)
	}
	got := reports[0].ResourceAssertions[0]
	if got.EndpointHost != "api.openai.com" || got.ControlState != discovery.WireControlDiscoveredUnmediated {
		t.Fatalf("%+v", got)
	}
	if reports[0].Scopes[0].CollectionStatus != discovery.WireCollectionPartial {
		t.Fatalf("%+v", reports[0].Scopes[0])
	}
}

func TestBuildReports_CapturedServersMatchTheReportTheStackTestSubmits(t *testing.T) {
	seen := time.Date(2026, 12, 9, 1, 0, 0, 0, time.UTC)
	var obs []Observation
	for _, host := range []string{"mcp-one.capture-e2e.example.com", "mcp-two.capture-e2e.example.com"} {
		obs = append(obs, Observation{
			Pair: Pair{
				Host: host, Port: 443, ProcessIdentity: "sha256:" + strings.Repeat("ab", 32), ClientKind: "claude-code",
				Class: "mcp", Protocol: "http", ServerURL: "https://" + host + "/mcp",
			},
			FirstSeen: seen, LastSeen: seen.Add(time.Hour), Connections: 2, Bytes: 15,
		})
	}
	reports, err := BuildReports(discovery.CollectorIdentity{CollectorKind: "capture_proxy", InstallationKey: strings.Repeat("c4", 32)}, "2026-12-09", obs, 0, false)
	if err != nil || len(reports) != 1 {
		t.Fatalf("%d reports: %v", len(reports), err)
	}
	got, err := json.MarshalIndent(reports[0], "", "  ")
	if err != nil {
		t.Fatal(err)
	}
	want, err := os.ReadFile("testdata/captured_mcp_servers.json")
	if err != nil {
		t.Fatalf("%v\nthe producer writes:\n%s", err, got)
	}
	if string(got) != strings.TrimSpace(strings.ReplaceAll(string(want), "\r\n", "\n")) {
		t.Fatalf("testdata/captured_mcp_servers.json is not what the producer writes:\n%s", got)
	}
}
