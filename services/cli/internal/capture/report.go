package capture

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"sort"
	"time"

	"gitlab.com/telara-labs/telara-cli/services/cli/internal/discovery"
)

// MaxAssertionsPerReport is the largest page of one capture report.
const MaxAssertionsPerReport = 500

// BuildReports turns stored observations into partial discovery reports.
// A partial scope never licenses a tombstone. A host that contains a path or
// a query is an error, and no report is returned.
func BuildReports(collector discovery.CollectorIdentity, day string, obs []Observation, dropped int, overflow bool) ([]discovery.DiscoveryReport, error) {
	if collector.InstallationKey == "" {
		return nil, fmt.Errorf("capture report has no installation key")
	}
	if day == "" {
		return nil, fmt.Errorf("capture report has no day")
	}
	ordered := append([]Observation(nil), obs...)
	sort.Slice(ordered, func(i, j int) bool { return lessObservation(ordered[i], ordered[j]) })
	for _, item := range ordered {
		if stringsContainPath(item.Host) {
			return nil, fmt.Errorf("capture report host %q contains a path", item.Host)
		}
	}
	errorClass := "explicit_proxy_only"
	if overflow {
		errorClass = fmt.Sprintf("overflow:%d", dropped)
	}
	scope := discovery.CollectionScope{
		SourceScope:       "capture_proxy:" + collector.InstallationKey,
		ProviderNamespace: "capture_proxy",
		CollectionStatus:  discovery.WireCollectionPartial,
		ErrorClass:        errorClass,
	}
	// A blocked-only pair is not an unmediated assertion, so it never
	// takes a place on a page. Filtering first keeps every emitted page
	// except possibly the last at the page size, instead of emitting
	// short or empty pages whose size says nothing about the estate.
	var reportable []Observation
	for _, item := range ordered {
		if _, ok := assertionFor(scope.SourceScope, item); ok {
			reportable = append(reportable, item)
		}
	}
	if len(reportable) == 0 {
		return []discovery.DiscoveryReport{oneReport(collector, day, 1, scope, nil)}, nil
	}
	var reports []discovery.DiscoveryReport
	for start, page := 0, 1; start < len(reportable); start, page = start+MaxAssertionsPerReport, page+1 {
		end := start + MaxAssertionsPerReport
		if end > len(reportable) {
			end = len(reportable)
		}
		assertions := make([]discovery.ResourceAssertion, 0, end-start)
		for _, item := range reportable[start:end] {
			assertion, _ := assertionFor(scope.SourceScope, item)
			assertions = append(assertions, assertion)
		}
		reports = append(reports, oneReport(collector, day, page, scope, assertions))
	}
	return reports, nil
}

func oneReport(collector discovery.CollectorIdentity, day string, page int, scope discovery.CollectionScope, assertions []discovery.ResourceAssertion) discovery.DiscoveryReport {
	when := day + "T00:00:00Z"
	return discovery.DiscoveryReport{
		SchemaVersion:         discovery.ReportSchemaVersion,
		Collector:             collector,
		ScanID:                fmt.Sprintf("capture-%s-%d", day, page),
		CollectionStartedAt:   when,
		CollectionCompletedAt: when,
		Scopes:                []discovery.CollectionScope{scope},
		ResourceAssertions:    assertions,
	}
}

func assertionFor(scope string, item Observation) (discovery.ResourceAssertion, bool) {
	// A host whose every connection was refused was not reached outside Telara.
	if item.Connections > 0 && item.Blocked >= item.Connections {
		return discovery.ResourceAssertion{}, false
	}
	// The assertion id covers the whole pair identity. Two pairs for one
	// host and process that differ only in port, strength, client kind, or
	// sniffed protocol are two observations, and giving them one id would
	// make the second look like a duplicate of the first at ingest.
	sum := sha256.Sum256([]byte(pairKey(item.Pair)))
	kind := discovery.ResourceKindModel
	if item.Class == "mcp" {
		kind = discovery.ResourceKindMCPServerDeployment
	}
	transport := "connect"
	if item.ServerURL != "" {
		transport = "http"
	}
	return discovery.ResourceAssertion{
		SourceScope:             scope,
		SourceAssertionID:       "capture/v1:" + hex.EncodeToString(sum[:])[:16],
		ProviderNamespace:       "capture_proxy",
		ResourceKind:            kind,
		ServerName:              item.Host,
		Transport:               transport,
		EndpointHost:            item.Host,
		EndpointIdentity:        item.ServerURL,
		CredentialClass:         discovery.WireCredentialUnknown,
		ControlState:            discovery.WireControlDiscoveredUnmediated,
		ObservedAt:              item.LastSeen.UTC().Format(time.RFC3339),
		ObservedProcessIdentity: item.ProcessIdentity,
		ObservedProcessStrength: item.Strength,
		ObservedClientKind:      item.ClientKind,
		ObservedFirstSeen:       item.FirstSeen.UTC().Format(time.RFC3339),
		ObservedLastSeen:        item.LastSeen.UTC().Format(time.RFC3339),
		ObservedConnections:     item.Connections,
		ObservedBytes:           item.Bytes,
		ObservedPort:            item.Port,
		ObservedVia:             "connect",
		ObservedParentChain:     parentChainText(item.ParentChain),
		ObservedChainTruncated:  item.ChainTruncated,
		ObservedProtocol:        item.Protocol,
	}, true
}

func parentChainText(chain []string) string {
	if len(chain) == 0 {
		return ""
	}
	body, err := json.Marshal(chain)
	if err != nil {
		return ""
	}
	return string(body)
}
