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
	sort.Slice(ordered, func(i, j int) bool {
		if ordered[i].Host != ordered[j].Host {
			return ordered[i].Host < ordered[j].Host
		}
		if ordered[i].ProcessIdentity != ordered[j].ProcessIdentity {
			return ordered[i].ProcessIdentity < ordered[j].ProcessIdentity
		}
		return ordered[i].Port < ordered[j].Port
	})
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
	if len(ordered) == 0 {
		return []discovery.DiscoveryReport{oneReport(collector, day, 1, scope, nil)}, nil
	}
	var reports []discovery.DiscoveryReport
	for start, page := 0, 1; start < len(ordered); start, page = start+MaxAssertionsPerReport, page+1 {
		end := start + MaxAssertionsPerReport
		if end > len(ordered) {
			end = len(ordered)
		}
		assertions := make([]discovery.ResourceAssertion, 0, end-start)
		for _, item := range ordered[start:end] {
			assertion, ok := assertionFor(scope.SourceScope, item)
			if !ok {
				continue
			}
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
	sum := sha256.Sum256([]byte(item.Host + "|" + item.ProcessIdentity))
	kind := discovery.ResourceKindModel
	if item.Class == "mcp" {
		kind = discovery.ResourceKindMCPServerDeployment
	}
	return discovery.ResourceAssertion{
		SourceScope:             scope,
		SourceAssertionID:       "capture/v1:" + hex.EncodeToString(sum[:])[:16],
		ProviderNamespace:       "capture_proxy",
		ResourceKind:            kind,
		ServerName:              item.Host,
		Transport:               "connect",
		EndpointHost:            item.Host,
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
