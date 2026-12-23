package discovery

import (
	"fmt"
	"sort"
	"strings"
	"time"
)

// ReportSchemaVersion identifies the wire shape below. The gateway converts a
// report into the AIEstateDiscoveryReport protobuf; this package deliberately
// does NOT depend on telara-proto so the CLI stays a small, dependency-light
// binary that ships to employee machines.
const ReportSchemaVersion = "ai-estate-discovery-report/v1"

// Credential class values on the wire. These mirror proto
// AIEstateCredentialClass by name so the gateway conversion is a total mapping
// with no defaulting. An unrecognised value must be rejected, never coerced to
// NONE — "unknown" and "absent" are different facts.
const (
	WireCredentialUnspecified   = "AI_ESTATE_CREDENTIAL_CLASS_UNSPECIFIED"
	WireCredentialNone          = "AI_ESTATE_CREDENTIAL_CLASS_NONE"
	WireCredentialInline        = "AI_ESTATE_CREDENTIAL_CLASS_INLINE"
	WireCredentialEnvReferenced = "AI_ESTATE_CREDENTIAL_CLASS_ENV_REFERENCED"
	WireCredentialOAuthManaged  = "AI_ESTATE_CREDENTIAL_CLASS_OAUTH_MANAGED"
	WireCredentialUnknown       = "AI_ESTATE_CREDENTIAL_CLASS_UNKNOWN"
)

// Collection status values, mirroring proto AIEstateCollectionStatus. Only
// COMPLETE may ever license a tombstone downstream.
const (
	WireCollectionComplete = "AI_ESTATE_COLLECTION_STATUS_COMPLETE"
	WireCollectionPartial  = "AI_ESTATE_COLLECTION_STATUS_PARTIAL"
	WireCollectionFailed   = "AI_ESTATE_COLLECTION_STATUS_FAILED"
)

// Control state values, mirroring proto AIEstateControlState.
//
// A discovery report may only make a DISCOVERY claim about control. Finding a
// configuration on disk establishes that it exists and where it points; it says
// nothing about whether any call through it was actually mediated. So the
// collector emits DISCOVERED_UNMEDIATED or DISCOVERED_MANAGED and never
// MEDIATED_ENFORCED — that is a runtime claim backed by an observed call, and
// only the gateway can make it.
const (
	WireControlDiscoveredUnmediated = "AI_ESTATE_CONTROL_STATE_DISCOVERED_UNMEDIATED"
	WireControlDiscoveredManaged    = "AI_ESTATE_CONTROL_STATE_DISCOVERED_MANAGED"
)

// Resource kinds carried on an assertion. An agent skill is a distinct kind, not
// an MCP configuration with different fields: it has no endpoint, no credential
// and no transport, and conflating the two would let skill counts silently
// inflate MCP coverage.
const (
	ResourceKindMCPClientConfiguration = "AI_ESTATE_RESOURCE_KIND_MCP_CLIENT_CONFIGURATION"
	ResourceKindAgentSkill             = "AI_ESTATE_RESOURCE_KIND_AGENT_SKILL"
	// ResourceKindCredentialBinding is an OAuth client's credential written
	// in plain text on this device (TENG-3921, credential strips). Its
	// serverName is the OAuth client id; the value itself is never reported.
	ResourceKindCredentialBinding = "AI_ESTATE_RESOURCE_KIND_CREDENTIAL_BINDING"
	// ResourceKindModel is an AI host seen through the capture proxy. It is
	// not an MCP server.
	ResourceKindModel = "AI_ESTATE_RESOURCE_KIND_MODEL"
	// ResourceKindMCPServerDeployment is an MCP host seen through the capture
	// proxy.
	ResourceKindMCPServerDeployment = "AI_ESTATE_RESOURCE_KIND_MCP_SERVER_DEPLOYMENT"
	ResourceKindLogicalAgent        = "AI_ESTATE_RESOURCE_KIND_LOGICAL_AGENT"
)

// CollectorIdentity describes the reporting collector. The gateway overrides
// ReportedPrincipalID with the authenticated CLI token's user; a collector
// cannot assert evidence on behalf of someone else without explicit delegation.
type CollectorIdentity struct {
	CollectorKind       string `json:"collectorKind"`
	CollectorVersion    string `json:"collectorVersion"`
	InstallationKey     string `json:"installationKey"`
	ReportedPrincipalID string `json:"reportedPrincipalId,omitempty"`
	DeviceLabelClass    string `json:"deviceLabelClass,omitempty"`
	NonHumanPrincipal   bool   `json:"nonHumanPrincipal"`
}

// CollectionScope reports one (client, scope) boundary that the scan ATTEMPTED,
// including boundaries that turned out to be absent, unreadable or unsupported.
type CollectionScope struct {
	SourceScope       string `json:"sourceScope"`
	ProviderNamespace string `json:"providerNamespace"`
	PathClass         string `json:"pathClass,omitempty"`
	CollectionStatus  string `json:"collectionStatus"`
	ErrorClass        string `json:"errorClass,omitempty"`
}

// ResourceAssertion is one claim about one discovered MCP server, scoped to the
// configuration instance that produced it. The per-employee configuration
// instance and the deduplicated logical server are both required by the product
// contract, so the assertion carries the instance-level scope rather than
// collapsing to a bare server identity.
type ResourceAssertion struct {
	SourceScope       string `json:"sourceScope"`
	SourceAssertionID string `json:"sourceAssertionId"`
	ProviderNamespace string `json:"providerNamespace"`
	ResourceKind      string `json:"resourceKind"`
	ServerName        string `json:"serverName"`
	Transport         string `json:"transport"`
	EndpointHost      string `json:"endpointHost,omitempty"`
	EndpointIdentity  string `json:"endpointIdentity,omitempty"`
	CommandIdentity   string `json:"commandIdentity,omitempty"`
	ArgCount          int    `json:"argCount"`
	CredentialClass   string `json:"credentialClass"`
	CredentialKeyHint string `json:"credentialKeyHint,omitempty"`
	ControlState      string `json:"controlState"`
	ObservedAt        string `json:"observedAt"`

	// Skill fields, populated only for ResourceKindAgentSkill assertions. They
	// are additive and omitempty so an older gateway reading this wire shape
	// keeps working, and a skill assertion never has to borrow a field whose
	// name means something else.
	//
	// There is no body field. A skill's contents never leave the device — see
	// skills.go.
	SkillDescription    string `json:"skillDescription,omitempty"`
	ContentHash         string `json:"contentHash,omitempty"`
	TreeHash            string `json:"treeHash,omitempty"`
	ReferencedFileCount int    `json:"referencedFileCount,omitempty"`
	HasExecutable       bool   `json:"hasExecutable,omitempty"`
	// TapPrimitiveRef is set when the skill is an installed TAP primitive.
	TapPrimitiveRef string `json:"tapPrimitiveRef,omitempty"`
	// ManagedPolicyDenied: this device's managed MCP policy keeps the server
	// out, so taking it off this device is enforced (TENG-3921).
	ManagedPolicyDenied bool `json:"managedPolicyDenied,omitempty"`
	// Credential binding fields, set only on CREDENTIAL_BINDING assertions
	// (TENG-3921). CredentialState is "present" (the credential is printed
	// here) or "quarantined" (a scan took it out and keeps it locally).
	OAuthClientID   string `json:"oauthClientId,omitempty"`
	CredentialState string `json:"credentialState,omitempty"`
	// Observed fields are set only for capture-proxy traffic. There is no
	// path, query, prompt, or body field.
	ObservedProcessIdentity string `json:"observedProcessIdentity,omitempty"`
	ObservedProcessStrength string `json:"observedProcessStrength,omitempty"`
	ObservedClientKind      string `json:"observedClientKind,omitempty"`
	ObservedFirstSeen       string `json:"observedFirstSeen,omitempty"`
	ObservedLastSeen        string `json:"observedLastSeen,omitempty"`
	ObservedConnections     int    `json:"observedConnections,omitempty"`
	ObservedBytes           int64  `json:"observedBytes,omitempty"`
	ObservedPort            int    `json:"observedPort,omitempty"`
	ObservedVia             string `json:"observedVia,omitempty"`
	// ObservedParentChain is a JSON array of parent paths, nearest first.
	// It is not a header and it is not sent to a model provider.
	ObservedParentChain    string `json:"observedParentChain,omitempty"`
	ObservedChainTruncated bool   `json:"observedChainTruncated,omitempty"`
	// ObservedProtocol is tls, http, ssh, or unknown. It is a name, not bytes.
	ObservedProtocol string `json:"observedProtocol,omitempty"`
	ProcessSigner    string `json:"processSigner,omitempty"`
	LocalGuard       string `json:"localGuard,omitempty"`
	LocalGuardReason string `json:"localGuardReason,omitempty"`
}

// DiscoveryReport is the unit the collector submits. It is idempotent on
// (tenant, collector, scanId).
type DiscoveryReport struct {
	SchemaVersion         string              `json:"schemaVersion"`
	Collector             CollectorIdentity   `json:"collector"`
	ScanID                string              `json:"scanId"`
	CollectionStartedAt   string              `json:"collectionStartedAt"`
	CollectionCompletedAt string              `json:"collectionCompletedAt"`
	Scopes                []CollectionScope   `json:"scopes"`
	ResourceAssertions    []ResourceAssertion `json:"resourceAssertions"`
}

// wireCredentialClass maps a scanner classification onto its wire name. It is
// total by construction: an unhandled class becomes UNKNOWN rather than NONE,
// because reporting "no credential" for something we failed to classify would
// understate exposure.
func wireCredentialClass(c CredentialClass) string {
	switch c {
	case CredentialNone:
		return WireCredentialNone
	case CredentialInline:
		return WireCredentialInline
	case CredentialEnvReferenced:
		return WireCredentialEnvReferenced
	case CredentialOAuthManaged:
		return WireCredentialOAuthManaged
	case CredentialUnknown:
		return WireCredentialUnknown
	default:
		return WireCredentialUnknown
	}
}

// wireCollectionStatus maps a scan outcome onto its wire name.
//
// Only ScanOK is COMPLETE. ScanFileAbsent is also COMPLETE and that is
// deliberate: we successfully determined the file is not there, which is a
// real, complete answer for that scope and may legitimately retire a
// previously-seen configuration. ScanParseFailed and ScanPermissionDenied are
// FAILED — we learned nothing, and must not be allowed to retire anything.
// ScanUnsupported is PARTIAL: the scope exists but we cannot cover it.
func wireCollectionStatus(s ScanStatus) string {
	switch s {
	case ScanOK, ScanFileAbsent:
		return WireCollectionComplete
	case ScanParseFailed, ScanPermissionDenied:
		return WireCollectionFailed
	case ScanUnsupported, ScanIdentityMigration:
		return WireCollectionPartial
	default:
		return WireCollectionFailed
	}
}

// AuthorizesTombstone reports whether a scope's status may retire assets that
// were previously seen in that scope and are absent now. Exposed so callers
// cannot re-derive this rule slightly differently somewhere else.
func AuthorizesTombstone(s ScanStatus) bool {
	return wireCollectionStatus(s) == WireCollectionComplete
}

const (
	LocalGuarded   = "guarded"
	LocalUnguarded = "unguarded"
)

type GuardState struct {
	Path, Server, Reason string
	Guarded              bool
}

func ApplyGuardStates(report *DiscoveryReport, results []ConfigScanResult, states []GuardState) {
	if report == nil {
		return
	}
	known := make(map[[2]string]GuardState, len(states))
	conflicting := map[[2]string]bool{}
	for _, s := range states {
		key := [2]string{s.Path, s.Server}
		if previous, ok := known[key]; ok && (previous.Guarded != s.Guarded || previous.Reason != s.Reason) {
			conflicting[key] = true
		}
		if s.Server != "" {
			known[key] = s
		}
	}
	for key := range conflicting {
		delete(known, key)
	}
	byAssertion := map[string]GuardState{}
	for _, result := range results {
		scopeKey := sourceScopeKey(result.ClientFamily, result.Scope)
		for _, server := range result.Servers {
			if state, ok := known[[2]string{server.configPath, server.ServerName}]; ok {
				byAssertion[serverAssertionID(scopeKey, server)] = state
			}
		}
	}
	for i := range report.ResourceAssertions {
		a := &report.ResourceAssertions[i]
		state, ok := byAssertion[a.SourceAssertionID]
		if !ok || a.ResourceKind != ResourceKindMCPClientConfiguration || a.ControlState == WireControlDiscoveredManaged {
			continue
		}
		if state.Guarded {
			a.LocalGuard = LocalGuarded
			continue
		}
		a.LocalGuard, a.LocalGuardReason = LocalUnguarded, state.Reason
		if a.LocalGuardReason == "" {
			a.LocalGuardReason = "guard not installed"
		}
	}
}

// sourceScopeKey builds the stable scope key for a client/scope pair.
func sourceScopeKey(clientFamily, scope string) string {
	return clientFamily + ":" + scope
}

// BuildReport converts scan results into a submittable report.
//
// Every scanned scope appears in Scopes, including failures and absences. A
// scope that produced nothing is REPORTED, never omitted: omission is
// indistinguishable from success downstream and would silently inflate
// coverage. Assertions are only emitted for scopes that actually parsed, so a
// failed scope contributes coverage loss without contributing phantom absence.
func BuildReport(
	collector CollectorIdentity,
	scanID string,
	startedAt, completedAt time.Time,
	results []ConfigScanResult,
) DiscoveryReport {
	report := DiscoveryReport{
		SchemaVersion:         ReportSchemaVersion,
		Collector:             collector,
		ScanID:                scanID,
		CollectionStartedAt:   startedAt.UTC().Format(time.RFC3339Nano),
		CollectionCompletedAt: completedAt.UTC().Format(time.RFC3339Nano),
		Scopes:                make([]CollectionScope, 0, len(results)),
		ResourceAssertions:    make([]ResourceAssertion, 0),
	}

	observedAt := completedAt.UTC().Format(time.RFC3339Nano)

	for _, result := range results {
		scopeKey := sourceScopeKey(result.ClientFamily, result.Scope)

		report.Scopes = append(report.Scopes, CollectionScope{
			SourceScope:       scopeKey,
			ProviderNamespace: result.ClientFamily,
			PathClass:         result.PathClass,
			CollectionStatus:  wireCollectionStatus(result.Status),
			ErrorClass:        result.ErrorClass,
		})

		// A scope we could not read tells us nothing about its contents. Any
		// servers on a non-OK result would be partial garbage, so they are not
		// promoted into assertions.
		if result.Status != ScanOK && result.Status != ScanIdentityMigration {
			continue
		}

		for _, skill := range result.Skills {
			// Skill metadata comes from untrusted local instruction text. Keep the
			// report useful without letting a phrase such as "sk-..." in a
			// frontmatter description make the server reject the whole machine's
			// inventory. The server remains fail-closed for any unsafe value that
			// reaches it; the collector withholds the optional description first.
			//
			// The same applies to a hand-authored directory name. A stable hash
			// derived alias preserves one skill assertion without exporting a
			// potentially secret-bearing name or using it in sourceAssertionId.
			skillName := safeSkillReportName(skill.SkillName, skill.ContentHash)
			report.ResourceAssertions = append(report.ResourceAssertions, ResourceAssertion{
				SourceScope: scopeKey,
				// Same instance-level identity rule as MCP configuration: two
				// employees running the same skill are two assertions. The
				// deduplicated logical skill is derivable from ContentHash, so
				// both units of accounting remain available without collapsing
				// per-person attribution here.
				SourceAssertionID: skillSourceAssertionID(scopeKey, skillName, skill.SourceLocationKey),
				ProviderNamespace: result.ClientFamily,
				ResourceKind:      ResourceKindAgentSkill,
				ServerName:        skillName,
				// A skill is loaded from local disk by the agent itself. It has
				// no transport and no endpoint, and saying "unknown" would
				// imply a network path we failed to classify.
				Transport:           TransportStdio,
				CredentialClass:     WireCredentialNone,
				SkillDescription:    safeSkillReportDescription(skill.Description),
				ContentHash:         skill.ContentHash,
				TreeHash:            skill.TreeHash,
				ReferencedFileCount: skill.ReferencedFileCount,
				HasExecutable:       skill.HasExecutable,
				TapPrimitiveRef:     skill.PrimitiveRef,
				// A skill found on disk is unmediated by construction: nothing
				// in its load path traverses Telara. ApplyManagedEndpoints
				// cannot upgrade it — it skips stdio assertions — and that is
				// correct rather than a gap.
				ControlState: WireControlDiscoveredUnmediated,
				ObservedAt:   observedAt,
			})
		}

		for _, server := range result.Servers {
			assertionID := serverAssertionID(scopeKey, server)
			report.ResourceAssertions = append(report.ResourceAssertions, ResourceAssertion{
				SourceScope: scopeKey,
				// Instance-level identity: the same logical server configured by
				// two employees must remain two assertions, so the scope is part
				// of the key rather than the server name alone.
				SourceAssertionID:   assertionID,
				ProviderNamespace:   result.ClientFamily,
				ResourceKind:        ResourceKindMCPClientConfiguration,
				ServerName:          server.ServerName,
				Transport:           server.Transport,
				EndpointHost:        server.EndpointHost,
				EndpointIdentity:    server.EndpointIdentity,
				CommandIdentity:     server.CommandIdentity,
				ArgCount:            server.RawArgCount,
				CredentialClass:     wireCredentialClass(server.CredentialClass),
				CredentialKeyHint:   server.CredentialHint,
				ManagedPolicyDenied: server.ManagedDenied,
				// Default. A configuration we merely found is unmediated until
				// something proves otherwise; ApplyManagedEndpoints upgrades the
				// ones that point at Telara. Defaulting to UNKNOWN instead would
				// make an unmanaged direct path indistinguishable from one we
				// simply failed to classify, which is the exact finding this
				// feature exists to surface.
				ControlState: WireControlDiscoveredUnmediated,
				ObservedAt:   observedAt,
			})
		}
	}

	// Deterministic ordering so a re-scan of unchanged config produces a
	// byte-identical report and downstream idempotency is exercisable.
	sort.Slice(report.Scopes, func(i, j int) bool {
		return report.Scopes[i].SourceScope < report.Scopes[j].SourceScope
	})
	sort.Slice(report.ResourceAssertions, func(i, j int) bool {
		return report.ResourceAssertions[i].SourceAssertionID < report.ResourceAssertions[j].SourceAssertionID
	})

	return report
}

func serverAssertionID(scopeKey string, server DiscoveredServer) string {
	id := fmt.Sprintf("%s|%s", scopeKey, server.ServerName)
	if server.sourceLocationKey != "" {
		id += "|" + server.sourceLocationKey
	}
	return id
}

// safeSkillReportDescription excludes optional prose that the service's
// defense-in-depth scanner would (correctly) refuse as credential-shaped. A
// report still contains the skill's hash and structure signals, so withholding
// a description never hides the existence of an installed skill.
func safeSkillReportDescription(description string) string {
	if aiEstateReportValueLooksSensitive(description) {
		return ""
	}
	return description
}

// safeSkillReportName keeps a hostile or accidentally secret-bearing directory
// name out of both the displayed property and the durable assertion identity.
// Hashes are already the logical-skill identity, so a deterministic alias does
// not merge distinct installed copies.
func safeSkillReportName(name, contentHash string) string {
	if !aiEstateReportValueLooksSensitive(name) {
		return name
	}
	const prefix = "sha256:"
	hash := strings.TrimPrefix(contentHash, prefix)
	if len(hash) > 12 {
		hash = hash[:12]
	}
	if hash == "" {
		return "redacted-skill"
	}
	return "redacted-skill-" + hash
}

func skillSourceAssertionID(scopeKey, skillName, sourceLocationKey string) string {
	if sourceLocationKey == "" {
		// Compatibility for callers that construct DiscoveredSkill directly. The
		// filesystem scanner always sets the location key before it reaches this
		// path; a missing key must not fabricate a path-like value.
		return fmt.Sprintf("%s|%s", scopeKey, skillName)
	}
	return fmt.Sprintf("%s|%s|%s", scopeKey, skillName, sourceLocationKey)
}

// Keep this conservative client-side predicate aligned with knowledge-service
// aiEstateLooksSensitive. It is not the authority: the service checks again.
func aiEstateReportValueLooksSensitive(value string) bool {
	lower := strings.ToLower(strings.TrimSpace(value))
	for _, marker := range []string{
		"bearer ", "basic ", "token=", "secret=", "password=", "apikey=", "api_key=",
		"private_key", "-----begin ", "xoxb-", "xoxp-", "sk-", "ghp_", "github_pat_", "authorization:",
	} {
		if strings.Contains(lower, marker) {
			return true
		}
	}
	return false
}

// CoverageSummary is what the /ai-estate coverage rail needs in order to state
// plainly what was and was not covered.
type CoverageSummary struct {
	ScopesTotal    int `json:"scopesTotal"`
	ScopesComplete int `json:"scopesComplete"`
	ScopesPartial  int `json:"scopesPartial"`
	ScopesFailed   int `json:"scopesFailed"`
}

// Summarize counts scope outcomes. Kept separate from BuildReport so coverage
// can never be recomputed from assertions — deriving coverage from the things
// we found would report a totally failed scan as perfect coverage of nothing.
func Summarize(report DiscoveryReport) CoverageSummary {
	summary := CoverageSummary{ScopesTotal: len(report.Scopes)}
	for _, scope := range report.Scopes {
		switch scope.CollectionStatus {
		case WireCollectionComplete:
			summary.ScopesComplete++
		case WireCollectionPartial:
			summary.ScopesPartial++
		case WireCollectionFailed:
			summary.ScopesFailed++
		}
	}
	return summary
}

// ApplyManagedEndpoints upgrades assertions whose endpoint host matches a host
// Telara itself manages, from DISCOVERED_UNMEDIATED to DISCOVERED_MANAGED.
//
// This is kept separate from BuildReport because the collector package has no
// business knowing the tenant's API URL — the caller does. Matching is on the
// normalized endpoint HOST, never on the server's display name: a config can
// call itself anything, and name-derived conclusions are not evidence.
//
// stdio servers are never upgraded. A local command is by definition not
// reached through the Telara gateway.
func ApplyManagedEndpoints(report *DiscoveryReport, managedHosts []string) {
	if report == nil || len(managedHosts) == 0 {
		return
	}
	managed := make(map[string]bool, len(managedHosts))
	for _, h := range managedHosts {
		if normalized := NormalizeEndpointHost(h); normalized != "" && normalized != "unknown" {
			managed[normalized] = true
		}
	}
	if len(managed) == 0 {
		return
	}
	for i := range report.ResourceAssertions {
		a := &report.ResourceAssertions[i]
		if a.Transport == TransportStdio || a.EndpointHost == "" {
			continue
		}
		if managed[a.EndpointHost] {
			a.ControlState = WireControlDiscoveredManaged
		}
	}
}
