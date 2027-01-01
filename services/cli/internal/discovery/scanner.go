package discovery

import (
	"bytes"
	"crypto/sha256"
	"encoding/json"
	"errors"
	"fmt"
	"io/fs"
	"net/url"
	"os"
	"path/filepath"
	"sort"
	"strings"

	toml "github.com/pelletier/go-toml/v2"
	yaml "gopkg.in/yaml.v3"

	"gitlab.com/telara-labs/telara-cli/services/cli/internal/clientidentity"
)

const (
	ScopeGlobal  = "global"
	ScopeProject = "project"
	ScopeManaged = "managed"
	// Nested Claude projects share a file with the global config, but need an
	// independent coverage boundary so a malformed project cannot retire global assets.
	ScopeClaudeProjects = "nested-projects"

	// Skill roots are their own collection boundary, not the MCP-config scope
	// under a different name. Reusing ScopeGlobal would make two different
	// scans collide on one scope key, double-counting coverage and letting an
	// absent skills directory license a tombstone against MCP configuration.
	ScopeGlobalSkills  = "global-skills"
	ScopeProjectSkills = "project-skills"
	// Codex also loads SKILL.md packages from its shared agent-library roots.
	// They are distinct collection boundaries: an absent shared library must
	// never retire a skill found in Codex's own skills directory.
	ScopeGlobalSharedSkills  = "global-shared-skills"
	ScopeProjectSharedSkills = "project-shared-skills"

	ClientClaudeCode = clientidentity.ClaudeCode
	ClientCursor     = clientidentity.Cursor
	ClientWindsurf   = clientidentity.Windsurf
	ClientVSCode     = clientidentity.VSCode
	ClientCodex      = clientidentity.Codex
	ClientGemini     = clientidentity.Gemini
	ClientAmazonQ    = clientidentity.AmazonQ
	ClientOpenCode   = clientidentity.OpenCode
	ClientGrok       = clientidentity.Grok
	// ClientGoose is the client registry's "goose" identity, which has no
	// generated CLI constant.
	ClientGoose = "goose"

	ClientClaudeDesktop = "claude-desktop"
	ClientZed           = "zed"
)

type configFormat string

const (
	configJSON configFormat = "json"
	configTOML configFormat = "toml"
	configYAML configFormat = "yaml"
)

// engineRecord is one resource emitted by the discover:file engine loop
// (schema doc §7's `emit(kind=..., id=..., fields=...)` step), before the
// mcp_server_deployment ones are folded into ConfigScanResult.Servers.
type engineRecord struct {
	Kind   string
	ID     string
	Fields map[string]string
	// Server is populated only for Kind == "mcp_server_deployment". Its
	// derivation deliberately does NOT go through the generic Fields
	// extraction below — see the privacy.go note in scanCatalogSource.
	Server *DiscoveredServer
}

// readConfigFile is the single low-level file read the engine loop performs
// per candidate config path. It is a package variable (not a hardcoded
// os.ReadFile call) purely so tests can wrap it to count invocations — see
// TestOneConfigFileYieldsClientConfigAndServers's read-count assertion.
var readConfigFile = os.ReadFile

// Scan scans one client/scope pair by name, matching it against the
// discover:file sources the embedded catalog declares (see catalog.go).
func Scan(clientFamily, scope string) ConfigScanResult {
	if clientFamily == ClientClaudeCode && scope == ScopeClaudeProjects {
		return scanClaudeProjects()
	}
	sources, err := fileSources()
	if err != nil {
		return ConfigScanResult{
			ClientFamily: clientFamily,
			Scope:        scope,
			PathClass:    "unsupported",
			Status:       ScanUnsupported,
			ErrorClass:   "catalog_load_failed",
		}
	}
	for _, src := range sources {
		if src.ClientID == clientFamily && src.Scope == scope {
			return scanCatalogSource(src)
		}
	}
	return ConfigScanResult{
		ClientFamily: clientFamily,
		Scope:        scope,
		PathClass:    "unsupported",
		Status:       ScanUnsupported,
		ErrorClass:   "unsupported",
	}
}

// ScanAll scans every discover:file source the catalog declares, preserving
// absence and failure results.
func ScanAll() []ConfigScanResult {
	sources, err := fileSources()
	if err != nil {
		return []ConfigScanResult{{
			ClientFamily: "catalog",
			Scope:        "all",
			PathClass:    "unsupported",
			Status:       ScanUnsupported,
			ErrorClass:   "catalog_load_failed",
		}}
	}
	owned := personalConfigPaths(sources)
	results := make([]ConfigScanResult, 0, len(sources))
	for _, src := range sources {
		src.personalPaths = owned
		results = append(results, scanCatalogSource(src))
	}
	results = append(results, scanClaudeProjects())
	return results
}

func personalConfigPaths(sources []catalogFileSource) map[string]bool {
	owned := map[string]bool{}
	for _, src := range sources {
		if src.Scope != ScopeGlobal {
			continue
		}
		for _, raw := range src.ConfigPaths {
			owned[personalPathKey(src.ClientID, resolveConfigPath(raw))] = true
		}
	}
	return owned
}

func personalPathKey(clientID, path string) string {
	if real, err := filepath.EvalSymlinks(path); err == nil {
		path = real
	}
	return clientID + "\x00" + filepath.Clean(path)
}

// scanCatalogSource reads every candidate in a scope. A failed candidate
// makes the entire scope incomplete, so a partial read cannot retire assets.
func scanCatalogSource(src catalogFileSource) ConfigScanResult {
	result := ConfigScanResult{
		ClientFamily: src.ClientID,
		Scope:        src.Scope,
		Servers:      []DiscoveredServer{},
	}

	if len(src.ConfigPaths) == 0 {
		result.Status = ScanUnsupported
		result.ErrorClass = "no_config_paths"
		return result
	}

	seen := map[string]bool{}
	found := false
	legacy := len(src.ConfigPaths) > 1 && !src.LocationKeyed
	for i, raw := range src.ConfigPaths {
		path := resolveConfigPath(raw)
		if seen[path] {
			continue
		}
		seen[path] = true
		if src.Scope == ScopeProject && src.personalPaths[personalPathKey(src.ClientID, path)] {
			continue
		}
		data, err := readConfigFile(path)
		if errors.Is(err, fs.ErrNotExist) {
			continue
		}
		if err != nil {
			result.Status, result.ErrorClass = ScanPermissionDenied, "read_failed"
			if errors.Is(err, fs.ErrPermission) {
				result.ErrorClass = "permission_denied"
			}
			result.PathClass = PathClass(path)
			return result
		}
		format := formatFor(path)
		if src.ClientID == "cline" {
			// Cline's settings override may have any filename; its content is JSON.
			format = configJSON
		}
		top, err := parseConfig(data, format)
		if err != nil {
			result.Status, result.ErrorClass = ScanParseFailed, "parse_error"
			result.PathClass = PathClass(path)
			return result
		}
		if !found {
			result.PathClass = PathClass(path)
		}
		found = true
		location := ""
		if legacy || (src.LocationKeyed && i > 0) {
			// Keep all new file-specific observations separate from legacy
			// pathless IDs until their provenance has been reconciled.
			sum := sha256.Sum256([]byte(raw))
			location = fmt.Sprintf("%x", sum[:])
		}
		for _, res := range src.Resources {
			records, dropped := walkResource(res, top, src, path)
			result.DroppedRecords += dropped
			result.records = append(result.records, records...)
			if res.Kind == "mcp_server_deployment" {
				for _, rec := range records {
					if rec.Server != nil {
						rec.Server.configPath = path
						srv := *rec.Server
						srv.sourceLocationKey = location
						result.Servers = append(result.Servers, srv)
					}
				}
			}
		}
	}
	if !found {
		result.Status = ScanFileAbsent
		if legacy {
			result.Status, result.ErrorClass = ScanIdentityMigration, "identity_migration_pending"
		}
		return result
	}
	if result.DroppedRecords != 0 {
		result.Status, result.ErrorClass = ScanParseFailed, "unreadable_resource_records"
		return result
	}
	// Names are user-controlled and may contain the identity separator. Do
	// not emit ambiguous IDs or let the scope authorize withdrawals.
	ids := make(map[string]bool, len(result.Servers))
	for _, server := range result.Servers {
		id := serverAssertionID(sourceScopeKey(src.ClientID, src.Scope), server)
		if ids[id] {
			result.Status, result.ErrorClass = ScanParseFailed, "duplicate_assertion_id"
			return result
		}
		ids[id] = true
	}

	if src.ClientID == ClientClaudeCode && len(result.Servers) > 0 {
		policy := LoadManagedMCPPolicy()
		for i := range result.Servers {
			srv := &result.Servers[i]
			srv.ManagedDenied = policy.Denies(srv.ServerName, srv.rawURL, srv.rawCommand, srv.rawArgs)
		}
	}
	result.Status = ScanOK
	if legacy {
		result.Status, result.ErrorClass = ScanIdentityMigration, "identity_migration_pending"
	}
	return result
}

// walkResource carves one resource's record(s) out of one already-parsed
// config document, per schema doc §5/§7:
//
//   - res.ItemsPath == ""  → the resource IS the source's own record (the
//     config file itself — e.g. mcp_client_configuration).
//   - res.ItemsPath != ""  → a nested map within the document holds this
//     resource's records, keyed by name (e.g. mcpServers).
//
// mcp_server_deployment is special-cased to derive its DiscoveredServer via
// discoverServer() (transport normalization, credential classification,
// endpoint-host and command-identity redaction) rather than the generic
// Fields extraction below. That logic is privacy.go's, and privacy.go stays
// hand-written Go: what may be collected from an employee's machine is a
// policy decision, not a vendor fact, and must never become editable by
// adding a catalog `fields:`/`value_map:` row. The catalog only tells this
// engine WHERE to look (items_path, id_field) — never how to classify what
// it finds there.
func walkResource(res aiEstateResourceSpec, top map[string]interface{}, src catalogFileSource, path string) (records []engineRecord, dropped int) {
	if res.ItemsPath == "" {
		get := pseudoFieldResolver(top, "", src, path)
		id, ok := resolveIdentity(res, get)
		if !ok {
			return nil, 1
		}
		return []engineRecord{{
			Kind:   res.Kind,
			ID:     id,
			Fields: extractFields(res, top, get),
		}}, 0
	}

	// items_path is a literal, single-level top-level key lookup (no
	// dot-path traversal — see sourcegraph_cody.yaml's "amp.mcpServers",
	// which is one literal key containing a dot, not a nested path).
	raw, present := top[res.ItemsPath]
	if !present {
		// Nothing under this path in THIS file — not an error, zero records
		// from this resource (e.g. a config with no mcpServers key at all).
		return nil, 0
	}

	switch typed := raw.(type) {
	case map[string]interface{}:
		// Object shape, keyed by the record's own identity — cursor.yaml,
		// claude_code.yaml, sourcegraph_cody.yaml: `mcpServers: {name: {...}}`.
		return walkResourceObjectItems(res, ungroupedItems(typed, res.GroupKey), src, path)
	case []interface{}:
		// List shape — each element already carries its own identity field
		// (continue_dev.yaml: `mcpServers: [{name: ..., command: ...}, ...]`,
		// verified at docs.continue.dev/customize/deep-dives/mcp; config.yaml
		// there is an ARRAY of server objects, not a map keyed by name, unlike
		// every file-mode vendor catalogued before it). Mirrors the
		// telara-knowledge substrate engine's resourceItemsAt, which has
		// supported both shapes for discover:tool sources since TENG-2218
		// (catalog_resources.go: "items_path may address either a JSON array
		// ... or a JSON object keyed by the record's own identity").
		return walkResourceListItems(res, typed, src, path)
	default:
		return nil, 1
	}
}

func ungroupedItems(items map[string]interface{}, groupKey string) map[string]interface{} {
	group, ok := items[groupKey].(map[string]interface{})
	if groupKey == "" || !ok {
		return items
	}
	if _, isServer := group["type"].(string); isServer {
		return items
	}
	out := make(map[string]interface{}, len(items)+len(group))
	for name, entry := range items {
		if name != groupKey {
			out[name] = entry
		}
	}
	for name, entry := range group {
		out[name] = entry
	}
	return out
}

// walkResourceObjectItems is the object-shaped items_path case, unchanged
// from before list support was added.
func walkResourceObjectItems(res aiEstateResourceSpec, items map[string]interface{}, src catalogFileSource, path string) (records []engineRecord, dropped int) {
	keys := make([]string, 0, len(items))
	for k := range items {
		keys = append(keys, k)
	}
	sort.Strings(keys)

	for _, key := range keys {
		entry, ok := mapValue(items, key)
		if !ok {
			dropped++
			continue
		}
		get := pseudoFieldResolver(entry, key, src, path)
		id, ok := resolveIdentity(res, get)
		if !ok {
			dropped++
			continue
		}
		rec := engineRecord{Kind: res.Kind, ID: id, Fields: extractFields(res, entry, get)}
		if res.Kind == "mcp_server_deployment" {
			// rec.Fields (this resource's catalog `fields:`/`value_map:`,
			// e.g. transport: {"": stdio}) IS computed above — it is not
			// silently dropped at parse time — but it deliberately does NOT
			// feed rec.Server below. discoverServer independently derives
			// transport/credential/endpoint/command from the same raw entry
			// via privacy.go, which is the one true source for anything
			// privacy-sensitive. rec.Fields stays on the record for
			// introspection (see TestOneConfigFileYieldsClientConfigAndServers)
			// but is not itself wire-facing.
			server := discoverServer(key, entry)
			rec.Server = &server
		}
		records = append(records, rec)
	}
	return records, dropped
}

// walkResourceListItems is the list-shaped items_path case: each element is
// its own record and, unlike the object case, has no synthetic `_key` — its
// identity comes directly from a real field the catalog names via id_field
// (continue_dev.yaml uses `name`). Order is preserved as declared in the
// source file rather than sorted, since there is no key to sort by and the
// file's own order is as stable as anything else available.
func walkResourceListItems(res aiEstateResourceSpec, items []interface{}, src catalogFileSource, path string) (records []engineRecord, dropped int) {
	for _, raw := range items {
		entry, ok := raw.(map[string]interface{})
		if !ok {
			dropped++
			continue
		}
		// No map key exists for this shape, so pseudoFieldResolver's "_key"
		// pseudo-field resolves empty here — id_field/id_fallback_fields must
		// name a real field on the entry itself (e.g. "name").
		get := pseudoFieldResolver(entry, "", src, path)
		id, ok := resolveIdentity(res, get)
		if !ok {
			dropped++
			continue
		}
		rec := engineRecord{Kind: res.Kind, ID: id, Fields: extractFields(res, entry, get)}
		if res.Kind == "mcp_server_deployment" {
			// See walkResourceObjectItems: privacy.go's discoverServer is the
			// one true source for anything privacy-sensitive, never a catalog
			// field. The resolved identity (the entry's own "name") stands in
			// for the object-shape's map key.
			server := discoverServer(id, entry)
			rec.Server = &server
		}
		records = append(records, rec)
	}
	return records, dropped
}

// pseudoFieldResolver returns a field getter honouring the small closed
// vocabulary of "_"-prefixed pseudo-fields the schema doc's worked examples
// use (§6a: id_field: _path, id_field: _key, fields: {client: _client_id,
// scope: _scope}), falling back to a literal top-level lookup in item for
// anything else.
func pseudoFieldResolver(item map[string]interface{}, key string, src catalogFileSource, path string) func(string) string {
	return func(field string) string {
		switch field {
		case "_path":
			return path
		case "_key":
			return key
		case "_client_id":
			return src.ClientID
		case "_scope":
			return src.Scope
		default:
			return stringValue(item, field)
		}
	}
}

// resolveIdentity implements schema doc §5's id_field / id_fallback_fields /
// id_fallback_prefix contract: try id_field, then each fallback field in
// order (prefixed so a fallback identity can never collide with a primary
// one), and report failure — never inventing an identity — when nothing
// resolves. Per §7 property 3, the caller must count every such failure
// against coverage rather than dropping it silently.
func resolveIdentity(res aiEstateResourceSpec, get func(field string) string) (id string, resolved bool) {
	if res.IDField != "" {
		if v := get(res.IDField); v != "" {
			return v, true
		}
	}
	for _, fallback := range res.IDFallbackFields {
		if v := get(fallback); v != "" {
			return res.IDFallbackPrefix + v, true
		}
	}
	return "", false
}

// extractFields implements schema doc §5's multi-path fields contract: "A
// destination may name several paths — tried in order for scalars,
// concatenated for lists", then applies value_map (keyed by destination,
// AIEstateValueMapDefault-less here since none of today's file sources need
// a default — see catalog.go's value_map handling for the two kinds that
// exercise this).
func extractFields(res aiEstateResourceSpec, item map[string]interface{}, get func(string) string) map[string]string {
	if len(res.Fields) == 0 {
		return nil
	}
	out := make(map[string]string, len(res.Fields))
	for dest, paths := range res.Fields {
		value := extractField(paths, get, func(p string) []string { return stringSliceValue(item, p) })
		out[dest] = applyValueMap(res.ValueMap, dest, value)
	}
	return out
}

// extractField is the multi-path resolver itself: every candidate path that
// resolves to a list contributes its items (concatenated, comma-joined,
// across all such candidates); otherwise the first candidate resolving to a
// non-empty scalar wins.
func extractField(paths []string, get func(string) string, getList func(string) []string) string {
	var lists []string
	for _, p := range paths {
		if items := getList(p); len(items) > 0 {
			lists = append(lists, items...)
			continue
		}
		if lists == nil {
			if v := get(p); v != "" {
				return v
			}
		}
	}
	if len(lists) > 0 {
		return strings.Join(lists, ",")
	}
	return ""
}

// applyValueMap translates provider vocabulary into canonical labels for one
// destination field, per schema doc §5's value_map. An unlisted value passes
// through unchanged.
func applyValueMap(valueMap map[string]map[string]string, dest, value string) string {
	table, ok := valueMap[dest]
	if !ok {
		return value
	}
	if mapped, ok := table[value]; ok {
		return mapped
	}
	return value
}

// resolveConfigPath expands a catalog config_paths entry into a filesystem
// path: "~/" expands against the user's home directory, an absolute path
// (POSIX or a Windows drive-letter path, even when evaluated on a different
// OS — the managed scope lists all three platforms' candidates in one
// source) is used as-is, and anything else is resolved against the current
// working directory (project scope).
func resolveConfigPath(raw string) string {
	for _, name := range []string{"APPDATA", "LOCALAPPDATA", "USERPROFILE"} {
		if rest, ok := strings.CutPrefix(raw, "%"+name+"%"); ok {
			base := os.Getenv(name)
			if base == "" {
				return raw
			}
			return filepath.Join(base, filepath.FromSlash(strings.ReplaceAll(rest, `\`, "/")))
		}
	}
	if strings.HasPrefix(raw, "~/") {
		home, err := os.UserHomeDir()
		if err != nil || home == "" {
			return raw
		}
		return filepath.Join(home, raw[2:])
	}
	if filepath.IsAbs(raw) {
		return raw
	}
	if len(raw) >= 3 && raw[1] == ':' && (raw[2] == '\\' || raw[2] == '/') {
		// A Windows drive-letter path evaluated on darwin/linux (managed
		// scope's Windows candidate) — filepath.IsAbs only recognises this
		// shape on GOOS=windows.
		return raw
	}
	cwd, err := os.Getwd()
	if err != nil {
		return raw
	}
	return filepath.Join(cwd, raw)
}

// formatFor infers the config format from the resolved path's extension,
// replacing the old per-client format table: every file source's format is
// fully determined by its own path, never by which vendor declared it.
func formatFor(path string) configFormat {
	lower := strings.ToLower(path)
	if strings.HasSuffix(lower, ".toml") {
		return configTOML
	}
	if strings.HasSuffix(lower, ".yaml") || strings.HasSuffix(lower, ".yml") {
		return configYAML
	}
	return configJSON
}

func parseConfig(data []byte, format configFormat) (map[string]interface{}, error) {
	var top map[string]interface{}
	switch format {
	case configJSON:
		_, normalized, err := CleanJSONC(data)
		if err != nil {
			return nil, err
		}
		if err := json.Unmarshal(normalized, &top); err != nil {
			return nil, err
		}
		if top == nil {
			return nil, fmt.Errorf("JSON configuration must be an object")
		}
	case configTOML:
		if err := toml.Unmarshal(data, &top); err != nil {
			return nil, err
		}
	case configYAML:
		// yaml.v3 decodes a mapping node into map[string]interface{} (not the
		// map[interface{}]interface{} some other YAML libraries produce) as
		// long as every key in that mapping is itself a plain string — see
		// gopkg.in/yaml.v3's decode.go mapping(): a reflect.Interface target
		// picks stringMapType when isStringMap(n), generalMapType otherwise.
		// Every real MCP config (mcpServers: {name: {...}}) satisfies that,
		// so this matches parseConfig's JSON/TOML branches without a second
		// conversion pass. TestContinueDevYAMLDecodesAsStringKeyedMaps pins
		// this shape with a real fixture.
		if err := yaml.Unmarshal(data, &top); err != nil {
			return nil, err
		}
	default:
		return nil, fmt.Errorf("unsupported config format %q", format)
	}
	if top == nil {
		return map[string]interface{}{}, nil
	}
	return top, nil
}

func CleanJSONC(data []byte) ([]byte, []byte, error) {
	clean := append([]byte(nil), data...)
	inString, escaped := false, false
	for i := 0; i < len(data); i++ {
		c := data[i]
		if inString {
			if escaped {
				escaped = false
			} else if c == '\\' {
				escaped = true
			} else if c == '"' {
				inString = false
			}
			continue
		}
		if c == '"' {
			inString = true
			continue
		}
		if c != '/' || i+1 >= len(data) {
			continue
		}
		if data[i+1] == '/' {
			clean[i] = ' '
			i++
			clean[i] = ' '
			for i+1 < len(data) && data[i+1] != '\n' && data[i+1] != '\r' {
				i++
				clean[i] = ' '
			}
		} else if data[i+1] == '*' {
			clean[i] = ' '
			i++
			clean[i] = ' '
			closed := false
			for i+1 < len(data) {
				i++
				if data[i] == '*' && data[i+1] == '/' {
					clean[i] = ' '
					i++
					clean[i] = ' '
					closed = true
					break
				}
				if data[i] != '\n' && data[i] != '\r' {
					clean[i] = ' '
				}
			}
			if !closed {
				return nil, nil, fmt.Errorf("unterminated JSONC comment")
			}
		}
	}
	normalized := append([]byte(nil), clean...)
	inString, escaped = false, false
	for i, c := range clean {
		if inString {
			if escaped {
				escaped = false
			} else if c == '\\' {
				escaped = true
			} else if c == '"' {
				inString = false
			}
			continue
		}
		if c == '"' {
			inString = true
			continue
		}
		if c == ',' {
			j := i + 1
			for j < len(clean) && isJSONSpace(clean[j]) {
				j++
			}
			if j < len(clean) && (clean[j] == '}' || clean[j] == ']') {
				normalized[i] = ' '
			}
		}
	}
	if !json.Valid(normalized) {
		return nil, nil, fmt.Errorf("invalid JSONC")
	}
	decoder := json.NewDecoder(bytes.NewReader(normalized))
	decoder.UseNumber()
	if err := ValidateJSONValue(decoder, 0); err != nil {
		return nil, nil, fmt.Errorf("invalid JSONC: %w", err)
	}
	return clean, normalized, nil
}

func ValidateJSONValue(decoder *json.Decoder, depth int) error {
	if depth > 512 {
		return fmt.Errorf("nesting exceeds 512 levels")
	}
	token, err := decoder.Token()
	if err != nil {
		return err
	}
	delim, ok := token.(json.Delim)
	if !ok {
		return nil
	}
	switch delim {
	case '{':
		seen := make(map[string]bool)
		for decoder.More() {
			keyToken, err := decoder.Token()
			if err != nil {
				return err
			}
			key, ok := keyToken.(string)
			if !ok {
				return fmt.Errorf("object key is not a string")
			}
			if seen[key] {
				return fmt.Errorf("duplicate object key %q", key)
			}
			seen[key] = true
			if err := ValidateJSONValue(decoder, depth+1); err != nil {
				return err
			}
		}
		end, err := decoder.Token()
		if err != nil || end != json.Delim('}') {
			return fmt.Errorf("invalid object close")
		}
	case '[':
		for decoder.More() {
			if err := ValidateJSONValue(decoder, depth+1); err != nil {
				return err
			}
		}
		end, err := decoder.Token()
		if err != nil || end != json.Delim(']') {
			return fmt.Errorf("invalid array close")
		}
	default:
		return fmt.Errorf("unexpected delimiter %q", delim)
	}
	return nil
}
func isJSONSpace(c byte) bool { return c == ' ' || c == '\n' || c == '\r' || c == '\t' }

func EntryAddress(entry map[string]interface{}) string {
	if address := stringValue(entry, "url"); address != "" {
		return address
	}
	return stringValue(entry, "uri")
}

func discoverServer(name string, entry map[string]interface{}) DiscoveredServer {
	command := stringValue(entry, "command")
	if command == "" {
		command = stringValue(entry, "cmd")
	}
	args := stringSliceValue(entry, "args")
	var nestedEnv map[string]string
	if argv := stringSliceValue(entry, "command"); len(argv) > 0 {
		command, args = argv[0], append(argv[1:len(argv):len(argv)], args...)
	}
	if nested, ok := mapValue(entry, "command"); ok {
		command, args = stringValue(nested, "path"), stringSliceValue(nested, "args")
		nestedEnv = stringMapValue(nested, "env")
	}
	rawURL := EntryAddress(entry)
	headers := stringMapValue(entry, "headers")
	for key, value := range stringMapValue(entry, "http_headers") {
		headers[key] = value
	}
	if opts, ok := mapValue(entry, "requestOptions"); ok { // Continue
		for key, value := range stringMapValue(opts, "headers") {
			headers[key] = value
		}
	}
	env := stringMapValue(entry, "env")
	for _, extra := range []map[string]string{stringMapValue(entry, "envs"), stringMapValue(entry, "environment"), nestedEnv} {
		for key, value := range extra {
			env[key] = value
		}
	}
	credentialClass, credentialHint := ClassifyCredential(headers, env)

	server := DiscoveredServer{
		ServerName:      name,
		Transport:       normalizeTransport(stringValue(entry, "type"), command, rawURL),
		RawArgCount:     len(args),
		CredentialClass: credentialClass,
		CredentialHint:  credentialHint,
		rawURL:          rawURL,
		rawCommand:      command,
		rawArgs:         args,
	}
	if rawURL != "" {
		server.EndpointHost = NormalizeEndpointHost(rawURL)
		server.EndpointIdentity = CanonicalRemoteIdentity(rawURL)
	}
	if command != "" {
		server.CommandIdentity = NormalizeCommandIdentity(command, args)
	}
	return server
}

func normalizeTransport(rawType, command, rawURL string) string {
	switch strings.ToLower(strings.TrimSpace(rawType)) {
	case TransportStdio:
		return TransportStdio
	case TransportHTTP, "streamable-http", "streamable_http":
		return TransportHTTP
	case TransportSSE:
		return TransportSSE
	}
	if command != "" {
		return TransportStdio
	}
	if rawURL != "" {
		parsed, err := url.Parse(rawURL)
		if err == nil && strings.Contains(strings.ToLower(parsed.Path), "sse") {
			return TransportSSE
		}
		return TransportHTTP
	}
	return TransportUnknown
}

func mapValue(parent map[string]interface{}, key string) (map[string]interface{}, bool) {
	raw, ok := parent[key]
	if !ok || raw == nil {
		return nil, false
	}
	value, ok := raw.(map[string]interface{})
	return value, ok
}

func stringValue(parent map[string]interface{}, key string) string {
	if parent == nil {
		return ""
	}
	value, _ := parent[key].(string)
	return value
}

func stringSliceValue(parent map[string]interface{}, key string) []string {
	if parent == nil {
		return nil
	}
	raw, ok := parent[key].([]interface{})
	if !ok {
		if typed, ok := parent[key].([]string); ok {
			return typed
		}
		return nil
	}
	values := make([]string, 0, len(raw))
	for _, item := range raw {
		if value, ok := item.(string); ok {
			values = append(values, value)
		}
	}
	return values
}

func stringMapValue(parent map[string]interface{}, key string) map[string]string {
	values := make(map[string]string)
	if parent == nil {
		return values
	}
	raw, ok := parent[key].(map[string]interface{})
	if !ok {
		if typed, ok := parent[key].(map[string]string); ok {
			for k, v := range typed {
				values[k] = v
			}
		}
		return values
	}
	for k, v := range raw {
		if value, ok := v.(string); ok {
			values[k] = value
		}
	}
	return values
}
