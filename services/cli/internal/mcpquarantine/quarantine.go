// Package mcpquarantine takes MCP servers a tenant blocked out of this
// device's client configuration and puts them back when the block is lifted
// (TENG-3921). Block telara-documentation/architecture/estate-remediation.md.
//
// The block itself is the gateway's: the tenant governance setting
// mcp_server_blocklist (one JSON array of server names), which a remediation
// writes with the mcp_server_block procedure. This package is the device side
// of the same decision, so a blocked server also stops loading in local
// clients. It is best effort: it runs when the CLI scans, edits supported
// user-level and current-project files, and never touches managed configuration.
//
// Never delete. The removed entry is written to a quarantine record before the
// client file is changed, and the record is what reinstates it. A record holds
// the entry as it was, credentials included, so it is written 0600 under
// ~/.telara, outside every client load path.
package mcpquarantine

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/url"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"time"

	"gitlab.com/telara-labs/telara-cli/services/cli/internal/discovery"
)

// BlocklistSettingKey is the tenant governance setting holding blocked names.
const BlocklistSettingKey = "mcp_server_blocklist"

// Root is where quarantined MCP entries are kept.
func Root(homeDir string) string {
	return filepath.Join(homeDir, ".telara", "quarantine", "mcp")
}

// Record is one quarantined entry.
type Record struct {
	Server        string          `json:"server"`
	Key           string          `json:"key"`
	ClientID      string          `json:"client_id"`
	Path          string          `json:"path"`
	ItemsKey      string          `json:"items_key"`
	Entry         json.RawMessage `json:"entry"`
	JSONCMember   string          `json:"jsonc_member,omitempty"`
	YAMLMember    string          `json:"yaml_member,omitempty"`
	YAMLIDField   string          `json:"yaml_id_field,omitempty"`
	YAMLToken     string          `json:"yaml_token,omitempty"`
	TOMLMember    string          `json:"toml_member,omitempty"`
	TOMLToken     string          `json:"toml_token,omitempty"`
	Project       bool            `json:"project,omitempty"`
	ProjectKey    string          `json:"project_key,omitempty"`
	QuarantinedAt time.Time       `json:"quarantined_at"`
}

// Action reports one change, or one entry left alone and why.
type Action struct {
	Server   string `json:"server"`
	ClientID string `json:"client_id"`
	Path     string `json:"path"`
	Kind     string `json:"kind"` // quarantined | reinstated | conflict
	Record   string `json:"record,omitempty"`
	Note     string `json:"note,omitempty"`
}

// ParseBlocklist reads the governance setting value (a JSON array of names).
func ParseBlocklist(value string) (map[string]bool, error) {
	value = strings.TrimSpace(value)
	out := map[string]bool{}
	if value == "" {
		return out, nil
	}
	var names []json.RawMessage
	if err := json.Unmarshal([]byte(value), &names); err != nil {
		return nil, fmt.Errorf("%s is not a JSON array of names: %w", BlocklistSettingKey, err)
	}
	if names == nil {
		return nil, fmt.Errorf("%s must be a JSON array of names, not null", BlocklistSettingKey)
	}
	for i, raw := range names {
		var n *string
		if err := json.Unmarshal(raw, &n); err != nil || n == nil || strings.TrimSpace(*n) == "" {
			return nil, fmt.Errorf("%s entry %d must be a nonempty string", BlocklistSettingKey, i)
		}
		out[strings.ToLower(strings.TrimSpace(*n))] = true
	}
	return out, nil
}

func blockedEntry(key, address string, blocked map[string]bool) (string, bool) {
	if name := strings.ToLower(key); blocked[name] {
		return name, true
	}
	parsed, err := url.Parse(address)
	if err != nil {
		return "", false
	}
	if host := strings.ToLower(parsed.Hostname()); blockHost(host) && blocked[host] {
		return host, true
	}
	return "", false
}

func blockHost(name string) bool {
	if !strings.Contains(name, ".") || strings.HasPrefix(name, ".") || strings.HasSuffix(name, ".") {
		return false
	}
	return !strings.ContainsFunc(name, func(r rune) bool {
		return !(r >= 'a' && r <= 'z' || r >= '0' && r <= '9' || r == '.' || r == '-')
	})
}

func recordServerMatches(rec Record) bool {
	return rec.Server != "" && (rec.Server == strings.ToLower(rec.Key) || blockHost(rec.Server))
}

func jsonEntryAddress(raw json.RawMessage) string {
	var entry map[string]any
	if json.Unmarshal(raw, &entry) != nil {
		return ""
	}
	return discovery.EntryAddress(entry)
}

// Sync quarantines every blocked server in the user's MCP files and reinstates
// every quarantined server that is no longer blocked. It returns what it did
// even when it also returns an error.
func Sync(homeDir string, blocked map[string]bool, now time.Time) ([]Action, error) {
	var actions []Action
	var errs []error
	files := discovery.QuarantinableMCPFiles(homeDir)
	files = append(files, discovery.CredentialYAMLFiles(homeDir)...)
	files = append(files, discovery.CredentialTOMLFiles(homeDir)...)
	cwd, cwdErr := os.Getwd()
	if cwdErr != nil {
		errs = append(errs, fmt.Errorf("MCP server quarantine cannot determine project directory: %w", cwdErr))
	} else {
		files = append(files, discovery.ProjectQuarantinableMCPFiles(cwd)...)
	}
	for _, f := range files {
		a, err := quarantineFile(homeDir, f, blocked, now)
		actions = append(actions, a...)
		if err != nil {
			errs = append(errs, err)
		}
	}
	// These discovered formats cannot yet have server entries removed and
	// restored. Presence is not proof of a blocked name: report an unexamined
	// file rather than claiming it was quarantined.
	if len(blocked) > 0 {
		unhandled := discovery.UnhandledMCPFiles(homeDir, cwd)
		for _, f := range unhandled {
			if _, err := os.Stat(f.Path); err == nil {
				errs = append(errs, fmt.Errorf("MCP server quarantine did not examine %s: configuration shape or scope is not supported", f.Path))
			} else if !errors.Is(err, os.ErrNotExist) {
				errs = append(errs, fmt.Errorf("inspect unhandled MCP configuration %s: %w", f.Path, err))
			}
		}
	}
	restored, err := reinstate(homeDir, blocked)
	actions = append(actions, restored...)
	if err != nil {
		errs = append(errs, err)
	}
	changed := map[string]bool{}
	for _, action := range restored {
		if action.Kind == "reinstated" {
			changed[action.Path] = true
		}
	}
	for _, f := range files {
		if !changed[f.Path] {
			continue
		}
		again, err := quarantineFile(homeDir, f, blocked, now)
		actions = append(actions, again...)
		if err != nil {
			errs = append(errs, err)
		}
	}
	return actions, errors.Join(errs...)
}

func quarantineFile(homeDir string, f discovery.MCPConfigFile, blocked map[string]bool, now time.Time) ([]Action, error) {
	actions, err := quarantineFlatFile(homeDir, f, blocked, now)
	if f.ClientID != discovery.ClientClaudeCode || f.Project || len(blocked) == 0 {
		return actions, err
	}
	nested, nestedErr := quarantineClaudeProjects(homeDir, f, blocked, now)
	return append(actions, nested...), errors.Join(err, nestedErr)
}

func quarantineFlatFile(homeDir string, f discovery.MCPConfigFile, blocked map[string]bool, now time.Time) ([]Action, error) {
	if len(blocked) == 0 {
		return nil, nil
	}
	data, err := os.ReadFile(f.Path)
	if errors.Is(err, os.ErrNotExist) {
		return nil, nil
	}
	if err != nil {
		return nil, fmt.Errorf("read %s: %w", f.Path, err)
	}
	if strings.EqualFold(filepath.Ext(f.Path), ".jsonc") || (strings.EqualFold(filepath.Ext(f.Path), ".json") && !json.Valid(data)) {
		return quarantineJSONC(homeDir, f, data, blocked, now)
	}
	if strings.EqualFold(filepath.Ext(f.Path), ".yaml") || strings.EqualFold(filepath.Ext(f.Path), ".yml") {
		return quarantineYAML(homeDir, f, data, blocked, now)
	}
	if strings.EqualFold(filepath.Ext(f.Path), ".toml") {
		return quarantineTOML(homeDir, f, data, blocked, now)
	}
	doc, err := parseObject(data)
	if err != nil {
		return nil, fmt.Errorf("%s is not a JSON object: %w", f.Path, err)
	}
	itemsRaw, ok := itemsAt(doc, f.ItemsKey)
	if !ok {
		return nil, nil
	}
	items, err := parseObject(itemsRaw)
	if err != nil {
		return nil, fmt.Errorf("%s %s cannot be quarantined: %w", f.Path, f.ItemsKey, err)
	}
	var actions []Action
	for _, key := range items.keys() {
		entry, _ := items.get(key)
		name, hit := blockedEntry(key, jsonEntryAddress(entry), blocked)
		if !hit || f.IsGroup(key, entry) {
			continue
		}
		rec := Record{Server: name, Key: key, ClientID: f.ClientID, Path: f.Path, ItemsKey: f.ItemsKey, Entry: entry, Project: f.Project, QuarantinedAt: now.UTC()}
		recPath, err := writeRecord(homeDir, rec)
		if err != nil {
			return actions, err
		}
		items.remove(key)
		if err := setItemsAt(doc, f.ItemsKey, items.encode()); err != nil {
			return actions, fmt.Errorf("%s: %w", f.Path, err)
		}
		if err := writeFileAtomic(f.Path, doc.encode()); err != nil {
			return actions, fmt.Errorf("rewrite %s for %s (quarantine record %s is retained; entry may remain configured): %w", f.Path, name, recPath, err)
		}
		// Report quarantine only after the client file has been updated.
		actions = append(actions, Action{Server: name, ClientID: f.ClientID, Path: f.Path, Kind: "quarantined", Record: recPath})
	}
	return actions, nil
}

func reinstate(homeDir string, blocked map[string]bool) ([]Action, error) {
	entries, err := os.ReadDir(Root(homeDir))
	if errors.Is(err, os.ErrNotExist) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	var actions []Action
	var errs []error
	for _, e := range entries {
		if e.IsDir() || !strings.HasSuffix(e.Name(), ".json") {
			continue
		}
		recPath := filepath.Join(Root(homeDir), e.Name())
		raw, err := os.ReadFile(recPath)
		if err != nil {
			errs = append(errs, err)
			continue
		}
		var rec Record
		if err := json.Unmarshal(raw, &rec); err != nil {
			errs = append(errs, fmt.Errorf("quarantine record %s: %w", recPath, err))
			continue
		}
		if rec.YAMLIDField != "" || rec.YAMLToken != "" || rec.YAMLMember != "" {
			if err := validateYAMLRecord(rec); err != nil {
				errs = append(errs, fmt.Errorf("quarantine record %s: %w", recPath, err))
				continue
			}
		}
		if rec.TOMLMember != "" || rec.TOMLToken != "" {
			if err := validateTOMLRecord(rec); err != nil {
				errs = append(errs, fmt.Errorf("quarantine record %s: %w", recPath, err))
				continue
			}
		}
		if blocked[rec.Server] {
			continue
		}
		a, err := reinstateOne(rec, recPath)
		if a != nil {
			actions = append(actions, *a)
		}
		if err != nil {
			errs = append(errs, err)
		}
	}
	return actions, errors.Join(errs...)
}

func reinstateOne(rec Record, recPath string) (*Action, error) {
	if rec.TOMLMember != "" || rec.TOMLToken != "" {
		return reinstateTOML(rec, recPath)
	}
	if rec.YAMLIDField != "" || rec.YAMLToken != "" || rec.YAMLMember != "" {
		return reinstateYAML(rec, recPath)
	}
	if rec.ProjectKey != "" {
		return reinstateClaudeProject(rec, recPath)
	}
	if rec.JSONCMember != "" {
		return reinstateJSONC(rec, recPath)
	}
	act := &Action{Server: rec.Server, ClientID: rec.ClientID, Path: rec.Path, Record: recPath}
	data, err := os.ReadFile(rec.Path)
	if errors.Is(err, os.ErrNotExist) {
		data = []byte("{}")
	} else if err != nil {
		return nil, fmt.Errorf("read %s: %w", rec.Path, err)
	}
	doc, err := parseObject(data)
	if err != nil {
		return nil, fmt.Errorf("%s is not a JSON object; %s stays quarantined: %w", rec.Path, rec.Server, err)
	}
	items := &object{}
	if raw, ok := itemsAt(doc, rec.ItemsKey); ok {
		if items, err = parseObject(raw); err != nil {
			return nil, fmt.Errorf("%s %s is not an object; %s stays quarantined", rec.Path, rec.ItemsKey, rec.Server)
		}
	}
	if _, exists := items.get(rec.Key); exists {
		act.Kind, act.Note = "conflict", "a server with this name was added back by hand; the quarantined entry is kept, not merged"
		return act, nil
	}
	items.set(rec.Key, rec.Entry)
	if err := setItemsAt(doc, rec.ItemsKey, items.encode()); err != nil {
		return nil, fmt.Errorf("%s; %s stays quarantined: %w", rec.Path, rec.Server, err)
	}
	if err := writeFileAtomic(rec.Path, doc.encode()); err != nil {
		return nil, fmt.Errorf("rewrite %s: %w", rec.Path, err)
	}
	if err := os.Remove(recPath); err != nil {
		return nil, fmt.Errorf("reinstated %s but could not remove %s: %w", rec.Server, recPath, err)
	}
	act.Kind = "reinstated"
	return act, nil
}

func writeRecord(homeDir string, rec Record) (string, error) {
	if err := os.MkdirAll(Root(homeDir), 0o700); err != nil {
		return "", err
	}
	identity := rec.Path + "\x00" + rec.ItemsKey + "\x00" + rec.Key
	if rec.ProjectKey != "" {
		identity += "\x00project\x00" + rec.ProjectKey
	}
	sum := sha256.Sum256([]byte(identity))
	name := rec.Server + "-" + hex.EncodeToString(sum[:6]) + ".json"
	// Preserve the historic filename for ordinary names, so existing records
	// still prevent overwrites. Names that cannot safely be path components get
	// a fixed-size digest filename; the original name remains in the record.
	if rec.Server == "" || strings.ContainsAny(rec.Server, "/\\") || strings.ContainsRune(rec.Server, 0) {
		name = "encoded-" + hex.EncodeToString(sum[:]) + ".json"
	}
	path := filepath.Join(Root(homeDir), name)
	if raw, err := os.ReadFile(path); err == nil {
		var saved Record
		var savedEntry, currentEntry bytes.Buffer
		if json.Unmarshal(raw, &saved) == nil && saved.Server == rec.Server && saved.Key == rec.Key &&
			saved.ClientID == rec.ClientID && saved.Path == rec.Path && saved.ItemsKey == rec.ItemsKey && saved.JSONCMember == rec.JSONCMember && saved.YAMLMember == rec.YAMLMember && saved.YAMLIDField == rec.YAMLIDField && saved.YAMLToken == rec.YAMLToken && saved.TOMLMember == rec.TOMLMember && saved.TOMLToken == rec.TOMLToken && saved.Project == rec.Project && saved.ProjectKey == rec.ProjectKey &&
			json.Compact(&savedEntry, saved.Entry) == nil && json.Compact(&currentEntry, rec.Entry) == nil &&
			bytes.Equal(savedEntry.Bytes(), currentEntry.Bytes()) {
			// A previous attempt may have saved the record but failed before
			// updating the client file. Reuse only an identical snapshot.
			return path, nil
		}
		return "", fmt.Errorf("a quarantine record for %s from %s already exists (%s); the entry was left in place", rec.Server, rec.Path, path)
	} else if !errors.Is(err, os.ErrNotExist) {
		return "", fmt.Errorf("read existing quarantine record %s: %w", path, err)
	}
	body, err := json.MarshalIndent(rec, "", "  ")
	if err != nil {
		return "", err
	}
	if err := writeRecordExclusive(path, body); err != nil {
		return "", fmt.Errorf("create quarantine record %s without overwriting an existing record: %w", path, err)
	}
	return path, nil
}

// A record is first written privately, then linked into place with exclusive
// creation. Unlike rename, link cannot replace a record made by another scan.
func writeRecordExclusive(path string, body []byte) error {
	tmp, err := os.CreateTemp(filepath.Dir(path), ".telara-record-*")
	if err != nil {
		return err
	}
	defer os.Remove(tmp.Name())
	if _, err := tmp.Write(body); err != nil {
		tmp.Close()
		return err
	}
	if err := tmp.Close(); err != nil {
		return err
	}
	return os.Link(tmp.Name(), path)
}

func writeFileAtomic(path string, body []byte) error {
	mode := os.FileMode(0o600)
	if st, err := os.Stat(path); err == nil {
		mode = st.Mode().Perm()
	}
	if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
		return err
	}
	tmp, err := os.CreateTemp(filepath.Dir(path), ".telara-quarantine-*")
	if err != nil {
		return err
	}
	defer os.Remove(tmp.Name())
	if _, err := tmp.Write(body); err != nil {
		tmp.Close()
		return err
	}
	if err := tmp.Chmod(mode); err != nil {
		tmp.Close()
		return err
	}
	if err := tmp.Close(); err != nil {
		return err
	}
	return os.Rename(tmp.Name(), path)
}

// object is a JSON object that keeps its key order and raw values, so a
// client's file changes only by the one entry removed or put back.
type object struct {
	order  []string
	values map[string]json.RawMessage
}

func itemsAt(doc *object, itemsKey string) (json.RawMessage, bool) {
	path := discovery.ItemsKeyPath(itemsKey)
	raw, ok := doc.get(path[0])
	for _, key := range path[1:] {
		if !ok {
			return nil, false
		}
		parent, err := parseObject(raw)
		if err != nil {
			return nil, false
		}
		if raw, ok = parent.get(key); ok && discovery.IsServerEntry(raw) {
			return nil, false
		}
	}
	return raw, ok
}

func setItemsAt(doc *object, itemsKey string, items json.RawMessage) error {
	path := discovery.ItemsKeyPath(itemsKey)
	if len(path) == 1 {
		doc.set(path[0], items)
		return nil
	}
	parent := &object{}
	if raw, ok := doc.get(path[0]); ok {
		if discovery.IsServerEntry(raw) {
			return fmt.Errorf("%s is a server entry, not a list of servers", path[0])
		}
		var err error
		if parent, err = parseObject(raw); err != nil {
			return fmt.Errorf("%s is not an object", path[0])
		}
	}
	if raw, ok := parent.get(path[1]); ok && len(path) == 2 && discovery.IsServerEntry(raw) {
		return fmt.Errorf("%s is a server entry, not a list of servers", itemsKey)
	}
	if err := setItemsAt(parent, strings.Join(path[1:], "/"), items); err != nil {
		return err
	}
	doc.set(path[0], parent.encode())
	return nil
}

func parseObject(data []byte) (*object, error) {
	validation := json.NewDecoder(bytes.NewReader(data))
	validation.UseNumber()
	if err := discovery.ValidateJSONValue(validation, 0); err != nil {
		return nil, fmt.Errorf("ambiguous JSON object: %w", err)
	}
	if _, err := validation.Token(); err != io.EOF {
		return nil, fmt.Errorf("trailing data after the object")
	}
	dec := json.NewDecoder(bytes.NewReader(data))
	tok, err := dec.Token()
	if err != nil {
		return nil, err
	}
	if d, ok := tok.(json.Delim); !ok || d != '{' {
		return nil, fmt.Errorf("not an object")
	}
	o := &object{values: map[string]json.RawMessage{}}
	for dec.More() {
		kt, err := dec.Token()
		if err != nil {
			return nil, err
		}
		key, ok := kt.(string)
		if !ok {
			return nil, fmt.Errorf("object key is not a string")
		}
		var raw json.RawMessage
		if err := dec.Decode(&raw); err != nil {
			return nil, err
		}
		if _, dup := o.values[key]; dup {
			return nil, fmt.Errorf("duplicate object key %q", key)
		}
		o.order = append(o.order, key)
		o.values[key] = raw
	}
	if _, err := dec.Token(); err != nil {
		return nil, err
	}
	if _, err := dec.Token(); err != io.EOF {
		return nil, fmt.Errorf("trailing data after the object")
	}
	return o, nil
}

func (o *object) keys() []string { return append([]string(nil), o.order...) }

func (o *object) get(k string) (json.RawMessage, bool) {
	v, ok := o.values[k]
	return v, ok
}

func (o *object) set(k string, v json.RawMessage) {
	if o.values == nil {
		o.values = map[string]json.RawMessage{}
	}
	if _, ok := o.values[k]; !ok {
		o.order = append(o.order, k)
	}
	o.values[k] = v
}

func (o *object) remove(k string) {
	delete(o.values, k)
	for i, key := range o.order {
		if key == k {
			o.order = append(o.order[:i], o.order[i+1:]...)
			return
		}
	}
}

func (o *object) encode() json.RawMessage {
	var buf bytes.Buffer
	buf.WriteByte('{')
	for i, k := range o.order {
		if i > 0 {
			buf.WriteByte(',')
		}
		kb, _ := json.Marshal(k)
		buf.Write(kb)
		buf.WriteByte(':')
		buf.Write(o.values[k])
	}
	buf.WriteByte('}')
	var out bytes.Buffer
	if err := json.Indent(&out, buf.Bytes(), "", "  "); err != nil {
		return buf.Bytes()
	}
	out.WriteByte('\n')
	return out.Bytes()
}

// Names lists the blocked names, sorted, for reports.
func Names(blocked map[string]bool) []string {
	out := make([]string, 0, len(blocked))
	for n := range blocked {
		out = append(out, n)
	}
	sort.Strings(out)
	return out
}
