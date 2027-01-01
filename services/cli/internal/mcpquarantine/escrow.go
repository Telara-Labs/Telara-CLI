package mcpquarantine

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"net/url"
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"strings"

	"gitlab.com/telara-labs/telara-cli/services/cli/internal/discovery"
)

// Device escrow (TENG-3921, decision 3). Block
// telara-documentation/architecture/estate-remediation.md ("Device escrow").
//
// Known credential locations are stripped before escrow. Opaque positional
// arguments, command text and URL paths can still contain secrets; callers must
// not treat this heuristic as proof that an arbitrary entry is credential-free.

var secretWord = regexp.MustCompile(`(?i)(token|secret|password|passwd|api[-_]?key|apikey|auth|credential|private[-_]?key|bearer|cookie|session)`)

func escrowArgumentURL(arg string) (string, bool, error) {
	prefix, raw := "", arg
	if strings.HasPrefix(arg, "-") {
		if k, value, found := strings.Cut(arg, "="); found {
			prefix, raw = k+"=", value
		}
	}
	lower := strings.ToLower(raw)
	if !(strings.HasPrefix(lower, "https://") || strings.HasPrefix(lower, "http://") || strings.HasPrefix(lower, "wss://") || strings.HasPrefix(lower, "ws://")) {
		return arg, false, nil
	}
	u, err := url.Parse(raw)
	if err != nil || u.Host == "" {
		return "", false, fmt.Errorf("URL argument cannot be safely parsed")
	}
	if u.User == nil && u.RawQuery == "" && u.Fragment == "" {
		return arg, false, nil
	}
	u.User, u.RawQuery, u.Fragment, u.ForceQuery = nil, "", "", false
	return prefix + u.String(), true, nil
}

// StripEntry empties every credential value in one MCP entry.
func StripEntry(raw json.RawMessage) (json.RawMessage, []string, error) {
	if !json.Valid(raw) {
		return nil, nil, fmt.Errorf("the entry is not valid JSON")
	}
	if _, _, err := discovery.CleanJSONC(raw); err != nil {
		return nil, nil, fmt.Errorf("the entry is ambiguous: %w", err)
	}
	decoder := json.NewDecoder(bytes.NewReader(raw))
	decoder.UseNumber()
	var entry map[string]any
	if err := decoder.Decode(&entry); err != nil || entry == nil {
		return nil, nil, fmt.Errorf("the entry is not a JSON object")
	}
	var stripped []string
	var walk func(any, string) error
	walk = func(value any, path string) error {
		switch value := value.(type) {
		case map[string]any:
			for key, item := range value {
				field := key
				if path != "" {
					field = path + "." + key
				}
				lower := strings.ToLower(key)
				switch lower {
				case "env", "envs", "headers", "http_headers":
					m, ok := item.(map[string]any)
					if !ok {
						return fmt.Errorf("%s must be an object before escrow", field)
					}
					for k := range m {
						m[k] = ""
						stripped = append(stripped, field+"."+k)
					}
					continue
				case "args":
					args, ok := item.([]any)
					if !ok {
						return fmt.Errorf("%s must be an array before escrow", field)
					}
					for i := 0; i < len(args); i++ {
						arg, ok := args[i].(string)
						if !ok {
							return fmt.Errorf("%s[%d] must be a string before escrow", field, i)
						}
						if k, _, found := strings.Cut(arg, "="); found && !strings.ContainsAny(k, ":/?#") && secretWord.MatchString(k) {
							args[i] = k + "="
							stripped = append(stripped, fmt.Sprintf("%s[%d]", field, i))
							continue
						}
						if strings.HasPrefix(arg, "-") && !strings.Contains(arg, "=") && secretWord.MatchString(arg) {
							if i+1 >= len(args) {
								return fmt.Errorf("%s[%d] names a secret without a value", field, i)
							}
							if _, ok := args[i+1].(string); !ok {
								return fmt.Errorf("%s[%d] must be a string before escrow", field, i+1)
							}
							args[i+1] = ""
							stripped = append(stripped, fmt.Sprintf("%s[%d]", field, i+1))
							i++
							continue
						}
						clean, changed, err := escrowArgumentURL(arg)
						if err != nil {
							return fmt.Errorf("%s[%d]: %w", field, i, err)
						}
						if changed {
							args[i] = clean
							stripped = append(stripped, fmt.Sprintf("%s[%d]", field, i))
						}
					}
					continue
				case "url", "uri", "endpoint", "base_url", "serverurl":
					rawURL, ok := item.(string)
					if !ok {
						return fmt.Errorf("%s must be a string before escrow", field)
					}
					parsed, err := url.Parse(rawURL)
					if err != nil {
						return fmt.Errorf("%s cannot be safely parsed for escrow", field)
					}
					if parsed.RawQuery != "" || parsed.User != nil {
						parsed.RawQuery, parsed.User = "", nil
						stripped = append(stripped, field+".query")
					}
					if parsed.Fragment != "" {
						parsed.Fragment = ""
						stripped = append(stripped, field+".fragment")
					}
					value[key] = parsed.String()
					continue
				}
				if secretWord.MatchString(key) {
					value[key] = ""
					stripped = append(stripped, field)
					continue
				}
				if err := walk(item, field); err != nil {
					return err
				}
			}
		case []any:
			for i, item := range value {
				if err := walk(item, fmt.Sprintf("%s[%d]", path, i)); err != nil {
					return err
				}
			}
		}
		return nil
	}
	if err := walk(entry, ""); err != nil {
		return nil, nil, err
	}
	out, err := json.Marshal(entry)
	if err != nil {
		return nil, nil, err
	}
	sort.Strings(stripped)
	return out, stripped, nil
}

// HasRecord reports whether a local quarantine record holds this entry.
func HasRecord(homeDir, clientID, key string) (bool, error) {
	entries, err := os.ReadDir(Root(homeDir))
	if errors.Is(err, os.ErrNotExist) {
		return false, nil
	}
	if err != nil {
		return false, fmt.Errorf("read local quarantine records: %w", err)
	}
	found := false
	for _, e := range entries {
		if e.IsDir() || !strings.HasSuffix(e.Name(), ".json") {
			continue
		}
		path := filepath.Join(Root(homeDir), e.Name())
		raw, err := os.ReadFile(path)
		if err != nil {
			return false, fmt.Errorf("read quarantine record %s: %w", path, err)
		}
		var rec Record
		if err := json.Unmarshal(raw, &rec); err != nil || rec.ClientID == "" || rec.Key == "" || rec.Server == "" || rec.Path == "" || rec.ItemsKey == "" || len(rec.Entry) == 0 {
			return false, fmt.Errorf("quarantine record %s is malformed or incomplete", path)
		}
		if rec.ClientID == clientID && rec.Key == key {
			found = true
		}
	}
	return found, nil
}

// ReadRecord loads one local quarantine record.
func ReadRecord(path string) (Record, error) {
	var rec Record
	raw, err := os.ReadFile(path)
	if err != nil {
		return rec, err
	}
	return rec, json.Unmarshal(raw, &rec)
}

// LocalOnlyRecords reports snapshots remote escrow cannot restore. A partial read must not
// make a missing remote backup appear healthy on the next scan.
func LocalOnlyRecords(homeDir string) ([]Record, error) {
	entries, err := os.ReadDir(Root(homeDir))
	if errors.Is(err, os.ErrNotExist) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	var records []Record
	for _, entry := range entries {
		if entry.IsDir() || !strings.HasSuffix(entry.Name(), ".json") {
			continue
		}
		path := filepath.Join(Root(homeDir), entry.Name())
		rec, err := ReadRecord(path)
		if err != nil || rec.Server == "" || rec.Key == "" || rec.ClientID == "" || rec.Path == "" || rec.ItemsKey == "" || len(rec.Entry) == 0 {
			return nil, fmt.Errorf("cannot inspect quarantine record %s for local-only escrow", path)
		}
		if rec.Project || rec.YAMLIDField != "" || rec.YAMLToken != "" || rec.YAMLMember != "" || rec.TOMLToken != "" || rec.TOMLMember != "" {
			records = append(records, rec)
		}
	}
	return records, nil
}

// RestoreFromEscrow puts an escrowed (credential-free) entry back into the
// client's user-level file. It never overwrites an entry added back by hand.
func RestoreFromEscrow(homeDir, clientID, itemsKey, key string, entry json.RawMessage) (Action, error) {
	act := Action{ClientID: clientID}
	var target *discovery.MCPConfigFile
	for _, f := range discovery.QuarantinableMCPFiles(homeDir) {
		if f.ClientID == clientID && f.ItemsKey == itemsKey {
			if target != nil && target.Path != f.Path {
				return act, fmt.Errorf("cannot restore %s from escrow: %s has multiple candidate configuration paths and the original path is unknown", key, clientID)
			}
			f := f
			target = &f
		}
	}
	if target == nil {
		return act, fmt.Errorf("no user-level %s MCP file to restore %s into", clientID, key)
	}
	act.Path = target.Path
	data, err := os.ReadFile(target.Path)
	if errors.Is(err, os.ErrNotExist) {
		data = []byte("{}")
	} else if err != nil {
		return act, fmt.Errorf("read %s: %w", target.Path, err)
	}
	doc, err := parseObject(data)
	if err != nil {
		return act, fmt.Errorf("%s is not a JSON object: %w", target.Path, err)
	}
	items := &object{}
	if raw, ok := itemsAt(doc, itemsKey); ok {
		if items, err = parseObject(raw); err != nil {
			return act, fmt.Errorf("%s %s is not an object", target.Path, itemsKey)
		}
	}
	if _, exists := items.get(key); exists {
		act.Kind, act.Note = "conflict", "a server with this name was added back by hand; the escrowed entry was not merged"
		return act, nil
	}
	items.set(key, entry)
	if err := setItemsAt(doc, itemsKey, items.encode()); err != nil {
		return act, fmt.Errorf("%s: %w", target.Path, err)
	}
	if err := os.MkdirAll(filepath.Dir(target.Path), 0o700); err != nil {
		return act, err
	}
	if err := writeFileAtomic(target.Path, doc.encode()); err != nil {
		return act, fmt.Errorf("rewrite %s: %w", target.Path, err)
	}
	act.Kind = "reinstated_from_escrow"
	return act, nil
}
