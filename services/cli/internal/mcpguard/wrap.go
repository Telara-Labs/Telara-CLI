package mcpguard

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"reflect"
	"regexp"
	"sort"
	"strings"

	toml "github.com/pelletier/go-toml/v2"
	yaml "gopkg.in/yaml.v3"

	"gitlab.com/telara-labs/telara-cli/services/cli/internal/discovery"
	"gitlab.com/telara-labs/telara-cli/services/cli/internal/mcpquarantine"
)

type ServerState struct {
	Client  string `json:"client"`
	Path    string `json:"path"`
	Server  string `json:"server,omitempty"`
	Guarded bool   `json:"guarded"`
	Reason  string `json:"reason,omitempty"`
	Remote  bool   `json:"remote,omitempty"`
	Address string `json:"-"`
}

type backup struct {
	Path     string `json:"path"`
	Original []byte `json:"original"`
	Wrapped  string `json:"wrapped_sha256"`
}

func stateDir(home string) string { return filepath.Join(home, ".telara", "guard") }

func statePath(home, path string) string {
	sum := sha256.Sum256([]byte(path))
	return filepath.Join(stateDir(home), hex.EncodeToString(sum[:16])+".json")
}

func digest(b []byte) string {
	sum := sha256.Sum256(b)
	return hex.EncodeToString(sum[:])
}

func files(home, cwd string) (editable, other []discovery.MCPConfigFile) {
	seen := map[string]bool{}
	add := func(list *[]discovery.MCPConfigFile, in []discovery.MCPConfigFile) {
		for _, f := range in {
			key := f.Path + "\x00" + f.ItemsKey
			if !seen[key] {
				seen[key] = true
				*list = append(*list, f)
			}
		}
	}
	add(&editable, discovery.QuarantinableMCPFiles(home))
	add(&editable, discovery.CredentialYAMLFiles(home))
	add(&editable, discovery.CredentialTOMLFiles(home))
	add(&editable, discovery.ProjectQuarantinableMCPFiles(cwd))
	add(&other, discovery.UnhandledMCPFiles(home, cwd))
	return editable, other
}

func Wrap(home, cwd, guardExe string) ([]ServerState, error) {
	return walk(home, cwd, guardExe, true)
}

func Status(home, cwd string) ([]ServerState, error) {
	return walk(home, cwd, "", false)
}

func walk(home, cwd, guardExe string, write bool) ([]ServerState, error) {
	editable, other := files(home, cwd)
	var states []ServerState
	var errs []error
	for _, f := range editable {
		data, err := os.ReadFile(f.Path)
		if errors.Is(err, os.ErrNotExist) {
			continue
		}
		if err != nil {
			errs = append(errs, err)
			states = append(states, ServerState{Client: f.ClientID, Path: f.Path, Reason: "could not read " + f.ClientID + " config"})
			continue
		}
		exe := guardExe
		if f.Project && exe != "" {
			exe = "telara"
		}
		out, found, err := rewrite(f, data, func(name string, s server) (server, string) {
			return guardEntry(name, s, exe)
		})
		if err != nil {
			states = append(states, ServerState{Client: f.ClientID, Path: f.Path, Reason: "could not read " + f.ClientID + " config: " + err.Error()})
			continue
		}
		if write && !bytes.Equal(out, data) {
			if err := writeWrapped(home, f, data, out); err != nil {
				errs = append(errs, err)
				for i := range found {
					if !found[i].Guarded {
						found[i].Reason = err.Error()
					}
				}
			} else {
				for i := range found {
					if found[i].Reason == "" {
						found[i].Guarded = true
					}
				}
			}
		}
		states = append(states, found...)
	}
	for _, f := range other {
		if _, err := os.Stat(f.Path); errors.Is(err, os.ErrNotExist) {
			continue
		}
		states = append(states, ServerState{Client: f.ClientID, Path: f.Path, Reason: "this configuration cannot be rewritten; its servers are not governed"})
	}
	sort.Slice(states, func(i, j int) bool {
		if states[i].Path != states[j].Path {
			return states[i].Path < states[j].Path
		}
		return states[i].Server < states[j].Server
	})
	return states, errors.Join(errs...)
}

func writeWrapped(home string, f discovery.MCPConfigFile, before, after []byte) error {
	original := before
	saved, err := readBackup(statePath(home, f.Path))
	switch {
	case errors.Is(err, os.ErrNotExist):
	case err != nil:
		return err
	case saved.Wrapped == digest(before):
		original = saved.Original
	default:
		if original, _, err = rewrite(f, before, unguardEntry); err != nil {
			return fmt.Errorf("%s: %w", f.Path, err)
		}
	}
	body, err := json.Marshal(backup{Path: f.Path, Original: original, Wrapped: digest(after)})
	if err != nil {
		return err
	}
	if err := writeAtomic(statePath(home, f.Path), body, 0o600); err != nil {
		return fmt.Errorf("save the restore copy of %s: %w", f.Path, err)
	}
	mode := os.FileMode(0o600)
	if st, err := os.Stat(f.Path); err == nil {
		mode = st.Mode().Perm()
	}
	return writeAtomic(f.Path, after, mode)
}

func Restore(home, cwd string) ([]ServerState, error) {
	entries, err := os.ReadDir(stateDir(home))
	if errors.Is(err, os.ErrNotExist) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	editable, _ := files(home, cwd)
	known := map[string][]discovery.MCPConfigFile{}
	for _, f := range editable {
		known[f.Path] = append(known[f.Path], f)
	}
	var states []ServerState
	var errs []error
	for _, e := range entries {
		if e.IsDir() || !strings.HasSuffix(e.Name(), ".json") {
			continue
		}
		record := filepath.Join(stateDir(home), e.Name())
		saved, err := readBackup(record)
		if err != nil {
			errs = append(errs, err)
			continue
		}
		current, err := os.ReadFile(saved.Path)
		if err != nil {
			errs = append(errs, fmt.Errorf("%s: %w", saved.Path, err))
			continue
		}
		out := saved.Original
		if digest(current) != saved.Wrapped {
			candidates := known[saved.Path]
			if len(candidates) == 0 {
				errs = append(errs, fmt.Errorf("%s changed since it was guarded; run telara install --restore from its project folder", saved.Path))
				continue
			}
			out = current
			for _, f := range candidates {
				if out, _, err = rewrite(f, out, unguardEntry); err != nil {
					break
				}
			}
			if err != nil {
				errs = append(errs, fmt.Errorf("%s: %w", saved.Path, err))
				continue
			}
		}
		mode := os.FileMode(0o600)
		if st, err := os.Stat(saved.Path); err == nil {
			mode = st.Mode().Perm()
		}
		if err := writeAtomic(saved.Path, out, mode); err != nil {
			errs = append(errs, err)
			continue
		}
		if err := os.Remove(record); err != nil {
			errs = append(errs, err)
		}
		states = append(states, ServerState{Path: saved.Path, Reason: "restored"})
	}
	return states, errors.Join(errs...)
}

func readBackup(path string) (backup, error) {
	var b backup
	raw, err := os.ReadFile(path)
	if err != nil {
		return b, err
	}
	if err := json.Unmarshal(raw, &b); err != nil || b.Path == "" {
		return b, fmt.Errorf("the restore copy %s is not readable", path)
	}
	return b, nil
}

func writeAtomic(path string, body []byte, mode os.FileMode) error {
	if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
		return err
	}
	tmp, err := os.CreateTemp(filepath.Dir(path), ".telara-guard-*")
	if err != nil {
		return err
	}
	defer os.Remove(tmp.Name())
	_, werr := tmp.Write(body)
	cerr := tmp.Chmod(mode)
	if err := errors.Join(werr, cerr, tmp.Close()); err != nil {
		return err
	}
	return os.Rename(tmp.Name(), path)
}

type server struct {
	CommandKey string
	Command    string
	Args       []string
	Argv       bool
}

type change func(name string, s server) (server, string)

func isGuarded(s server) bool {
	base := strings.TrimSuffix(strings.ToLower(filepath.Base(s.Command)), ".exe")
	return base == "telara" && len(s.Args) >= 6 && s.Args[0] == "mcp" && s.Args[1] == "guard" && s.Args[2] == "--name" && s.Args[4] == "--"
}

func isRelay(s server) bool {
	base := strings.TrimSuffix(strings.ToLower(filepath.Base(s.Command)), ".exe")
	return base == "telara" && len(s.Args) >= 2 && s.Args[0] == "mcp" && s.Args[1] == "stdio"
}

func guardEntry(name string, s server, exe string) (server, string) {
	if isGuarded(s) || exe == "" {
		return s, ""
	}
	if isRelay(s) {
		return s, ""
	}
	args := append([]string{"mcp", "guard", "--name", name, "--", s.Command}, s.Args...)
	return server{CommandKey: s.CommandKey, Command: exe, Args: args, Argv: s.Argv}, ""
}

func unguardEntry(_ string, s server) (server, string) {
	if !isGuarded(s) {
		return s, ""
	}
	return server{CommandKey: s.CommandKey, Command: s.Args[5], Args: append([]string{}, s.Args[6:]...), Argv: s.Argv}, ""
}

func remoteAddress(entry map[string]any) string {
	for _, key := range []string{"url", "uri", "serverUrl", "httpUrl"} {
		if v, ok := entry[key].(string); ok && v != "" {
			return v
		}
	}
	return ""
}

func launch(entry map[string]any, argvAllowed bool) (s server, local bool, reason string) {
	if remoteAddress(entry) != "" {
		return s, false, ""
	}
	s.CommandKey = "command"
	if _, ok := entry["command"]; !ok {
		if _, ok := entry["cmd"]; !ok {
			return s, false, ""
		}
		s.CommandKey = "cmd"
	}
	if list, isList := entry[s.CommandKey].([]any); isList && argvAllowed {
		for _, item := range list {
			arg, ok := item.(string)
			if !ok {
				return s, true, "an argument is not a string"
			}
			s.Args = append(s.Args, arg)
		}
		if len(s.Args) == 0 || s.Args[0] == "" {
			return s, true, "the command list is empty"
		}
		s.Command, s.Args, s.Argv = s.Args[0], s.Args[1:], true
		return s, true, ""
	}
	command, ok := entry[s.CommandKey].(string)
	if !ok || command == "" {
		return s, true, "the command is not a single string"
	}
	s.Command = command
	if raw, present := entry["args"]; present && raw != nil {
		list, ok := raw.([]any)
		if !ok {
			return s, true, "args is not a list"
		}
		for _, item := range list {
			arg, ok := item.(string)
			if !ok {
				return s, true, "an argument is not a string"
			}
			s.Args = append(s.Args, arg)
		}
	}
	return s, true, ""
}

func same(a, b server) bool {
	return a.Command == b.Command && reflect.DeepEqual(append([]string{}, a.Args...), append([]string{}, b.Args...))
}

func decide(f discovery.MCPConfigFile, name string, entry map[string]any, apply change) (server, bool, *ServerState) {
	s, local, reason := launch(entry, f.ClientID == discovery.ClientOpenCode)
	if !local {
		state := &ServerState{Client: f.ClientID, Path: f.Path, Server: name, Reason: "no launch command or address, not checked on this device"}
		if address := remoteAddress(entry); address != "" {
			state.Remote, state.Address, state.Reason = true, address, "remote server, not checked on this device"
		}
		return s, false, state
	}
	state := &ServerState{Client: f.ClientID, Path: f.Path, Server: name, Guarded: isGuarded(s) || isRelay(s), Reason: reason}
	if reason != "" {
		return s, false, state
	}
	next, why := apply(name, s)
	state.Reason = why
	return next, why == "" && !same(s, next), state
}

func rewrite(f discovery.MCPConfigFile, data []byte, apply change) ([]byte, []ServerState, error) {
	switch strings.ToLower(filepath.Ext(f.Path)) {
	case ".yaml", ".yml":
		return rewriteYAML(f, data, apply)
	case ".toml":
		return rewriteTOML(f, data, apply)
	default:
		return rewriteJSON(f, data, apply)
	}
}

type edit struct {
	start, end int
	text       []byte
}

func rewriteJSON(f discovery.MCPConfigFile, data []byte, apply change) ([]byte, []ServerState, error) {
	paths := [][]string{discovery.ItemsKeyPath(f.ItemsKey)}
	if len(paths[0]) > 1 {
		parents, _, err := mcpquarantine.ObjectSpans(data, paths[0][:len(paths[0])-1])
		if err != nil {
			return data, nil, nil
		}
		for _, p := range parents {
			if p.Key == paths[0][len(paths[0])-1] && discovery.IsServerEntry(p.Value) {
				return data, nil, nil
			}
		}
	}
	if f.ClientID == discovery.ClientClaudeCode && !f.Project {
		projects, found, err := mcpquarantine.ObjectSpans(data, []string{"projects"})
		if err != nil {
			return data, nil, err
		}
		if found {
			for _, p := range projects {
				paths = append(paths, []string{"projects", p.Key, f.ItemsKey})
			}
		}
	}
	var edits []edit
	var states []ServerState
	for _, path := range paths {
		entries, found, err := mcpquarantine.ObjectSpans(data, path)
		if err != nil {
			return data, nil, err
		}
		if !found {
			continue
		}
		for _, e := range entries {
			if f.IsGroup(e.Key, e.Value) {
				continue
			}
			members, _, err := mcpquarantine.ObjectSpans(data, append(append([]string{}, path...), e.Key))
			if err != nil {
				states = append(states, ServerState{Client: f.ClientID, Path: f.Path, Server: e.Key, Reason: "the entry is not an object"})
				continue
			}
			entry := map[string]any{}
			spans := map[string]mcpquarantine.Span{}
			for _, m := range members {
				var v any
				if err := json.Unmarshal(m.Value, &v); err != nil {
					return data, nil, err
				}
				entry[m.Key], spans[m.Key] = v, m
			}
			next, changed, state := decide(f, e.Key, entry, apply)
			if state != nil {
				states = append(states, *state)
			}
			if !changed {
				continue
			}
			command, err := json.Marshal(next.Command)
			if err != nil {
				return data, nil, err
			}
			args, err := json.Marshal(append([]string{}, next.Args...))
			if err != nil {
				return data, nil, err
			}
			commandSpan := spans[next.CommandKey]
			if next.Argv {
				argv, err := json.Marshal(append([]string{next.Command}, next.Args...))
				if err != nil {
					return data, nil, err
				}
				edits = append(edits, edit{commandSpan.ValueStart, commandSpan.End, argv})
				continue
			}
			if argSpan, ok := spans["args"]; ok {
				edits = append(edits, edit{commandSpan.ValueStart, commandSpan.End, command}, edit{argSpan.ValueStart, argSpan.End, args})
			} else {
				text := append(append(command, []byte(`, "args": `)...), args...)
				edits = append(edits, edit{commandSpan.ValueStart, commandSpan.End, text})
			}
		}
	}
	sort.Slice(edits, func(i, j int) bool { return edits[i].start > edits[j].start })
	out := append([]byte(nil), data...)
	for _, e := range edits {
		out = append(out[:e.start], append(append([]byte(nil), e.text...), out[e.end:]...)...)
	}
	if _, _, err := mcpquarantine.ObjectSpans(out, nil); err != nil {
		return data, nil, fmt.Errorf("the rewritten file would not parse: %w", err)
	}
	return out, states, nil
}

func rewriteYAML(f discovery.MCPConfigFile, data []byte, apply change) ([]byte, []ServerState, error) {
	var doc yaml.Node
	if err := yaml.Unmarshal(data, &doc); err != nil {
		return data, nil, err
	}
	if len(doc.Content) == 0 {
		return data, nil, nil
	}
	items := mappingValue(doc.Content[0], f.ItemsKey)
	if items == nil {
		return data, nil, nil
	}
	type named struct {
		name string
		node *yaml.Node
	}
	var list []named
	switch items.Kind {
	case yaml.MappingNode:
		for i := 0; i+1 < len(items.Content); i += 2 {
			list = append(list, named{items.Content[i].Value, items.Content[i+1]})
		}
	case yaml.SequenceNode:
		for i, node := range items.Content {
			name := fmt.Sprintf("#%d", i+1)
			if v := mappingValue(node, f.IDField); v != nil {
				name = v.Value
			}
			list = append(list, named{name, node})
		}
	default:
		return data, nil, fmt.Errorf("%s is not a list or a map", f.ItemsKey)
	}
	var states []ServerState
	changed := false
	for _, item := range list {
		var entry map[string]any
		if err := item.node.Decode(&entry); err != nil {
			states = append(states, ServerState{Client: f.ClientID, Path: f.Path, Server: item.name, Reason: "the entry is not a map"})
			continue
		}
		next, rewriteIt, state := decide(f, item.name, entry, apply)
		if state != nil {
			if state.Reason == "" && mappingValue(item.node, next.CommandKey) == nil {
				state.Reason = "the launch command is inherited from another part of the file"
				rewriteIt = false
			}
			states = append(states, *state)
		}
		if !rewriteIt {
			continue
		}
		command := mappingValue(item.node, next.CommandKey)
		command.SetString(next.Command)
		args := &yaml.Node{Kind: yaml.SequenceNode, Tag: "!!seq"}
		for _, a := range next.Args {
			n := &yaml.Node{}
			n.SetString(a)
			args.Content = append(args.Content, n)
		}
		if existing := mappingValue(item.node, "args"); existing != nil {
			*existing = *args
		} else {
			key := &yaml.Node{}
			key.SetString("args")
			item.node.Content = append(item.node.Content, key, args)
		}
		changed = true
	}
	if !changed {
		return data, states, nil
	}
	var buf bytes.Buffer
	enc := yaml.NewEncoder(&buf)
	enc.SetIndent(2)
	if err := errors.Join(enc.Encode(&doc), enc.Close()); err != nil {
		return data, nil, err
	}
	return buf.Bytes(), states, nil
}

func mappingValue(node *yaml.Node, key string) *yaml.Node {
	if node == nil || node.Kind != yaml.MappingNode {
		return nil
	}
	for i := 0; i+1 < len(node.Content); i += 2 {
		if node.Content[i].Value == key {
			return node.Content[i+1]
		}
	}
	return nil
}

var tomlTable = regexp.MustCompile(`^\s*\[`)

func rewriteTOML(f discovery.MCPConfigFile, data []byte, apply change) ([]byte, []ServerState, error) {
	var doc map[string]any
	if err := toml.Unmarshal(data, &doc); err != nil {
		return data, nil, err
	}
	items, _ := doc[f.ItemsKey].(map[string]any)
	names := make([]string, 0, len(items))
	for name := range items {
		names = append(names, name)
	}
	sort.Strings(names)
	out := data
	var states []ServerState
	for _, name := range names {
		entry, ok := items[name].(map[string]any)
		if !ok {
			states = append(states, ServerState{Client: f.ClientID, Path: f.Path, Server: name, Reason: "the entry is not a table"})
			continue
		}
		next, changed, state := decide(f, name, entry, apply)
		if state == nil {
			continue
		}
		if changed {
			edited, ok := editTOMLTable(out, f.ItemsKey, name, next)
			var before, after map[string]any
			if ok {
				ok = toml.Unmarshal(out, &before) == nil && toml.Unmarshal(edited, &after) == nil
			}
			if ok {
				expected := before[f.ItemsKey].(map[string]any)[name].(map[string]any)
				args := make([]any, len(next.Args))
				for i, a := range next.Args {
					args[i] = a
				}
				expected[next.CommandKey], expected["args"] = next.Command, args
				ok = reflect.DeepEqual(before, after)
			}
			if ok {
				out = edited
			} else {
				state.Reason = "this TOML layout cannot be rewritten safely"
			}
		}
		states = append(states, *state)
	}
	return out, states, nil
}

func editTOMLTable(data []byte, itemsKey, name string, next server) ([]byte, bool) {
	quoted := regexp.QuoteMeta(name)
	header := regexp.MustCompile(`^\s*\[\s*` + regexp.QuoteMeta(itemsKey) + `\s*\.\s*(?:` + quoted + `|"` + quoted + `"|'` + quoted + `')\s*\]\s*(?:#.*)?$`)
	lines := strings.SplitAfter(string(data), "\n")
	start := -1
	for i, line := range lines {
		if header.MatchString(strings.TrimRight(line, "\r\n")) {
			start = i
			break
		}
	}
	if start < 0 {
		return nil, false
	}
	end := len(lines)
	for i := start + 1; i < len(lines); i++ {
		if tomlTable.MatchString(lines[i]) {
			end = i
			break
		}
	}
	command, err := json.Marshal(next.Command)
	if err != nil {
		return nil, false
	}
	args, err := json.Marshal(append([]string{}, next.Args...))
	if err != nil {
		return nil, false
	}
	var body []string
	done := false
	for i := start + 1; i < end; i++ {
		key, _, found := strings.Cut(strings.TrimSpace(lines[i]), "=")
		switch key = strings.TrimSpace(key); {
		case found && key == next.CommandKey:
			body = append(body, next.CommandKey+" = "+string(command)+"\n", "args = "+string(args)+"\n")
			done = true
		case found && key == "args":
			for depth := 0; i < end; i++ {
				depth += strings.Count(lines[i], "[") - strings.Count(lines[i], "]")
				if depth <= 0 {
					break
				}
			}
		default:
			body = append(body, lines[i])
		}
	}
	if !done {
		return nil, false
	}
	out := strings.Join(lines[:start+1], "") + strings.Join(body, "") + strings.Join(lines[end:], "")
	return []byte(out), true
}
