package mcpquarantine

import (
	"bytes"
	"encoding/json"
	"fmt"
	"os"
	"sort"
	"strings"
	"time"

	"github.com/pelletier/go-toml/v2"
	"gitlab.com/telara-labs/telara-cli/services/cli/internal/discovery"
)

func quarantineTOML(home string, f discovery.MCPConfigFile, data []byte, blocked map[string]bool, now time.Time) ([]Action, error) {
	spans, err := tomlServerSpans(data, f.ItemsKey)
	if err != nil {
		return nil, fmt.Errorf("%s cannot be quarantined: %w", f.Path, err)
	}
	keys := make([]string, 0, len(spans))
	for key := range spans {
		keys = append(keys, key)
	}
	sort.Strings(keys)
	var doc map[string]any
	if err := toml.Unmarshal(data, &doc); err != nil {
		return nil, fmt.Errorf("%s cannot be quarantined: %w", f.Path, err)
	}
	servers, _ := doc[f.ItemsKey].(map[string]any)
	var actions []Action
	for _, key := range keys {
		fields, _ := servers[key].(map[string]any)
		name, hit := blockedEntry(key, discovery.EntryAddress(fields), blocked)
		if !hit {
			continue
		}
		token := yamlRecordToken(f.Path, f.ItemsKey, key)
		updated, member, err := tomlRemoveServer(data, f.ItemsKey, key, token)
		if err != nil {
			return actions, fmt.Errorf("%s: %w", f.Path, err)
		}
		rec := Record{Server: name, Key: key, ClientID: f.ClientID, Path: f.Path, ItemsKey: f.ItemsKey, Entry: json.RawMessage(`{}`), TOMLMember: string(member), TOMLToken: token, Project: f.Project, QuarantinedAt: now.UTC()}
		recPath, err := writeRecord(home, rec)
		if err != nil {
			return actions, err
		}
		if err := writeFileAtomic(f.Path, updated); err != nil {
			return actions, fmt.Errorf("rewrite %s for %s (record %s retained; entry may remain configured): %w", f.Path, name, recPath, err)
		}
		data = updated
		actions = append(actions, Action{Server: name, ClientID: f.ClientID, Path: f.Path, Kind: "quarantined", Record: recPath})
	}
	return actions, nil
}

func validateTOMLRecord(rec Record) error {
	if rec.Server == "" || rec.Key == "" || !recordServerMatches(rec) || rec.ClientID == "" || rec.Path == "" || rec.ItemsKey == "" || rec.TOMLMember == "" || yamlMarkerToken(rec.TOMLToken) != nil || rec.TOMLToken != yamlRecordToken(rec.Path, rec.ItemsKey, rec.Key) || rec.YAMLMember != "" || rec.YAMLToken != "" || rec.YAMLIDField != "" || rec.ProjectKey != "" || rec.JSONCMember != "" {
		return fmt.Errorf("TOML quarantine record has incomplete or inconsistent identity")
	}
	return nil
}

func reinstateTOML(rec Record, recPath string) (*Action, error) {
	act := &Action{Server: rec.Server, ClientID: rec.ClientID, Path: rec.Path, Record: recPath}
	if err := validateTOMLRecord(rec); err != nil {
		return nil, err
	}
	data, err := os.ReadFile(rec.Path)
	if err != nil {
		return nil, fmt.Errorf("read %s; entry remains quarantined: %w", rec.Path, err)
	}
	spans, err := tomlServerSpans(data, rec.ItemsKey)
	if err != nil {
		return nil, fmt.Errorf("read %s; entry remains quarantined: %w", rec.Path, err)
	}
	for name, span := range spans {
		if !strings.EqualFold(name, rec.Key) {
			continue
		}
		if name != rec.Key || !bytes.Equal(data[span[0]:span[1]], []byte(rec.TOMLMember)) || bytes.Contains(data, []byte("# telara-quarantine:"+rec.TOMLToken)) {
			act.Kind, act.Note = "conflict", "a server with this name exists; the saved entry remains quarantined"
			return act, nil
		}
		if err := os.Remove(recPath); err != nil {
			return nil, fmt.Errorf("entry is present but could not remove %s: %w", recPath, err)
		}
		act.Kind, act.Note = "reinstated", "identical entry was already present"
		return act, nil
	}
	updated, err := tomlRestoreServer(data, rec.ItemsKey, rec.Key, rec.TOMLToken, []byte(rec.TOMLMember))
	if err != nil {
		return nil, fmt.Errorf("restore %s in %s: %w", rec.Server, rec.Path, err)
	}
	if err := writeFileAtomic(rec.Path, updated); err != nil {
		return nil, fmt.Errorf("restore %s in %s: %w", rec.Server, rec.Path, err)
	}
	if err := os.Remove(recPath); err != nil {
		return nil, fmt.Errorf("reinstated %s but could not remove %s: %w", rec.Server, recPath, err)
	}
	act.Kind = "reinstated"
	return act, nil
}
