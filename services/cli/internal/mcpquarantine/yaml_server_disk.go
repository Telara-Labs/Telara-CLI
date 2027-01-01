package mcpquarantine

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"os"
	"strings"
	"time"

	"gitlab.com/telara-labs/telara-cli/services/cli/internal/discovery"
)

func quarantineYAML(home string, f discovery.MCPConfigFile, data []byte, blocked map[string]bool, now time.Time) ([]Action, error) {
	entries, err := yamlServerIndex(data, f.ItemsKey, f.IDField)
	if err != nil {
		return nil, fmt.Errorf("%s cannot be quarantined: %w", f.Path, err)
	}
	var actions []Action
	for _, entry := range entries {
		var fields map[string]any
		if err := entry.Node.Decode(&fields); err != nil {
			return actions, fmt.Errorf("%s: read server %q: %w", f.Path, entry.Name, err)
		}
		name, hit := blockedEntry(entry.Name, discovery.EntryAddress(fields), blocked)
		if !hit {
			continue
		}
		token := yamlRecordToken(f.Path, f.ItemsKey, entry.Name)
		updated, member, err := yamlRemoveServer(data, f.ItemsKey, f.IDField, entry.Name, token)
		if err != nil {
			return actions, fmt.Errorf("%s: %w", f.Path, err)
		}
		rec := Record{Server: name, Key: entry.Name, ClientID: f.ClientID, Path: f.Path, ItemsKey: f.ItemsKey, Entry: json.RawMessage(`{}`), YAMLMember: string(member), YAMLIDField: f.IDField, YAMLToken: token, QuarantinedAt: now.UTC()}
		recPath, err := writeRecord(home, rec)
		if err != nil {
			return actions, err
		}
		if err := writeFileAtomic(f.Path, updated); err != nil {
			return actions, fmt.Errorf("rewrite %s for %s (record %s is retained; entry may remain configured): %w", f.Path, name, recPath, err)
		}
		data = updated
		actions = append(actions, Action{Server: name, ClientID: f.ClientID, Path: f.Path, Kind: "quarantined", Record: recPath})
	}
	return actions, nil
}

func yamlRecordToken(path, itemsKey, key string) string {
	sum := sha256.Sum256([]byte(path + "\x00" + itemsKey + "\x00" + key))
	return hex.EncodeToString(sum[:])
}

func validateYAMLRecord(rec Record) error {
	if rec.Server == "" || rec.Key == "" || !recordServerMatches(rec) || rec.ClientID == "" || rec.Path == "" || rec.ItemsKey == "" || rec.YAMLMember == "" || rec.YAMLIDField == "" || yamlMarkerToken(rec.YAMLToken) != nil || rec.YAMLToken != yamlRecordToken(rec.Path, rec.ItemsKey, rec.Key) {
		return fmt.Errorf("YAML quarantine record has incomplete or inconsistent identity")
	}
	return nil
}

func reinstateYAML(rec Record, recPath string) (*Action, error) {
	act := &Action{Server: rec.Server, ClientID: rec.ClientID, Path: rec.Path, Record: recPath}
	if err := validateYAMLRecord(rec); err != nil {
		return nil, fmt.Errorf("YAML quarantine record %s: %w", recPath, err)
	}
	data, err := os.ReadFile(rec.Path)
	if err != nil {
		return nil, fmt.Errorf("read %s; entry remains quarantined: %w", rec.Path, err)
	}
	entries, err := yamlServerIndex(data, rec.ItemsKey, rec.YAMLIDField)
	if err != nil {
		return nil, fmt.Errorf("read %s; entry remains quarantined: %w", rec.Path, err)
	}
	for _, entry := range entries {
		if !strings.EqualFold(entry.Name, rec.Key) {
			continue
		}
		spans, spanErr := yamlServerSpans(data, rec.ItemsKey, rec.YAMLIDField)
		span, ok := spans[entry.Name]
		if spanErr != nil || !ok || entry.Name != rec.Key || !bytes.Equal(data[span[0]:span[1]], []byte(rec.YAMLMember)) || bytes.Contains(data, []byte("# telara-quarantine:"+rec.YAMLToken)) {
			act.Kind, act.Note = "conflict", "a server with this name exists; the saved entry remains quarantined"
			return act, nil
		}
		// A failed removal or interrupted cleanup left the identical entry live.
		if err := os.Remove(recPath); err != nil {
			return nil, fmt.Errorf("entry is already present but could not remove %s: %w", recPath, err)
		}
		act.Kind, act.Note = "reinstated", "identical entry was already present"
		return act, nil
	}
	updated, err := yamlRestoreServer(data, rec.ItemsKey, rec.YAMLIDField, rec.Key, rec.YAMLToken, []byte(rec.YAMLMember))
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
