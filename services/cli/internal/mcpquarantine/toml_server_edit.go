package mcpquarantine

import (
	"bytes"
	"fmt"
	"reflect"
	"strings"

	toml "github.com/pelletier/go-toml/v2"
)

// tomlRemoveServer and tomlRestoreServer only construct candidates in memory.
// The caller must durably store the original bytes before replacing a file.
func tomlRemoveServer(data []byte, itemsKey, name, token string) ([]byte, []byte, error) {
	if err := yamlMarkerToken(token); err != nil {
		return nil, nil, err
	}
	spans, err := tomlServerSpans(data, itemsKey)
	if err != nil {
		return nil, nil, err
	}
	span, ok := spans[name]
	if !ok {
		return nil, nil, fmt.Errorf("TOML server %q is missing", name)
	}
	marker := []byte("# telara-quarantine:" + token + "\n")
	if bytes.Contains(data, bytes.TrimSpace(marker)) {
		return nil, nil, fmt.Errorf("TOML quarantine marker already exists")
	}
	member := bytes.Clone(data[span[0]:span[1]])
	updated := append(bytes.Clone(data[:span[0]]), marker...)
	updated = append(updated, data[span[1]:]...)
	if _, err := tomlServerSpans(updated, itemsKey); err != nil {
		return nil, nil, err
	}
	return updated, member, nil
}

func tomlRestoreServer(data []byte, itemsKey, name, token string, member []byte) ([]byte, error) {
	if err := yamlMarkerToken(token); err != nil {
		return nil, err
	}
	spans, err := tomlServerSpans(data, itemsKey)
	if err != nil {
		return nil, err
	}
	for existing := range spans {
		if strings.EqualFold(existing, name) {
			return nil, fmt.Errorf("server %q already exists", name)
		}
	}
	memberSpans, err := tomlServerSpans(member, itemsKey)
	if err != nil || len(memberSpans) != 1 {
		return nil, fmt.Errorf("saved TOML server is invalid")
	}
	if _, ok := memberSpans[name]; !ok {
		return nil, fmt.Errorf("saved TOML server identity differs")
	}
	marker := []byte("# telara-quarantine:" + token + "\n")
	if bytes.Count(data, marker) != 1 {
		return nil, fmt.Errorf("TOML quarantine marker missing or ambiguous")
	}
	pos := bytes.Index(data, marker)
	if pos != 0 && data[pos-1] != '\n' {
		return nil, fmt.Errorf("TOML quarantine marker is not on its own line")
	}
	updated := append(bytes.Clone(data[:pos]), member...)
	updated = append(updated, data[pos+len(marker):]...)
	var before, after, saved map[string]any
	if err := toml.Unmarshal(data, &before); err != nil {
		return nil, err
	}
	if err := toml.Unmarshal(updated, &after); err != nil {
		return nil, err
	}
	if err := toml.Unmarshal(member, &saved); err != nil {
		return nil, err
	}
	if before == nil {
		before = map[string]any{}
	}
	memberServers, ok := saved[itemsKey].(map[string]any)
	if !ok || len(saved) != 1 || len(memberServers) != 1 {
		return nil, fmt.Errorf("saved TOML contains unrelated values")
	}
	beforeServers, exists := before[itemsKey]
	if !exists {
		beforeServers = map[string]any{}
		before[itemsKey] = beforeServers
	}
	table, ok := beforeServers.(map[string]any)
	if !ok {
		return nil, fmt.Errorf("TOML servers value is not a table")
	}
	table[name] = memberServers[name]
	if !reflect.DeepEqual(before, after) {
		return nil, fmt.Errorf("TOML restore changes unrelated values")
	}
	return updated, nil
}
