package mcpquarantine

import (
	"bytes"
	"fmt"
	"reflect"
	"strings"

	toml "github.com/pelletier/go-toml/v2"
	"github.com/pelletier/go-toml/v2/unstable"
)

// tomlServerSpans locates contiguous explicit server-table blocks. It rejects
// any server without one unambiguous block; callers must not treat that error
// as an empty inventory. It does not yet mutate a file or enable quarantine.
func tomlServerSpans(data []byte, itemsKey string) (map[string][2]int, error) {
	var doc map[string]any
	if err := toml.Unmarshal(data, &doc); err != nil {
		return nil, err
	}
	value, present := doc[itemsKey]
	if !present {
		return map[string][2]int{}, nil
	}
	servers, ok := value.(map[string]any)
	if !ok {
		return nil, fmt.Errorf("%s is not a table", itemsKey)
	}
	seen := map[string]bool{}
	for name, value := range servers {
		canonical := strings.ToLower(name)
		if strings.TrimSpace(name) == "" || seen[canonical] {
			return nil, fmt.Errorf("ambiguous server name %q", name)
		}
		seen[canonical] = true
		if _, ok := value.(map[string]any); !ok {
			return nil, fmt.Errorf("server %q is not a table", name)
		}
	}
	type header struct {
		start int
		key   []string
	}
	var headers []header
	var parser unstable.Parser
	parser.Reset(data)
	for parser.NextExpression() {
		expr := parser.Expression()
		if expr.Kind != unstable.Table && expr.Kind != unstable.ArrayTable {
			continue
		}
		var key []string
		iter := expr.Key()
		start := -1
		for iter.Next() {
			node := iter.Node()
			if start < 0 {
				start = int(node.Raw.Offset)
			}
			key = append(key, string(node.Data))
		}
		if start < 0 {
			return nil, fmt.Errorf("TOML table has no key")
		}
		start = bytes.LastIndexByte(data[:start], '\n') + 1
		if expr.Kind == unstable.ArrayTable && len(key) > 0 && key[0] == itemsKey {
			return nil, fmt.Errorf("array tables under %s cannot be safely quarantined", itemsKey)
		}
		headers = append(headers, header{start: start, key: key})
	}
	if err := parser.Error(); err != nil {
		return nil, err
	}
	spans := map[string][2]int{}
	for i, h := range headers {
		if len(h.key) < 2 || h.key[0] != itemsKey {
			continue
		}
		name := h.key[1]
		if _, exists := servers[name]; !exists {
			return nil, fmt.Errorf("unknown TOML server table %q", name)
		}
		end := len(data)
		if i+1 < len(headers) {
			end = headers[i+1].start
		}
		span, exists := spans[name]
		if exists && span[1] != h.start {
			return nil, fmt.Errorf("server %q has non-contiguous tables", name)
		}
		if !exists {
			span[0] = h.start
		}
		span[1] = end
		spans[name] = span
	}
	for name := range servers {
		if _, ok := spans[name]; !ok {
			return nil, fmt.Errorf("server %q has no supported explicit table span", name)
		}
		span := spans[name]
		// Comments and blank lines after the last expression may describe the
		// following table (or the rest of the file). Leave them in place.
		// The semantic check below also catches a line that only looks like a
		// comment but actually belongs to a multiline value.
		for span[1] > span[0] {
			end := span[1]
			if data[end-1] == '\n' {
				end--
			}
			lineStart := bytes.LastIndexByte(data[span[0]:end], '\n') + span[0] + 1
			line := strings.TrimSpace(string(data[lineStart:end]))
			if line != "" && !strings.HasPrefix(line, "#") {
				break
			}
			span[1] = lineStart
		}
		spans[name] = span
		candidate := append(bytes.Clone(data[:span[0]]), data[span[1]:]...)
		var after, expected map[string]any
		if err := toml.Unmarshal(candidate, &after); err != nil {
			return nil, fmt.Errorf("remove %q: %w", name, err)
		}
		if err := toml.Unmarshal(data, &expected); err != nil {
			return nil, err
		}
		remaining := expected[itemsKey].(map[string]any)
		delete(remaining, name)
		if len(remaining) == 0 {
			if _, exists := after[itemsKey]; !exists {
				delete(expected, itemsKey)
			}
		}
		if len(after) == 0 && len(expected) == 0 {
			continue
		}
		if !reflect.DeepEqual(expected, after) {
			return nil, fmt.Errorf("server %q does not have an isolated safe span", name)
		}
	}
	return spans, nil
}
