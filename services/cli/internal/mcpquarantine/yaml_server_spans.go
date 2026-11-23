package mcpquarantine

import (
	"bytes"
	"fmt"
)

// yamlServerSpans finds the exact source bytes occupied by each indexed entry.
// It does not rewrite the file. Unsupported or ambiguous layouts are errors.
func yamlServerSpans(data []byte, itemsKey, idField string) (map[string][2]int, error) {
	entries, err := yamlServerIndex(data, itemsKey, idField)
	if err != nil {
		return nil, err
	}
	lines := bytes.SplitAfter(data, []byte("\n"))
	offsets := make([]int, len(lines)+1)
	for i, line := range lines {
		offsets[i+1] = offsets[i] + len(line)
	}
	spans := make(map[string][2]int, len(entries))
	for _, entry := range entries {
		start := entry.Line - 1
		if start < 0 || start >= len(lines) {
			return nil, fmt.Errorf("invalid YAML location for server %q", entry.Name)
		}
		indent, content, err := yamlLineIndent(lines[start])
		if err != nil {
			return nil, err
		}
		if idField != "_key" && !(bytes.HasPrefix(content, []byte("- ")) || bytes.HasPrefix(content, []byte("-\t"))) {
			// yaml.v3 locates a mapping at its first field when the list
			// marker is on a separate line. Include that marker in the span.
			marker := start - 1
			for marker >= 0 {
				_, previous, lineErr := yamlLineIndent(lines[marker])
				if lineErr != nil {
					return nil, lineErr
				}
				if len(previous) != 0 && previous[0] != '#' {
					break
				}
				marker--
			}
			if marker < 0 {
				return nil, fmt.Errorf("server %q uses an unsupported YAML list layout", entry.Name)
			}
			prevIndent, prev, prevErr := yamlLineIndent(lines[marker])
			if prevErr != nil || !bytes.Equal(prev, []byte("-")) || prevIndent >= indent {
				return nil, fmt.Errorf("server %q uses an unsupported YAML list layout", entry.Name)
			}
			start = marker
			indent = prevIndent
		}
		if idField == "_key" && (bytes.Equal(content, []byte("?")) || bytes.HasPrefix(content, []byte("? "))) {
			return nil, fmt.Errorf("server %q uses an explicit YAML mapping key", entry.Name)
		}
		end := start + 1
		for end < len(lines) {
			lineIndent, body, err := yamlLineIndent(lines[end])
			if err != nil {
				return nil, err
			}
			if len(body) > 0 && body[0] != '#' && lineIndent <= indent {
				break
			}
			end++
		}
		// Comments and blank lines at the collection indentation can belong to
		// the following entry or the surrounding document, so leave them there.
		for end > start+1 {
			lineIndent, body, _ := yamlLineIndent(lines[end-1])
			if len(body) == 0 || (body[0] == '#' && lineIndent <= indent) {
				end--
				continue
			}
			break
		}
		spans[entry.Name] = [2]int{offsets[start], offsets[end]}
	}
	return spans, nil
}

func yamlLineIndent(line []byte) (int, []byte, error) {
	i := 0
	for i < len(line) && line[i] == ' ' {
		i++
	}
	if i < len(line) && line[i] == '\t' {
		return 0, nil, fmt.Errorf("tab-indented YAML cannot be safely quarantined")
	}
	return i, bytes.TrimRight(line[i:], "\r\n"), nil
}
