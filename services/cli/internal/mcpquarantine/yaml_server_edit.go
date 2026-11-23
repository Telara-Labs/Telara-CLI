package mcpquarantine

import (
	"bytes"
	"encoding/hex"
	"fmt"
	"strings"
)

// yamlRemoveServer constructs an edit and snapshot without touching disk.
// The marker allows restore to refuse a moved, missing or ambiguous location.
func yamlRemoveServer(data []byte, itemsKey, idField, name, token string) ([]byte, []byte, error) {
	if err := yamlMarkerToken(token); err != nil {
		return nil, nil, err
	}
	entries, err := yamlServerIndex(data, itemsKey, idField)
	if err != nil {
		return nil, nil, err
	}
	spans, err := yamlServerSpans(data, itemsKey, idField)
	if err != nil {
		return nil, nil, err
	}
	span, ok := spans[name]
	if !ok {
		return nil, nil, fmt.Errorf("YAML server %q is missing", name)
	}
	if bytes.Contains(data, []byte("# telara-quarantine:"+token)) || bytes.Contains(data, []byte("# telara-empty:"+token)) {
		return nil, nil, fmt.Errorf("quarantine marker already exists")
	}
	member := bytes.Clone(data[span[0]:span[1]])
	indent, _, err := yamlLineIndent(member)
	if err != nil {
		return nil, nil, err
	}
	newline := "\n"
	if bytes.Contains(member, []byte("\r\n")) {
		newline = "\r\n"
	}
	marker := strings.Repeat(" ", indent) + "# telara-quarantine:" + token + newline
	if len(entries) == 1 {
		empty := "[]"
		if idField == "_key" {
			empty = "{}"
		}
		marker += strings.Repeat(" ", indent+2) + empty + " # telara-empty:" + token + newline
	}
	updated := append(bytes.Clone(data[:span[0]]), []byte(marker)...)
	updated = append(updated, data[span[1]:]...)
	if err := yamlCheckServerDelta(entries, updated, itemsKey, idField, name, false); err != nil {
		return nil, nil, err
	}
	return updated, member, nil
}

func yamlMarkerToken(token string) error {
	if len(token) != 64 {
		return fmt.Errorf("invalid YAML quarantine marker")
	}
	if _, err := hex.DecodeString(token); err != nil || token != strings.ToLower(token) {
		return fmt.Errorf("invalid YAML quarantine marker")
	}
	return nil
}

// yamlRestoreServer returns a candidate only when the original marker is
// unique, the entry has not been reintroduced, and the resulting collection
// is exactly the old collection plus the saved entry.
func yamlRestoreServer(data []byte, itemsKey, idField, name, token string, member []byte) ([]byte, error) {
	if err := yamlMarkerToken(token); err != nil {
		return nil, err
	}
	before, err := yamlServerIndex(data, itemsKey, idField)
	if err != nil {
		return nil, err
	}
	for _, entry := range before {
		if strings.EqualFold(entry.Name, name) {
			return nil, fmt.Errorf("server %q already exists; saved entry remains quarantined", name)
		}
	}
	lines := bytes.SplitAfter(data, []byte("\n"))
	markerLine, emptyLine := -1, -1
	for i, line := range lines {
		_, content, err := yamlLineIndent(line)
		if err != nil {
			return nil, err
		}
		if string(content) == "# telara-quarantine:"+token {
			if markerLine >= 0 {
				return nil, fmt.Errorf("duplicate YAML quarantine marker")
			}
			markerLine = i
		}
		if bytes.Contains(content, []byte("# telara-empty:")) {
			if emptyLine >= 0 || i == 0 {
				return nil, fmt.Errorf("ambiguous YAML empty-collection marker")
			}
			empty, emptyToken, ok := strings.Cut(string(content), " # telara-empty:")
			if !ok || (idField == "_key" && empty != "{}") || (idField != "_key" && empty != "[]") || yamlMarkerToken(emptyToken) != nil {
				return nil, fmt.Errorf("invalid YAML empty-collection marker")
			}
			_, previous, err := yamlLineIndent(lines[i-1])
			if err != nil || string(previous) != "# telara-quarantine:"+emptyToken {
				return nil, fmt.Errorf("orphan YAML empty-collection marker")
			}
			emptyLine = i
		}
	}
	if markerLine < 0 || (len(before) == 0 && emptyLine < 0) || (len(before) != 0 && emptyLine >= 0) {
		return nil, fmt.Errorf("YAML quarantine marker or empty collection changed; entry remains quarantined")
	}
	var out bytes.Buffer
	for i, line := range lines {
		switch i {
		case markerLine:
			out.Write(member)
		case emptyLine:
		default:
			out.Write(line)
		}
	}
	updated := out.Bytes()
	if err := yamlCheckServerDelta(before, updated, itemsKey, idField, name, true); err != nil {
		return nil, err
	}
	spans, err := yamlServerSpans(updated, itemsKey, idField)
	if err != nil {
		return nil, err
	}
	span, ok := spans[name]
	if !ok || !bytes.Equal(updated[span[0]:span[1]], member) {
		return nil, fmt.Errorf("saved YAML entry does not occupy exactly one server span")
	}
	return updated, nil
}

func yamlCheckServerDelta(before []yamlServerEntry, after []byte, itemsKey, idField, name string, added bool) error {
	entries, err := yamlServerIndex(after, itemsKey, idField)
	if err != nil {
		return fmt.Errorf("YAML edit failed validation: %w", err)
	}
	want := make(map[string]bool, len(before)+1)
	for _, entry := range before {
		want[entry.Name] = true
	}
	if added {
		want[name] = true
	} else {
		delete(want, name)
	}
	if len(entries) != len(want) {
		return fmt.Errorf("YAML edit changed the server collection unexpectedly")
	}
	for _, entry := range entries {
		if !want[entry.Name] {
			return fmt.Errorf("YAML edit changed the server collection unexpectedly")
		}
	}
	return nil
}
