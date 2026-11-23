package mcpquarantine

import (
	"bytes"
	"errors"
	"fmt"
	"io"
	"strings"

	yaml "gopkg.in/yaml.v3"
)

// yamlServerEntry is an identified source node, not a reserialized copy.
// Offsets and format-preserving mutation are deliberately not inferred here.
type yamlServerEntry struct {
	Name string
	Node *yaml.Node
	Line int // line of the list marker or mapping key
}

// yamlServerIndex reads the whole file and rejects ambiguity before returning
// any entries. It is groundwork; Sync does not yet use it to edit files.
func yamlServerIndex(data []byte, itemsKey, idField string) ([]yamlServerEntry, error) {
	decoder := yaml.NewDecoder(bytes.NewReader(data))
	var doc yaml.Node
	if err := decoder.Decode(&doc); err != nil {
		if errors.Is(err, io.EOF) {
			return nil, nil
		}
		return nil, err
	}
	var extra yaml.Node
	if err := decoder.Decode(&extra); !errors.Is(err, io.EOF) {
		if err == nil {
			return nil, fmt.Errorf("multiple YAML documents are not supported")
		}
		return nil, err
	}
	if len(doc.Content) != 1 {
		return nil, fmt.Errorf("YAML document has no unique root")
	}
	if err := yamlValidateQuarantineNode(doc.Content[0], 0); err != nil {
		return nil, err
	}
	root := doc.Content[0]
	if root.Kind != yaml.MappingNode {
		return nil, fmt.Errorf("YAML root is not a mapping")
	}
	var items *yaml.Node
	for i := 0; i < len(root.Content); i += 2 {
		if root.Content[i].Value == itemsKey {
			items = root.Content[i+1]
			break
		}
	}
	if items == nil {
		return nil, nil
	}
	if items.Kind == yaml.ScalarNode && items.Tag == "!!null" {
		return nil, fmt.Errorf("%s is null rather than a collection", itemsKey)
	}
	if items.Style&yaml.FlowStyle != 0 && len(items.Content) > 0 {
		return nil, fmt.Errorf("%s uses flow style, which has no supported entry spans", itemsKey)
	}
	var result []yamlServerEntry
	seen := map[string]bool{}
	add := func(name string, node *yaml.Node, line int) error {
		if strings.TrimSpace(name) == "" || node.Kind != yaml.MappingNode {
			return fmt.Errorf("%s contains an unnamed or non-object server", itemsKey)
		}
		canonical := strings.ToLower(name)
		if seen[canonical] {
			return fmt.Errorf("%s has ambiguous server name %q", itemsKey, name)
		}
		seen[canonical] = true
		result = append(result, yamlServerEntry{Name: name, Node: node, Line: line})
		return nil
	}
	switch {
	case idField == "_key" && items.Kind == yaml.MappingNode:
		for i := 0; i < len(items.Content); i += 2 {
			if err := add(items.Content[i].Value, items.Content[i+1], items.Content[i].Line); err != nil {
				return nil, err
			}
		}
	case idField != "" && idField != "_key" && items.Kind == yaml.SequenceNode:
		for _, node := range items.Content {
			if node.Kind != yaml.MappingNode {
				return nil, fmt.Errorf("%s contains a non-object server", itemsKey)
			}
			name := yamlField(node, idField)
			if name == nil || name.Kind != yaml.ScalarNode || name.Tag != "!!str" {
				return nil, fmt.Errorf("%s contains a server without a string %s", itemsKey, idField)
			}
			if err := add(name.Value, node, node.Line); err != nil {
				return nil, err
			}
		}
	default:
		return nil, fmt.Errorf("%s is not the expected YAML collection", itemsKey)
	}
	return result, nil
}

func yamlValidateQuarantineNode(node *yaml.Node, depth int) error {
	if depth > 128 {
		return fmt.Errorf("YAML nesting exceeds 128")
	}
	if node.Anchor != "" || node.Kind == yaml.AliasNode {
		return fmt.Errorf("YAML anchors and aliases cannot be safely quarantined")
	}
	if node.Kind == yaml.MappingNode {
		if len(node.Content)%2 != 0 {
			return fmt.Errorf("invalid YAML mapping")
		}
		seen := map[string]bool{}
		for i := 0; i < len(node.Content); i += 2 {
			key := node.Content[i]
			if key.Kind != yaml.ScalarNode || key.Tag != "!!str" || key.Value == "<<" {
				return fmt.Errorf("YAML mapping has an unsupported key")
			}
			if seen[key.Value] {
				return fmt.Errorf("YAML mapping has duplicate key %q", key.Value)
			}
			seen[key.Value] = true
		}
	}
	for _, child := range node.Content {
		if err := yamlValidateQuarantineNode(child, depth+1); err != nil {
			return err
		}
	}
	return nil
}
