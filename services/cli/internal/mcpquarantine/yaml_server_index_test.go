package mcpquarantine

import (
	"strings"
	"testing"
)

func TestYAMLServerIndexIdentifiesCompleteCollections(t *testing.T) {
	for _, tc := range []struct {
		name, body, key, id string
		names               []string
	}{
		{"continue", "mcpServers:\n  - name: First\n    command: npx\n  - name: Second\n    url: https://example.test\nother: value\n", "mcpServers", "name", []string{"First", "Second"}},
		{"goose", "extensions:\n  alpha:\n    cmd: a\n  beta:\n    cmd: b\nother: value\n", "extensions", "_key", []string{"alpha", "beta"}},
		{"empty", "mcpServers: []\n", "mcpServers", "name", nil},
	} {
		t.Run(tc.name, func(t *testing.T) {
			entries, err := yamlServerIndex([]byte(tc.body), tc.key, tc.id)
			if err != nil {
				t.Fatal(err)
			}
			if len(entries) != len(tc.names) {
				t.Fatalf("got %d entries", len(entries))
			}
			for i, name := range tc.names {
				if entries[i].Name != name || entries[i].Node.Line < 1 {
					t.Fatalf("entry %d: %+v", i, entries[i])
				}
			}
		})
	}
}

func TestYAMLServerIndexRefusesAmbiguity(t *testing.T) {
	for _, body := range []string{
		"mcpServers:\n  - name: a\n  - name: A\n",
		"mcpServers:\n  - name: a\n    env:\n      X: a\n      X: b\n",
		"mcpServers:\n  - command: x\n",
		"mcpServers: [{name: a}]\n",
		"mcpServers: null\n",
		"mcpServers:\n  - &a {name: a}\n  - *a\n",
		"mcpServers: []\n---\nmcpServers: []\n",
		"other: " + strings.Repeat("[", 130) + "0" + strings.Repeat("]", 130) + "\nmcpServers: []\n",
	} {
		if got, err := yamlServerIndex([]byte(body), "mcpServers", "name"); err == nil || len(got) != 0 {
			t.Errorf("accepted %q: %v %v", body, got, err)
		}
	}
}
