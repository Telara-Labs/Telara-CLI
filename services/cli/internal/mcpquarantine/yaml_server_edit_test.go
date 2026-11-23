package mcpquarantine

import (
	"bytes"
	"strings"
	"testing"
)

func TestYAMLServerRemovalAndRestore(t *testing.T) {
	for _, tc := range []struct{ name, body, key, id string }{
		{"continue", "mcpServers:\n  - name: a\n    command: a\n  # keep\n  - name: b\n    command: b\nother: true\n", "mcpServers", "name"},
		{"goose", "extensions:\r\n  a:\r\n    cmd: a\r\n  b:\r\n    cmd: b\r\nother: true\r\n", "extensions", "_key"},
		{"indentless", "mcpServers:\n- name: a\n- name: b\n", "mcpServers", "name"},
		{"standalone marker", "mcpServers:\n  -\n    name: a\n  -\n    name: b\n", "mcpServers", "name"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			first, a, err := yamlRemoveServer([]byte(tc.body), tc.key, tc.id, "a", strings.Repeat("a", 64))
			if err != nil {
				t.Fatal(err)
			}
			second, b, err := yamlRemoveServer(first, tc.key, tc.id, "b", strings.Repeat("b", 64))
			if err != nil {
				t.Fatal(err)
			}
			third, err := yamlRestoreServer(second, tc.key, tc.id, "a", strings.Repeat("a", 64), a)
			if err != nil {
				t.Fatal(err)
			}
			final, err := yamlRestoreServer(third, tc.key, tc.id, "b", strings.Repeat("b", 64), b)
			if err != nil {
				t.Fatal(err)
			}
			if !bytes.Equal(final, []byte(tc.body)) {
				t.Fatalf("round trip changed text:\n%s", final)
			}
		})
	}
}

func TestYAMLServerRestoreRefusesConflicts(t *testing.T) {
	token := strings.Repeat("a", 64)
	removed, member, err := yamlRemoveServer([]byte("mcpServers:\n  - name: a\n"), "mcpServers", "name", "a", token)
	if err != nil {
		t.Fatal(err)
	}
	for _, modified := range [][]byte{
		bytes.ReplaceAll(removed, []byte("telara-quarantine"), []byte("changed")),
		append(bytes.Clone(removed), []byte("# telara-quarantine:"+token+"\n")...),
		[]byte("mcpServers:\n  - name: A\n  # telara-quarantine:" + token + "\n"),
	} {
		if _, err := yamlRestoreServer(modified, "mcpServers", "name", "a", token, member); err == nil {
			t.Fatalf("accepted conflict %q", modified)
		}
	}
	if _, err := yamlRestoreServer(removed, "mcpServers", "name", "a", token, append(member, []byte("other: malicious\n")...)); err == nil {
		t.Fatal("accepted a saved member containing another root field")
	}
}

func TestYAMLServerRestorePreservesUnrelatedEdits(t *testing.T) {
	token := strings.Repeat("c", 64)
	body := []byte("mcpServers:\n  - name: a\n    command: a\n  - name: b\n    command: b\nother: old\n")
	removed, member, err := yamlRemoveServer(body, "mcpServers", "name", "a", token)
	if err != nil {
		t.Fatal(err)
	}
	changed := bytes.Replace(removed, []byte("other: old"), []byte("other: new"), 1)
	restored, err := yamlRestoreServer(changed, "mcpServers", "name", "a", token, member)
	if err != nil {
		t.Fatal(err)
	}
	want := bytes.Replace(body, []byte("other: old"), []byte("other: new"), 1)
	if !bytes.Equal(restored, want) {
		t.Fatalf("unrelated edit lost: %s", restored)
	}
}
