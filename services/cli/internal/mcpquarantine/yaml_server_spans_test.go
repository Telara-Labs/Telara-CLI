package mcpquarantine

import "testing"

func TestYAMLServerSpansPreserveNeighboringText(t *testing.T) {
	for _, tc := range []struct {
		name, input, key, id, target, want string
	}{
		{"continue", "mcpServers:\n  - name: a\n    command: x\n  # next server\n  - name: b\n    command: y\nother: z\n", "mcpServers", "name", "a", "  - name: a\n    command: x\n"},
		{"goose", "extensions:\r\n  a:\r\n    cmd: x\r\n\r\n  b:\r\n    cmd: y\r\nother: z\r\n", "extensions", "_key", "a", "  a:\r\n    cmd: x\r\n"},
		{"block scalar", "mcpServers:\n- name: a\n  script: |\n    echo hello\n    echo world\n- name: b\n", "mcpServers", "name", "a", "- name: a\n  script: |\n    echo hello\n    echo world\n"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			spans, err := yamlServerSpans([]byte(tc.input), tc.key, tc.id)
			if err != nil {
				t.Fatal(err)
			}
			span, ok := spans[tc.target]
			if !ok || tc.input[span[0]:span[1]] != tc.want {
				t.Fatalf("unexpected span: %v, got %q", span, tc.input[span[0]:span[1]])
			}
		})
	}
}

func TestYAMLServerSpansStandaloneListMarker(t *testing.T) {
	body := "mcpServers:\n  -\n    name: a\n    command: x\n  - name: b\n"
	spans, err := yamlServerSpans([]byte(body), "mcpServers", "name")
	if err != nil {
		t.Fatal(err)
	}
	span := spans["a"]
	if got := body[span[0]:span[1]]; got != "  -\n    name: a\n    command: x\n" {
		t.Fatalf("unexpected span %q", got)
	}
}

func TestYAMLServerSpansSeparatedListMarker(t *testing.T) {
	body := "mcpServers:\n  -\n    # description\n    name: a\n"
	spans, err := yamlServerSpans([]byte(body), "mcpServers", "name")
	if err != nil {
		t.Fatal(err)
	}
	span := spans["a"]
	if got := body[span[0]:span[1]]; got != "  -\n    # description\n    name: a\n" {
		t.Fatalf("unexpected span %q", got)
	}
}
