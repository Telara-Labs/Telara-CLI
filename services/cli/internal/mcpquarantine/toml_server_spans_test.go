package mcpquarantine

import (
	"strings"
	"testing"
)

func TestTOMLServerSpansValidateCompleteAndIsolatedTables(t *testing.T) {
	input := "title = 'kept'\n[mcp_servers.alpha]\ncommand = 'a'\n[mcp_servers.alpha.env]\nTOKEN = 'secret'\n[mcp_servers.beta]\ncommand = 'b'\n[other]\nvalue = 1\n"
	spans, err := tomlServerSpans([]byte(input), "mcp_servers")
	if err != nil || len(spans) != 2 {
		t.Fatalf("spans=%v error=%v", spans, err)
	}
	alpha := spans["alpha"]
	if got := input[alpha[0]:alpha[1]]; !strings.Contains(got, "TOKEN = 'secret'") || strings.Contains(got, "mcp_servers.beta") {
		t.Fatalf("alpha span %q", got)
	}
}

func TestTOMLServerSpansRefuseUnsupportedOrAmbiguousShapes(t *testing.T) {
	for name, input := range map[string]string{
		"inline":         "mcp_servers = { alpha = { command = 'a' } }\n",
		"dotted":         "mcp_servers.alpha.command = 'a'\n",
		"split":          "[mcp_servers.alpha]\ncommand='a'\n[other]\nx=1\n[mcp_servers.alpha.env]\nTOKEN='x'\n",
		"case collision": "[mcp_servers.a]\nx=1\n[mcp_servers.A]\nx=2\n",
		"nonobject":      "[mcp_servers]\nalpha='a'\n",
		"invalid":        "[mcp_servers.alpha\n",
	} {
		t.Run(name, func(t *testing.T) {
			if spans, err := tomlServerSpans([]byte(input), "mcp_servers"); err == nil {
				t.Fatalf("accepted %v", spans)
			}
		})
	}
}
