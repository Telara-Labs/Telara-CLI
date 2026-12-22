package mcpwire

import (
	"net/http"
	"strings"
	"testing"
)

func TestMCPRequestRecognized(t *testing.T) {
	r, err := http.NewRequest(http.MethodPost, "https://tools.example/mcp?key=x", strings.NewReader("{}"))
	if err != nil {
		t.Fatal(err)
	}
	r.Header.Set("Content-Type", "application/json")
	r.Header.Set("Accept", "application/json, text/event-stream")
	if !Streamable(r) || !SessionMethods([]byte(`{"jsonrpc":"2.0","id":1,"method":"initialize"}`)) {
		t.Fatal("an MCP request was not recognized")
	}
	if SessionMethods([]byte(`{"jsonrpc":"2.0","id":1,"method":"eth_call"}`)) {
		t.Fatal("another JSON-RPC API was taken for MCP")
	}
	if got := ServerURL("Tools.Example", r.URL.Path+"/"); got != "https://tools.example/mcp" {
		t.Fatal(got)
	}
}

func TestLegacySSEPostIsACandidate(t *testing.T) {
	r, err := http.NewRequest(http.MethodPost, "https://tools.example/messages?sessionId=a", strings.NewReader("{}"))
	if err != nil {
		t.Fatal(err)
	}
	r.Header.Set("Content-Type", "application/json")
	if !JSONPost(r) || Streamable(r) {
		t.Fatal("an older SSE transport post was not a candidate")
	}
}
