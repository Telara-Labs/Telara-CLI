package cmd

import (
	"bufio"
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
)

func serveCoordination(t *testing.T, dir, session string, lines ...string) []map[string]any {
	t.Helper()
	c := newCoordinationServeCmd()
	var out bytes.Buffer
	c.SetIn(strings.NewReader(strings.Join(lines, "\n") + "\n"))
	c.SetOut(&out)
	c.SetArgs([]string{"--dir", dir, "--session", session, "--reach", "own"})
	if err := c.ExecuteContext(context.Background()); err != nil {
		t.Fatal(err)
	}
	var res []map[string]any
	for _, l := range strings.Split(strings.TrimSpace(out.String()), "\n") {
		var m map[string]any
		if err := json.Unmarshal([]byte(l), &m); err != nil {
			t.Fatalf("bad line %q: %v", l, err)
		}
		res = append(res, m)
	}
	return res
}

func toolText(t *testing.T, resp map[string]any) string {
	t.Helper()
	return resp["result"].(map[string]any)["content"].([]any)[0].(map[string]any)["text"].(string)
}

func TestCoordinationServeSharesOneStoreBetweenSessions(t *testing.T) {
	dir := t.TempDir()
	init := `{"jsonrpc":"2.0","id":1,"method":"initialize","params":{"clientInfo":{"name":"claude-code"}}}`
	claim := `{"jsonrpc":"2.0","id":2,"method":"tools/call","params":{"name":"claim_resource","arguments":{"resource":"src/a.go","note":"editing"}}}`
	first := serveCoordination(t, dir, "one", init, claim)
	if !strings.Contains(toolText(t, first[1]), `"resource":"path:src/a.go"`) {
		t.Fatalf("first claim = %s", toolText(t, first[1]))
	}
	second := serveCoordination(t, dir, "two", init, claim)
	text := toolText(t, second[1])
	if !strings.Contains(text, "session one already holds path:src/a.go") || !strings.Contains(text, "editing") {
		t.Fatalf("second claim lacks the overlap note: %s", text)
	}
	list := `{"jsonrpc":"2.0","id":3,"method":"tools/call","params":{"name":"session_list","arguments":{}}}`
	in, client := io.Pipe()
	answers, out := io.Pipe()
	open := newCoordinationServeCmd()
	open.SetIn(in)
	open.SetOut(out)
	open.SetArgs([]string{"--dir", dir, "--session", "one", "--reach", "own"})
	done := make(chan error, 1)
	go func() { done <- open.ExecuteContext(context.Background()) }()
	if _, err := io.WriteString(client, init+"\n"); err != nil {
		t.Fatal(err)
	}
	if _, err := bufio.NewReader(answers).ReadString('\n'); err != nil {
		t.Fatal(err)
	}
	third := serveCoordination(t, dir, "two", init, list)
	if !strings.Contains(toolText(t, third[1]), `"session":"one"`) {
		t.Fatalf("session list = %s", toolText(t, third[1]))
	}
	client.Close()
	if err := <-done; err != nil {
		t.Fatal(err)
	}
	fourth := serveCoordination(t, dir, "two", init, list)
	if strings.Contains(toolText(t, fourth[1]), `"session":"one"`) {
		t.Fatalf("a closed session is still listed: %s", toolText(t, fourth[1]))
	}
}

func TestCoordinationServeRefusesUnknownReach(t *testing.T) {
	c := newCoordinationServeCmd()
	c.SetArgs([]string{"--dir", t.TempDir(), "--reach", "everyone"})
	c.SetIn(strings.NewReader(""))
	if err := c.ExecuteContext(context.Background()); err == nil || !strings.Contains(err.Error(), "reach must be") {
		t.Fatalf("error = %v", err)
	}
}

func TestCoordinationCommandIsRegistered(t *testing.T) {
	found, _, err := rootCmd.Find([]string{"coordination", "serve"})
	if err != nil || found.Name() != "serve" {
		t.Fatalf("find = %v, %v", found, err)
	}
}

type fakeGateway struct {
	mu    sync.Mutex
	auth  []string
	calls []map[string]any
	fail  bool
	reply string
}

func (g *fakeGateway) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	var req struct {
		ID     json.RawMessage `json:"id"`
		Method string          `json:"method"`
		Params map[string]any  `json:"params"`
	}
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		w.WriteHeader(http.StatusBadRequest)
		return
	}
	g.mu.Lock()
	defer g.mu.Unlock()
	g.auth = append(g.auth, r.Header.Get("Authorization"))
	switch req.Method {
	case "initialize":
		w.Header().Set("Mcp-Session-Id", "hosted-1")
		w.Header().Set("Content-Type", "application/json")
		fmt.Fprintf(w, `{"jsonrpc":"2.0","id":%s,"result":{"protocolVersion":"2025-06-18","capabilities":{},"serverInfo":{"name":"gateway","version":"1"}}}`, req.ID)
	case "tools/call":
		g.calls = append(g.calls, req.Params)
		w.Header().Set("Content-Type", "application/json")
		text, isErr := "Recorded claims.", g.fail
		if isErr {
			text = "coordination is turned off by policy"
		}
		if g.reply != "" {
			text = g.reply
		}
		out, _ := json.Marshal(map[string]any{"jsonrpc": "2.0", "id": json.RawMessage(req.ID), "result": map[string]any{"isError": isErr, "content": []map[string]any{{"type": "text", "text": text}}}})
		w.Write(out)
	default:
		w.WriteHeader(http.StatusAccepted)
	}
}

func serveHosted(t *testing.T, gw *httptest.Server, keyFile, dir, session string, lines ...string) []map[string]any {
	t.Helper()
	c := newCoordinationServeCmd()
	var out bytes.Buffer
	c.SetIn(strings.NewReader(strings.Join(lines, "\n") + "\n"))
	c.SetOut(&out)
	c.SetArgs([]string{"--dir", dir, "--session", session, "--hosted", "--endpoint", gw.URL, "--key-file", keyFile})
	if err := c.ExecuteContext(context.Background()); err != nil {
		t.Fatal(err)
	}
	var res []map[string]any
	for _, l := range strings.Split(strings.TrimSpace(out.String()), "\n") {
		var m map[string]any
		if err := json.Unmarshal([]byte(l), &m); err != nil {
			t.Fatalf("bad line %q: %v", l, err)
		}
		res = append(res, m)
	}
	return res
}

func TestCoordinationServeHostedPublishesClaimsThroughTheGatewayTool(t *testing.T) {
	gw := &fakeGateway{}
	srv := httptest.NewServer(gw)
	defer srv.Close()
	keyFile := filepath.Join(t.TempDir(), "key")
	if err := os.WriteFile(keyFile, []byte("k-123\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	init := `{"jsonrpc":"2.0","id":1,"method":"initialize","params":{"clientInfo":{"name":"cursor"}}}`
	claim := `{"jsonrpc":"2.0","id":2,"method":"tools/call","params":{"name":"claim_resource","arguments":{"resource":"src/a.go"}}}`
	release := `{"jsonrpc":"2.0","id":3,"method":"tools/call","params":{"name":"release_resource","arguments":{"resource":"src/a.go"}}}`
	res := serveHosted(t, srv, keyFile, t.TempDir(), "one", init, claim, release)
	if strings.Contains(toolText(t, res[1]), "hosted sync") || strings.Contains(toolText(t, res[2]), "hosted sync") {
		t.Fatalf("hosted sync reported a problem: %s %s", toolText(t, res[1]), toolText(t, res[2]))
	}
	gw.mu.Lock()
	defer gw.mu.Unlock()
	if len(gw.calls) != 2 {
		t.Fatalf("gateway received %d tool calls", len(gw.calls))
	}
	for _, a := range gw.auth {
		if a != "Bearer k-123" {
			t.Fatalf("authorization header = %q", a)
		}
	}
	first := gw.calls[0]
	args := first["arguments"].(map[string]any)
	if first["name"] != "telara_coordination_publish" || args["action"] != "claim" || args["node_session"] != "one" ||
		args["resources"].([]any)[0] != "src/a.go" {
		t.Fatalf("first call = %v", first)
	}
	if gw.calls[1]["arguments"].(map[string]any)["action"] != "release" {
		t.Fatalf("second call = %v", gw.calls[1])
	}
}

func TestCoordinationServeHostedRefusalIsReportedAndTheLocalClaimStays(t *testing.T) {
	gw := &fakeGateway{fail: true}
	srv := httptest.NewServer(gw)
	defer srv.Close()
	keyFile := filepath.Join(t.TempDir(), "key")
	if err := os.WriteFile(keyFile, []byte("k-123\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	dir := t.TempDir()
	init := `{"jsonrpc":"2.0","id":1,"method":"initialize","params":{"clientInfo":{"name":"cursor"}}}`
	claim := `{"jsonrpc":"2.0","id":2,"method":"tools/call","params":{"name":"claim_resource","arguments":{"resource":"src/a.go"}}}`
	res := serveHosted(t, srv, keyFile, dir, "one", init, claim)
	text := toolText(t, res[1])
	if !strings.Contains(text, "hosted sync did not accept") || !strings.Contains(text, "turned off by policy") {
		t.Fatalf("claim result = %s", text)
	}
	list := `{"jsonrpc":"2.0","id":3,"method":"tools/call","params":{"name":"session_list","arguments":{"resource":"src/a.go"}}}`
	if got := toolText(t, serveCoordination(t, dir, "one", init, list)[1]); !strings.Contains(got, `"session":"one"`) {
		t.Fatalf("local claim lost: %s", got)
	}
}

func TestCoordinationServeForwardsHostedMessages(t *testing.T) {
	gw := &fakeGateway{reply: "Message 1 was sent."}
	srv := httptest.NewServer(gw)
	defer srv.Close()
	keyFile := filepath.Join(t.TempDir(), "key")
	if err := os.WriteFile(keyFile, []byte("k-123\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	init := `{"jsonrpc":"2.0","id":1,"method":"initialize","params":{"clientInfo":{"name":"codex"}}}`
	write := `{"jsonrpc":"2.0","id":2,"method":"tools/call","params":{"name":"write_message","arguments":{"hosted":true,"channel_id":"c-1","kind":"note","body":"hello"}}}`
	leak := `{"jsonrpc":"2.0","id":3,"method":"tools/call","params":{"name":"write_message","arguments":{"hosted":true,"channel_id":"c-1","kind":"note","body":"password = hunter2hunter2hunter2"}}}`
	local := `{"jsonrpc":"2.0","id":4,"method":"tools/call","params":{"name":"open_channel","arguments":{"kind":"task","resource":"T-1"}}}`
	res := serveHosted(t, srv, keyFile, t.TempDir(), "one", init, write, leak, local)
	if text := toolText(t, res[1]); !strings.Contains(text, "Message 1 was sent.") {
		t.Fatalf("hosted answer = %s", text)
	}
	if text := toolText(t, res[2]); !strings.Contains(text, "screening") {
		t.Fatalf("credential left the machine: %s", text)
	}
	gw.mu.Lock()
	defer gw.mu.Unlock()
	if len(gw.calls) != 1 || gw.calls[0]["name"] != "telara_write_message" {
		t.Fatalf("gateway calls = %v", gw.calls)
	}
	args := gw.calls[0]["arguments"].(map[string]any)
	if args["body"] != "hello" || args["hosted"] != nil {
		t.Fatalf("forwarded arguments = %v", args)
	}
}

func TestCoordinationServeFindsASessionOnAnotherMachine(t *testing.T) {
	gw := &fakeGateway{reply: "Hosted answer."}
	srv := httptest.NewServer(gw)
	defer srv.Close()
	keyFile := filepath.Join(t.TempDir(), "key")
	if err := os.WriteFile(keyFile, []byte("k-123\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	init := `{"jsonrpc":"2.0","id":1,"method":"initialize","params":{"clientInfo":{"name":"codex"}}}`
	list := `{"jsonrpc":"2.0","id":2,"method":"tools/call","params":{"name":"session_list","arguments":{}}}`
	open := `{"jsonrpc":"2.0","id":3,"method":"tools/call","params":{"name":"open_channel","arguments":{"kind":"direct","peer":"abcdef012345"}}}`
	write := `{"jsonrpc":"2.0","id":4,"method":"tools/call","params":{"name":"write_message","arguments":{"channel_id":"c-1","kind":"note","body":"hello"}}}`
	res := serveHosted(t, srv, keyFile, t.TempDir(), "one", init, list, open, write)
	if text, _ := res[0]["result"].(map[string]any)["instructions"].(string); !strings.Contains(text, "on other machines") {
		t.Fatalf("start message = %q", text)
	}
	for _, r := range res[1:] {
		if text := toolText(t, r); !strings.Contains(text, "Hosted answer.") {
			t.Fatalf("answer = %s", text)
		}
	}
	gw.mu.Lock()
	defer gw.mu.Unlock()
	if len(gw.calls) != 3 {
		t.Fatalf("gateway calls = %v", gw.calls)
	}
}

func TestCoordinationOpensAStandaloneStoreWhenItIsTheOnlyOne(t *testing.T) {
	home := t.TempDir()
	t.Setenv("HOME", home)
	t.Setenv("USERPROFILE", home)
	t.Setenv("XDG_CONFIG_HOME", filepath.Join(home, "config"))
	t.Setenv("AppData", filepath.Join(home, "config"))
	base, err := os.UserConfigDir()
	if err != nil {
		t.Fatal(err)
	}
	own, standalone := filepath.Join(home, "telara", "coordination"), filepath.Join(base, "vibrations")
	create := func(dir string) {
		if err := os.MkdirAll(dir, 0o700); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(dir, "coordination.db"), nil, 0o600); err != nil {
			t.Fatal(err)
		}
	}
	for _, step := range []struct{ create, want string }{{"", own}, {standalone, standalone}, {own, own}} {
		if step.create != "" {
			create(step.create)
		}
		if got := coordinationDir(own); got != step.want {
			t.Fatalf("after creating %q the store is %q, want %q", step.create, got, step.want)
		}
	}
}

func TestCoordinationServeRefusesHostedMessagesWithoutTheFlag(t *testing.T) {
	init := `{"jsonrpc":"2.0","id":1,"method":"initialize","params":{"clientInfo":{"name":"codex"}}}`
	write := `{"jsonrpc":"2.0","id":2,"method":"tools/call","params":{"name":"write_message","arguments":{"hosted":true,"channel_id":"c-1","kind":"note","body":"hello"}}}`
	res := serveCoordination(t, t.TempDir(), "one", init, write)
	if text := toolText(t, res[1]); !strings.Contains(text, "no hosted service") {
		t.Fatalf("result = %s", text)
	}
}

func TestHostedUplinkSkipsTheAnswerOfAnEarlierCall(t *testing.T) {
	in, frames := io.Pipe()
	go io.Copy(io.Discard, in)
	lines := make(chan []byte, 2)
	lines <- []byte(`{"jsonrpc":"2.0","id":1,"result":{"content":[{"text":"older"}]}}`)
	lines <- []byte(`{"jsonrpc":"2.0","id":2,"result":{"content":[{"text":"current"}]}}`)
	uplink := &hostedUplink{in: frames, lines: lines, nextID: 1, ready: true, cancel: func() {}}
	defer uplink.Close()
	text, err := uplink.Call(context.Background(), "read_message", nil)
	if err != nil || text != "current" {
		t.Fatalf("answer = %q, %v", text, err)
	}
}

func TestCoordinationServeSessionsStartedTogetherSeeEachOther(t *testing.T) {
	const sessions = 6
	dir := t.TempDir()
	var wg sync.WaitGroup
	for i := range sessions {
		wg.Go(func() {
			serveCoordination(t, dir, fmt.Sprintf("s%d", i),
				`{"jsonrpc":"2.0","id":1,"method":"initialize","params":{"clientInfo":{"name":"claude-code"}}}`,
				fmt.Sprintf(`{"jsonrpc":"2.0","id":2,"method":"tools/call","params":{"name":"claim_resource","arguments":{"resource":"src/a.go","note":"note of s%d"}}}`, i))
		})
	}
	wg.Wait()
	out := serveCoordination(t, dir, "last",
		`{"jsonrpc":"2.0","id":1,"method":"initialize","params":{"clientInfo":{"name":"codex"}}}`,
		`{"jsonrpc":"2.0","id":2,"method":"tools/call","params":{"name":"claim_resource","arguments":{"resource":"src/a.go"}}}`)
	text := toolText(t, out[1])
	for i := range sessions {
		if !strings.Contains(text, fmt.Sprintf("note of s%d", i)) {
			t.Errorf("the claim of s%d is missing: %s", i, text)
		}
	}
}
