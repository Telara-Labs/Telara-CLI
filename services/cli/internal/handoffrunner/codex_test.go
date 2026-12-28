package handoffrunner

// The Codex driver against fakecodex, a test double for the external provider
// only. The endpoint it attaches to here is a bare local HTTP listener that
// answers or refuses, standing in for "an MCP server Codex can or cannot reach";
// the runner's exchange with Telara itself is proven against real handoff code in
// agent-service (TestPGLocalRunnerEndToEndWithFakeCodex).

import (
	"bufio"
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"gitlab.com/telara-labs/telara-cli/services/cli/internal/api"
)

var fakeCodexBin string

func TestMain(m *testing.M) {
	dir, err := os.MkdirTemp("", "fakecodex")
	if err != nil {
		panic(err)
	}
	fakeCodexBin = filepath.Join(dir, "fakecodex")
	build := exec.Command("go", "build", "-o", fakeCodexBin, "./fakecodex")
	build.Stderr = os.Stderr
	if err := build.Run(); err != nil {
		panic(err)
	}
	code := m.Run()
	_ = os.RemoveAll(dir)
	os.Exit(code)
}

func privateHome(t *testing.T, signedIn bool) string {
	t.Helper()
	home := filepath.Join(t.TempDir(), "codex-home")
	if err := os.Mkdir(home, 0o700); err != nil {
		t.Fatal(err)
	}
	if signedIn {
		if err := os.WriteFile(filepath.Join(home, "auth.json"), []byte(`{"test":"double"}`), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	return home
}

func records(t *testing.T, home string) []map[string]any {
	t.Helper()
	f, err := os.Open(filepath.Join(home, "fake-codex.jsonl"))
	if err != nil {
		return nil
	}
	defer f.Close()
	var out []map[string]any
	sc := bufio.NewScanner(f)
	for sc.Scan() {
		var m map[string]any
		if json.Unmarshal(sc.Bytes(), &m) == nil {
			out = append(out, m)
		}
	}
	return out
}

func reachable(status int) *httptest.Server {
	return httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) { w.WriteHeader(status) }))
}

func TestCodexIsolatedHomeReportsNotSignedIn(t *testing.T) {
	c, err := startCodex(launch{Bin: fakeCodexBin, Home: privateHome(t, false), Workdir: t.TempDir()})
	if err != nil {
		t.Fatal(err)
	}
	defer c.close()
	if ok, err := c.signedIn(); err != nil || ok {
		t.Fatalf("signed in %v %v", ok, err)
	}
	if c.version != "0.0.0-fake" {
		t.Fatalf("version %q", c.version)
	}
}

func TestCodexThreadHasOnlyTheGrantSessionAndNothingIsSentBeforeIt(t *testing.T) {
	up := newUpstream(http.StatusOK)
	defer up.Close()
	key := testKey(t)
	proxy, err := startSessionProxy(up.URL+"/v1/mcp", "telara_handoff_t.i.s", key, nil, nil)
	if err != nil {
		t.Fatal(err)
	}
	defer proxy.close()
	home := privateHome(t, true)
	work := t.TempDir()
	c, err := startCodex(launch{Bin: fakeCodexBin, Home: home, Workdir: work})
	if err != nil {
		t.Fatal(err)
	}
	defer c.close()
	if err := c.startThread(work, proxy.URL(), proxy.localAuthorization()); err != nil {
		t.Fatal(err)
	}
	// The attachment initialized through the proxy, which presented the session
	// with a proof by the runner's key. Codex itself never held the credential.
	seen := up.requests()
	if len(seen) != 1 || seen[0].auth != "DPoP telara_handoff_t.i.s" {
		t.Fatalf("upstream saw %+v", seen)
	}
	checkProof(t, seen[0].proof, key, "POST", up.URL+"/v1/mcp", "telara_handoff_t.i.s")
	var start map[string]any
	for _, r := range records(t, home) {
		if r["kind"] == "thread_start" {
			start = r
		}
		if r["kind"] == "turn_start" {
			t.Fatal("input before the attachment was proven")
		}
	}
	if start == nil {
		t.Fatal("no thread")
	}
	servers, _ := start["servers"].([]any)
	if len(servers) != 1 || servers[0] != AttachmentName || start["required_"+AttachmentName] != true || start["auth_grant_session_"+AttachmentName] != false {
		t.Fatalf("thread %v", start)
	}
	if start["sandbox"] != "workspace-write" || start["approval_policy"] != "never" || start["ephemeral"] != true || start["cwd"] != work {
		t.Fatalf("thread settings %v", start)
	}
}

func TestCodexRequiredAttachmentThatCannotInitializeFailsTheThread(t *testing.T) {
	mcp := reachable(http.StatusUnauthorized)
	defer mcp.Close()
	home := privateHome(t, true)
	c, err := startCodex(launch{Bin: fakeCodexBin, Home: home, Workdir: t.TempDir()})
	if err != nil {
		t.Fatal(err)
	}
	defer c.close()
	if err := c.startThread(t.TempDir(), mcp.URL, "Bearer local"); err == nil {
		t.Fatal("a thread started without its required grant session")
	}
}

func TestCodexTurnEndsOnInterrupt(t *testing.T) {
	mcp := reachable(http.StatusOK)
	defer mcp.Close()
	home := privateHome(t, true)
	work := t.TempDir()
	c, err := startCodex(launch{Bin: fakeCodexBin, Home: home, Workdir: work})
	if err != nil {
		t.Fatal(err)
	}
	defer c.close()
	if err := c.startThread(work, mcp.URL, "Bearer local"); err != nil {
		t.Fatal(err)
	}
	if err := c.startTurn("fake:hang"); err != nil {
		t.Fatal(err)
	}
	go func() { time.Sleep(300 * time.Millisecond); c.interrupt() }()
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	status, err := c.waitTurn(ctx)
	if err != nil || status != "interrupted" {
		t.Fatalf("turn %q %v", status, err)
	}
}

func TestRunnerHomeRefusesStandingConfiguration(t *testing.T) {
	r := &Runner{Dir: t.TempDir()}
	if err := r.PrepareHome(); err != nil {
		t.Fatal(err)
	}
	if err := r.checkHome(); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(r.CodexHome(), "config.toml"), []byte("[mcp_servers.telara]\nurl='https://example.invalid'\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := r.checkHome(); err == nil {
		t.Fatal("a standing configuration was accepted")
	}
	_ = os.Remove(filepath.Join(r.CodexHome(), "config.toml"))
	if err := os.Chmod(r.CodexHome(), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := r.checkHome(); err == nil {
		t.Fatal("a home others can read was accepted")
	}
}

func TestFirstTurnCarriesTheTaskAndNoBodies(t *testing.T) {
	text, err := firstTurn(&api.HandoffRunInput{BriefJSON: `{"objective":"x"}`, ReferenceIDs: []string{"r1"}}, "task-1")
	if err != nil {
		t.Fatal(err)
	}
	for _, want := range []string{"Your task id: task-1", `{"objective":"x"}`, "r1", AttachmentName} {
		if !strings.Contains(text, want) {
			t.Fatalf("first turn lacks %q: %s", want, text)
		}
	}
}

func TestThreadConfigKeepsTheAuthorizationInTheAttachmentOnly(t *testing.T) {
	cfg := threadConfig("http://127.0.0.1:1/v1/mcp", "Bearer local-token")
	b, _ := json.Marshal(cfg)
	if strings.Count(string(b), "local-token") != 1 {
		t.Fatalf("authorization placement %s", b)
	}
	servers := cfg["mcp_servers"].(map[string]any)
	if len(servers) != 1 {
		t.Fatalf("servers %v", servers)
	}
}

func TestThreadConfigDisablesCodexApps(t *testing.T) {
	cfg := threadConfig("http://127.0.0.1:1/v1/mcp", "Bearer x")
	f, _ := cfg["features"].(map[string]any)
	if v, ok := f["apps"].(bool); !ok || v {
		t.Fatalf("features.apps must be false, got %#v", cfg["features"])
	}
}

func TestGuardNamesUnexpectedServer(t *testing.T) {
	st := map[string]any{"data": []any{map[string]any{"name": AttachmentName}, map[string]any{"name": "codex_apps"}}}
	err := checkOnlyGrantServer(st)
	if err == nil || !strings.Contains(err.Error(), "codex_apps") {
		t.Fatalf("want error naming codex_apps, got %v", err)
	}
	if err := checkOnlyGrantServer(map[string]any{"data": []any{map[string]any{"name": AttachmentName}}}); err != nil {
		t.Fatal(err)
	}
}

const syntheticAgentSource = `package main

import (
	"bufio"
	"encoding/json"
	"fmt"
	"net/http"
	"os"
)

func main() {
	if len(os.Args) > 1 && os.Args[1] == "--version" {
		fmt.Println("synthetic 1.2.3")
		return
	}
	mode, session := os.Args[1], os.Args[2]
	if mode == "attach" {
		request, err := http.NewRequest(http.MethodPost, os.Args[3], nil)
		if err != nil {
			os.Exit(1)
		}
		request.Header.Set("Authorization", os.Args[4])
		response, err := http.DefaultClient.Do(request)
		if err != nil {
			os.Exit(1)
		}
		_ = response.Body.Close()
		mode = "lines"
	}
	in := bufio.NewScanner(os.Stdin)
	out := json.NewEncoder(os.Stdout)
	read := func() map[string]any {
		if !in.Scan() {
			os.Exit(1)
		}
		m := map[string]any{}
		_ = json.Unmarshal(in.Bytes(), &m)
		return m
	}
	switch mode {
	case "lines", "other-session", "unknown", "eof":
		_ = out.Encode(map[string]any{"type": "ready", "session": session})
		got := read()
		switch mode {
		case "other-session":
			session = "someone-else"
		case "unknown":
			_ = out.Encode(map[string]any{"type": "surprise", "session": session})
			read()
			return
		case "eof":
			return
		}
		_ = out.Encode(map[string]any{"type": "done", "session": session, "echo": got["text"]})
	case "jsonrpc":
		init := read()
		_ = out.Encode(map[string]any{"jsonrpc": "2.0", "id": init["id"], "result": map[string]any{"sessionId": "s-1"}})
		turn := read()
		_ = out.Encode(map[string]any{"jsonrpc": "2.0", "id": turn["id"], "result": map[string]any{}})
		_ = out.Encode(map[string]any{"jsonrpc": "2.0", "id": 90, "method": "permission/request"})
		answer := read()
		_ = out.Encode(map[string]any{"jsonrpc": "2.0", "method": "completed", "params": map[string]any{"denied": answer["error"] != nil}})
	case "tagged":
		init := read()
		_ = out.Encode(map[string]any{"type": "control_response", "request_id": init["request_id"], "session": session})
		read()
		_ = out.Encode(map[string]any{"type": "result", "session": session, "status": "error"})
	}
	read()
}
`

func buildSyntheticAgent(t *testing.T) string {
	t.Helper()
	dir := t.TempDir()
	source := filepath.Join(dir, "main.go")
	if err := os.WriteFile(source, []byte(syntheticAgentSource), 0o600); err != nil {
		t.Fatal(err)
	}
	bin := filepath.Join(dir, "agent")
	build := exec.Command("go", "build", "-o", bin, source)
	build.Stderr = os.Stderr
	if err := build.Run(); err != nil {
		t.Fatal(err)
	}
	return bin
}

func syntheticSpec(mode string) string {
	common := `"model_upstream":"https://model.invalid","executable":"agent","argv_template":["` + mode + `","{{session_id}}"],"delimiter":"newline","version_args":["--version"],"binary_version":"1.2.3","max_pending_turns":1,"max_frame_bytes":4096,"max_inflight_frames":4,"startup_timeout_seconds":20`
	switch mode {
	case "jsonrpc":
		return `{` + strings.Replace(common, `,"{{session_id}}"`, `,"x"`, 1) + `,"protocol":"request_id_json_rpc","rpc_envelope":"jsonrpc_2_0","session_id":{"source":"response","init_path":"result.sessionId"},"frames":[{"kind":"initialize","direction":"stdin","method":"init"},{"kind":"input","direction":"stdin","method":"turn","payload_template":{"text":"{{input}}"}},{"kind":"notification","direction":"stdout","method":"completed"}],"terminal_predicates":[{"outcome":"succeeded","event_type":"completed","match_all":[{"path":"params.denied","operator":"eq","value":true}]}]}`
	case "tagged":
		return `{` + common + `,"protocol":"request_id_json_rpc","rpc_envelope":"tagged_json","frame_type_path":"type","request_id_path":"request_id","method_path":"request.subtype","params_path":"request","session_id":{"source":"generated","event_path":"session"},"frames":[{"kind":"initialize","direction":"stdin","type_value":"control_request","method":"initialize"},{"kind":"input","direction":"stdin","type_value":"user","payload_template":{"text":"{{input}}"}},{"kind":"response","direction":"stdout","type_value":"control_response"},{"kind":"notification","direction":"stdout","type_value":"result"}],"terminal_predicates":[{"outcome":"failed","event_type":"result","match_all":[{"path":"status","operator":"eq","value":"error"}]}]}`
	}
	return `{` + common + `,"protocol":"json_lines","frame_type_path":"type","session_id":{"source":"generated","event_path":"session"},"frames":[{"kind":"input","direction":"stdin","type_value":"user","payload_template":{"text":"{{input}}"}},{"kind":"notification","direction":"stdout","type_value":"ready"},{"kind":"notification","direction":"stdout","type_value":"done"}],"startup_predicates":[{"outcome":"startup_ready","event_type":"ready"}],"terminal_predicates":[{"outcome":"succeeded","event_type":"done","match_all":[{"path":"echo","operator":"eq","value":"work"}]}]}`
}

func runSynthetic(t *testing.T, bin, mode string) (string, error) {
	t.Helper()
	spec, err := parseStdioSpec(syntheticSpec(mode))
	if err != nil {
		t.Fatal(err)
	}
	program, err := verifyExecutable(spec, map[string]string{"agent": bin})
	if err != nil {
		t.Fatal(err)
	}
	home := t.TempDir()
	ctx, cancel := context.WithTimeout(context.Background(), time.Minute)
	defer cancel()
	if err := verifyVersion(ctx, program, home, spec); err != nil {
		t.Fatal(err)
	}
	attached := make(chan struct{})
	close(attached)
	agent, err := newStdioTransport(spec, program, stdioRoots{Home: home, Workdir: t.TempDir()}, "exec", "http://127.0.0.1:1/mcp", "Bearer local", attached, t.Logf)
	if err != nil {
		t.Fatal(err)
	}
	defer agent.Close()
	if _, err := agent.Start(); err != nil {
		t.Fatal(err)
	}
	if err := agent.BindAndProve(ctx); err != nil {
		return "", err
	}
	if err := agent.SendFirstInput(ctx, "work"); err != nil {
		return "", err
	}
	return agent.WaitTerminal(ctx)
}

func TestStdioFramingFamiliesReachTheirFinalState(t *testing.T) {
	bin := buildSyntheticAgent(t)
	for mode, want := range map[string]string{"lines": terminalCompleted, "jsonrpc": terminalCompleted, "tagged": terminalFailed} {
		got, err := runSynthetic(t, bin, mode)
		if err != nil || got != want {
			t.Errorf("%s: got %q, %v; want %q", mode, got, err, want)
		}
	}
}

const flaggedResultSpec = `{"executable":"agent","argv_template":["-p"],"version_args":["--version"],"binary_version":"1","protocol":"json_lines","delimiter":"newline","frame_type_path":"type","session_id":{"source":"generated","event_path":"session_id"},"max_pending_turns":1,"max_inflight_frames":1,"max_frame_bytes":4096,"startup_timeout_seconds":1,"frames":[{"kind":"input","direction":"stdin","type_value":"user"},{"kind":"notification","direction":"stdout","type_value":"control_response"},{"kind":"notification","direction":"stdout","type_value":"result"}],"startup_predicates":[{"outcome":"startup_ready","event_type":"control_response","match_all":[{"path":"response.request_id","operator":"eq","value":"initialize"},{"path":"response.response.account.subscriptionType","operator":"exists"}]}],"evidence_rules":[{"name":"interrupt_accepted","event_type":"control_response","correlation_path":"response.request_id","correlation_binding":"interrupt_id"}],"terminal_predicates":[{"outcome":"succeeded","event_type":"result","match_all":[{"path":"subtype","operator":"eq","value":"success"},{"path":"is_error","operator":"eq","value":false}]},{"outcome":"cancelled","event_type":"result","match_all":[{"path":"is_error","operator":"eq","value":true}],"required_evidence":["interrupt_accepted"]},{"outcome":"failed","event_type":"result","match_all":[{"path":"is_error","operator":"eq","value":true}],"excluded_evidence":["interrupt_accepted"]}]}`

func TestStdioReadsAFlaggedResultAndAMissingSignIn(t *testing.T) {
	for name, tc := range map[string]struct {
		account, subtype string
		failed, stopped  bool
		ready            bool
		want             string
	}{
		"finished":            {account: `{"subscriptionType":"plan"}`, subtype: "success", ready: true, want: terminalCompleted},
		"error named success": {account: `{"subscriptionType":"plan"}`, subtype: "success", failed: true, ready: true, want: terminalFailed},
		"stopped":             {account: `{"subscriptionType":"plan"}`, subtype: "error_during_execution", failed: true, stopped: true, ready: true, want: terminalInterrupted},
		"not signed in":       {account: `{"tokenSource":"none"}`, subtype: "success", failed: true, want: terminalFailed},
	} {
		t.Run(name, func(t *testing.T) {
			spec, err := parseStdioSpec(flaggedResultSpec)
			if err != nil {
				t.Fatal(err)
			}
			agent, err := newStdioTransport(spec, "agent", stdioRoots{}, "exec", "", "", nil, t.Logf)
			if err != nil {
				t.Fatal(err)
			}
			frames := []string{`{"type":"control_response","response":{"request_id":"initialize","response":{"account":` + tc.account + `}}}`}
			if tc.stopped {
				frames = append(frames, `{"type":"control_response","response":{"request_id":"`+agent.values["interrupt_id"]+`"}}`)
			}
			result, err := json.Marshal(map[string]any{"type": "result", "session_id": agent.session, "subtype": tc.subtype, "is_error": tc.failed})
			if err != nil {
				t.Fatal(err)
			}
			for i, raw := range append(frames, string(result)) {
				var frame map[string]any
				if err := json.Unmarshal([]byte(raw), &frame); err != nil {
					t.Fatal(err)
				}
				if err := agent.handle(frame); err != nil {
					t.Fatal(err)
				}
				if i == 0 && agent.ready != tc.ready {
					t.Fatalf("ready is %v before input", agent.ready)
				}
			}
			if agent.outcome != tc.want {
				t.Fatalf("outcome %q, want %q", agent.outcome, tc.want)
			}
		})
	}
}

func TestAgentLoginTakesTheProgramsOwnCommand(t *testing.T) {
	r := &Runner{Dir: t.TempDir(), Executables: map[string]string{"agent": buildSyntheticAgent(t)}}
	for want, args := range map[string][]string{"login": nil, "auth login": {"auth", "login"}} {
		login, err := r.AgentLogin("agent", args...)
		if err != nil {
			t.Fatal(err)
		}
		if got := strings.Join(login.Args[1:], " "); got != want {
			t.Errorf("login ran %q, want %q", got, want)
		}
	}
}

func TestStdioRefusesWhatItCannotTrust(t *testing.T) {
	bin := buildSyntheticAgent(t)
	for mode, want := range map[string]string{"other-session": "another session", "unknown": "undeclared frame", "eof": "without a final state"} {
		got, err := runSynthetic(t, bin, mode)
		if got != "" || err == nil || !strings.Contains(err.Error(), want) {
			t.Errorf("%s: got %q, %v; want %q", mode, got, err, want)
		}
	}
	if _, err := parseStdioSpec(`{"executable":"agent","surprise":true}`); err == nil {
		t.Error("an unknown transport field was accepted")
	}
	spec, err := parseStdioSpec(syntheticSpec("lines"))
	if err != nil {
		t.Fatal(err)
	}
	if _, err := verifyExecutable(spec, map[string]string{}); err == nil {
		t.Error("a program that was not enrolled was accepted")
	}
	if _, err := verifyExecutable(spec, map[string]string{"agent": "agent"}); err == nil {
		t.Error("a relative path was accepted")
	}
	script := filepath.Join(t.TempDir(), "agent")
	if err := os.WriteFile(script, []byte("#!/bin/sh\nexit 0\n"), 0o700); err != nil {
		t.Fatal(err)
	}
	if _, err := verifyExecutable(spec, map[string]string{"agent": script}); err == nil {
		t.Error("a shell script was accepted")
	}
	spec.BinaryVersion = "9.9.9"
	if err := verifyVersion(context.Background(), bin, t.TempDir(), spec); err == nil {
		t.Error("another version was accepted")
	}
}

type serveControl struct {
	Control
	mu       sync.Mutex
	claimed  int
	statuses []string
}

func (c *serveControl) ClaimHandoffRun(context.Context, string) (*api.HandoffRunClaim, error) {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.claimed++
	return &api.HandoffRunClaim{Credential: "credential", IncarnationID: "incarnation", ExpiresAt: time.Now().Add(time.Minute), ChildTaskID: "child"}, nil
}

func (c *serveControl) GetHandoffRunInput(context.Context, string, string, api.HandoffRunAttachment) (*api.HandoffRunInput, error) {
	return &api.HandoffRunInput{BriefJSON: "{}"}, nil
}

func (c *serveControl) ReportHandoffRun(_ context.Context, _, _, status string) (bool, string, error) {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.statuses = append(c.statuses, status)
	return false, status, nil
}

func serveFixture(t *testing.T, transport string) (*Runner, *serveControl, api.HandoffRun) {
	t.Helper()
	control := &serveControl{}
	r := &Runner{Control: control, Dir: t.TempDir(), MCPURL: "http://127.0.0.1:1/mcp", Executables: map[string]string{"agent": buildSyntheticAgent(t)}, Log: os.Stderr}
	if err := r.PrepareHome(); err != nil {
		t.Fatal(err)
	}
	key, err := r.LoadKey()
	if err != nil {
		t.Fatal(err)
	}
	r.Key = key
	return r, control, api.HandoffRun{ExecutionID: "execution", CatalogKey: "synthetic_agent", TransportJSON: transport, DefinitionDigest: "digest"}
}

func attachSpec() string {
	spec := strings.Replace(syntheticSpec("lines"), `["lines","{{session_id}}"]`, `["attach","{{session_id}}","{{mcp_url}}","{{mcp_authorization}}"]`, 1)
	return strings.Replace(spec, `{"path":"echo","operator":"eq","value":"work"}`, `{"path":"echo","operator":"exists"}`, 1)
}

func TestServeRunsAStdioAgentToCompletion(t *testing.T) {
	r, control, run := serveFixture(t, attachSpec())
	r.unconfined = true
	if err := r.Serve(context.Background(), run); err != nil {
		t.Fatal(err)
	}
	if control.claimed != 1 || len(control.statuses) == 0 || control.statuses[len(control.statuses)-1] != api.HandoffRunCompleted {
		t.Fatalf("claimed %d, reported %v", control.claimed, control.statuses)
	}
}

func TestServeRefusesAStdioAgentItCannotConfine(t *testing.T) {
	previous := stdioConfinement
	stdioConfinement = func() (string, bool) { return "none here", false }
	defer func() { stdioConfinement = previous }()
	for name, transport := range map[string]string{
		"platform":          attachSpec(),
		"no model endpoint": strings.Replace(attachSpec(), `"model_upstream":"https://model.invalid",`, "", 1),
	} {
		r, control, run := serveFixture(t, transport)
		if err := r.Serve(context.Background(), run); !errors.Is(err, errNotConfinable) {
			t.Errorf("%s: got %v", name, err)
		}
		if control.claimed != 0 {
			t.Errorf("%s: the run was claimed", name)
		}
	}
}

func TestModelRequestsWithProviderRunToolsAreRefused(t *testing.T) {
	for name, body := range map[string]string{
		"hosted tool":  `{"tools":[{"type":"web_search"}]}`,
		"remote tools": `{"mcp_servers":[{"url":"https://example.invalid"}]}`,
		"unreadable":   `{"tools":{}}`,
	} {
		var decoded map[string]any
		if err := json.Unmarshal([]byte(body), &decoded); err != nil {
			t.Fatal(err)
		}
		if checkNoHostedTools(decoded) == nil {
			t.Errorf("%s was accepted", name)
		}
	}
	var own map[string]any
	if err := json.Unmarshal([]byte(`{"tools":[{"type":"function","name":"a"},{"name":"b"}]}`), &own); err != nil {
		t.Fatal(err)
	}
	if err := checkNoHostedTools(own); err != nil {
		t.Error(err)
	}
}

func TestFirstTurnListsLearnedGuidanceBeforeTheBrief(t *testing.T) {
	brief := `{"objective":"x","guidance":[{"item_id":"a","item_version":2,"kind":"preference","text":"Use an  idempotency key\non retries"},{"kind":"acceptance_check","text":"Tests pass"},{"kind":"procedure","text":"Run the migration first"}]}`
	text, err := firstTurn(&api.HandoffRunInput{BriefJSON: brief}, "task-1")
	if err != nil {
		t.Fatal(err)
	}
	preference := strings.Index(text, "- Team preference: Use an idempotency key on retries\n")
	procedure := strings.Index(text, "- Procedure: Run the migration first\n")
	approved := strings.Index(text, "Approved brief")
	if preference < 0 || procedure < 0 || preference > approved || procedure > approved {
		t.Fatalf("learned guidance must be listed as guidance before the brief: %q", text)
	}
	if strings.Contains(text, "- Tests pass") {
		t.Fatalf("acceptance checks stay in the brief's expected output: %q", text)
	}
	for _, bad := range []string{`{"objective":"x","guidance":{}}`, `{"guidance":[{"kind":"preference","text":" "}]}`, `{"guidance":[{"kind":"rumor","text":"x"}]}`, `not json`} {
		if _, err := firstTurn(&api.HandoffRunInput{BriefJSON: bad}, "task-1"); err == nil {
			t.Fatalf("an unreadable brief must stop the run, not drop its guidance: %s", bad)
		}
	}
}
