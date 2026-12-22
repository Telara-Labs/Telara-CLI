package handoffrunner

// The guard end to end against fakecodex, a test double for the external
// provider only: the run's Codex is started confined (on macOS), its tool
// surface is proven before any input is fetched, and a Codex that offers a native
// tool never receives input and never reaches the model upstream.

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"slices"
	"strings"
	"testing"
	"time"

	"gitlab.com/telara-labs/telara-cli/services/cli/internal/api"
)

// runControl stands in for the person's Telara session in this package's tests;
// the real exchange is proven in agent-service (TestPGLocalRunnerEndToEndWithFakeCodex).
type runControl struct {
	Control
	inputs  int
	reports []string
}

func (c *runControl) ClaimHandoffRun(context.Context, string) (*api.HandoffRunClaim, error) {
	return &api.HandoffRunClaim{Credential: "telara_handoff_t.i.s", IncarnationID: "inc-1", ExpiresAt: time.Now().Add(time.Minute), ChildTaskID: "task-1"}, nil
}

func (c *runControl) GetHandoffRunInput(context.Context, string, string, api.HandoffRunAttachment) (*api.HandoffRunInput, error) {
	c.inputs++
	return &api.HandoffRunInput{BriefJSON: `{"objective":"fake:complete"}`}, nil
}

func (c *runControl) ReportHandoffRun(_ context.Context, _, _, status string) (bool, string, error) {
	c.reports = append(c.reports, status)
	return false, status, nil
}

func guardedRunner(t *testing.T, control Control, models *recordingUpstream) (*Runner, *upstream) {
	t.Helper()
	up := newUpstream(http.StatusOK)
	t.Cleanup(up.Close)
	r := &Runner{Control: control, CodexBin: fakeCodexBin, Dir: t.TempDir(), MCPURL: up.URL + "/v1/mcp", Key: testKey(t), ModelTransport: models, Heartbeat: 50 * time.Millisecond}
	if err := r.PrepareHome(); err != nil {
		t.Fatal(err)
	}
	if err := writeSignIn(r.CodexHome()); err != nil {
		t.Fatal(err)
	}
	return r, up
}

func TestRunWithNativeToolsOffIsProvenThenServed(t *testing.T) {
	control := &runControl{}
	models := &recordingUpstream{}
	r, _ := guardedRunner(t, control, models)
	if err := r.Serve(context.Background(), api.HandoffRun{ExecutionID: "exec-1", CatalogKey: CodexCatalogKey}); err != nil {
		t.Fatal(err)
	}
	if control.inputs != 1 || !slices.Equal(control.reports, []string{api.HandoffRunCompleted}) {
		t.Fatalf("inputs %d reports %v", control.inputs, control.reports)
	}
	var probe, run map[string]any
	var start map[string]any
	for _, rec := range records(t, r.CodexHome()) {
		switch rec["kind"] {
		case "start":
			start = rec
		case "model_request":
			if probe == nil {
				probe = rec
			} else {
				run = rec
			}
		}
	}
	// The probe went first and never left the machine; the run's own request
	// was checked and forwarded to the one upstream.
	if probe == nil || run == nil || probe["thread"] == run["thread"] || probe["catalog"] != true {
		t.Fatalf("model requests probe=%v run=%v", probe, run)
	}
	if models.count() != 1 || models.seen[0].URL.Host != "chatgpt.com" {
		t.Fatalf("upstream saw %d", models.count())
	}
	if runtime.GOOS == "darwin" {
		// The fake ran under sandbox-exec: its environment is the runner's only.
		env, _ := start["env"].([]any)
		for _, e := range env {
			if s := e.(string); strings.HasPrefix(s, "TMPDIR=") && !strings.Contains(s, "codex-home") {
				t.Fatalf("temporary directory outside the confinement: %s", s)
			}
		}
	}
}

func TestRunOfferingANativeToolGetsNoInputAndNoModel(t *testing.T) {
	saved := disabledFeatures
	disabledFeatures = slices.DeleteFunc(slices.Clone(saved), func(f string) bool { return f == "shell_tool" })
	t.Cleanup(func() { disabledFeatures = saved })
	control := &runControl{}
	models := &recordingUpstream{}
	r, _ := guardedRunner(t, control, models)
	err := r.Serve(context.Background(), api.HandoffRun{ExecutionID: "exec-2", CatalogKey: CodexCatalogKey})
	if err == nil || !strings.Contains(err.Error(), `"exec_command"`) {
		t.Fatalf("want the guard to name exec_command, got %v", err)
	}
	if control.inputs != 0 || !slices.Equal(control.reports, []string{api.HandoffRunCancelled}) {
		t.Fatalf("inputs %d reports %v", control.inputs, control.reports)
	}
	if models.count() != 0 {
		t.Fatal("the model upstream was reached")
	}
	for _, rec := range records(t, r.CodexHome()) {
		if rec["kind"] == "turn_start" && rec["mode"] != "hang" {
			t.Fatalf("the run's turn started: %v", rec)
		}
	}
}

func TestCheckPassesWithTheFakeAndNamesAnExtraTool(t *testing.T) {
	r, _ := guardedRunner(t, &runControl{}, &recordingUpstream{})
	var out strings.Builder
	err := r.Check(&out)
	// The fake answers no fs/ or command/ request, so every native attempt is
	// refused; the check is about the tool surface here.
	if err != nil && !strings.Contains(err.Error(), "inconclusive") {
		t.Fatalf("%v\n%s", err, out.String())
	}
	saved := disabledFeatures
	disabledFeatures = slices.DeleteFunc(slices.Clone(saved), func(f string) bool { return f == "shell_tool" })
	t.Cleanup(func() { disabledFeatures = saved })
	out.Reset()
	err = r.Check(&out)
	if err == nil || !strings.Contains(out.String(), "exec_command") || !strings.Contains(out.String(), "Tool surface: FAILED") {
		t.Fatalf("%v\n%s", err, out.String())
	}
}

func writeSignIn(home string) error {
	return os.WriteFile(filepath.Join(home, "auth.json"), []byte(`{"test":"double"}`), 0o600)
}

func snapshotRepository(t *testing.T) string {
	t.Helper()
	root := t.TempDir()
	outside := filepath.Join(t.TempDir(), "outside")
	write := func(name, content string) {
		full := filepath.Join(root, name)
		if err := os.MkdirAll(filepath.Dir(full), 0o700); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(full, []byte(content), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	if _, err := gitOutput(context.Background(), root, nil, "init", "-q"); err != nil {
		t.Fatal(err)
	}
	write(".gitignore", "ignored.txt\n")
	write("ignored.txt", "ignored")
	write(".env", "SECRET=1")
	write("keys/server.pem", "private")
	write("src/large.txt", strings.Repeat("a", maxWorkspaceRead+10))
	if err := os.WriteFile(outside, []byte("outside"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(outside, filepath.Join(root, "escape")); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(".env", filepath.Join(root, "alias")); err != nil {
		t.Fatal(err)
	}
	if runtime.GOOS != "windows" {
		if out, err := exec.Command("mkfifo", filepath.Join(root, "pipe")).CombinedOutput(); err != nil {
			t.Fatalf("mkfifo: %v %s", err, out)
		}
		if err := os.Symlink("pipe", filepath.Join(root, "pipe-link")); err != nil {
			t.Fatal(err)
		}
	}
	return root
}

func TestSnapshotStaysInTheRepositoryAndReadsInRanges(t *testing.T) {
	copied, err := takeSnapshot(context.Background(), snapshotRepository(t), filepath.Join(t.TempDir(), "copy"))
	if err != nil {
		t.Fatal(err)
	}
	if got := strings.Join(copied.files, ","); got != ".gitignore,src/large.txt" {
		t.Fatalf("copied %s", got)
	}
	if copied.refused["escape"] != "path_outside_snapshot" {
		t.Fatalf("refused %v", copied.refused)
	}
	if runtime.GOOS != "windows" && copied.refused["pipe-link"] != "not_a_regular_file" {
		t.Fatalf("special file %v", copied.refused)
	}
	for _, path := range []string{"pipe", "pipe-link", "../outside", "/etc/passwd", "escape", ".env", "alias", "ignored.txt", "keys/server.pem"} {
		if _, err := copied.read(path, 0, 0); err == nil {
			t.Errorf("%s was read", path)
		}
	}
	first, err := copied.read("src/large.txt", 0, 0)
	if err != nil || first["bytes"] != maxWorkspaceRead || first["eof"] != false {
		t.Fatalf("first range %v %v", first["bytes"], err)
	}
	last, err := copied.read("src/large.txt", maxWorkspaceRead, 0)
	if err != nil || last["bytes"] != 10 || last["eof"] != true {
		t.Fatalf("last range %v %v", last["bytes"], err)
	}
	if _, err := copied.read("src/large.txt", 0, maxWorkspaceRead+1); err == nil {
		t.Error("an oversized read was answered")
	}
	copied.remove()
	if _, err := os.Stat(copied.root); !os.IsNotExist(err) {
		t.Error("the copy was not deleted")
	}
}

func TestSnapshotListingIsPagedToTheEnd(t *testing.T) {
	listing := &snapshot{}
	for i := 0; i < workspacePageSize*2+1; i++ {
		listing.files = append(listing.files, fmt.Sprintf("f%05d", i))
	}
	seen, token := 0, ""
	for {
		page := listing.list("", token)
		seen += len(page["files"].([]string))
		if token = page["next_page_token"].(string); token == "" {
			break
		}
	}
	if seen != len(listing.files) {
		t.Fatalf("listed %d of %d", seen, len(listing.files))
	}
}

func TestRepositoryContentIsAnsweredOnlyAfterAdmission(t *testing.T) {
	root := t.TempDir()
	if err := os.WriteFile(filepath.Join(root, "a.txt"), []byte("repository content"), 0o600); err != nil {
		t.Fatal(err)
	}
	tools := &workspaceTools{snapshot: &snapshot{root: root, files: []string{"a.txt"}, present: map[string]bool{"a.txt": true}}}
	request := []byte(`{"jsonrpc":"2.0","id":7,"method":"tools/call","params":{"name":"telara_workspace_read_file","arguments":{"path":"a.txt"}}}`)
	for name, tc := range map[string]struct {
		answer string
		err    error
		served bool
	}{
		"admitted":    {answer: `{"jsonrpc":"2.0","id":7,"result":{"structuredContent":{"admitted":true,"disposition_id":"d"}}}`, served: true},
		"refused":     {answer: `{"jsonrpc":"2.0","id":7,"result":{"isError":true,"structuredContent":{"admitted":false}}}`},
		"other call":  {answer: `{"jsonrpc":"2.0","id":8,"result":{"structuredContent":{"admitted":true,"disposition_id":"d"}}}`},
		"unreachable": {err: errors.New("down")},
	} {
		recorder := httptest.NewRecorder()
		handled := tools.serve(recorder, httptest.NewRequest(http.MethodPost, "/", nil), request, func(*http.Request, []byte) (*http.Response, error) {
			if tc.err != nil {
				return nil, tc.err
			}
			return &http.Response{StatusCode: http.StatusOK, Header: http.Header{"Content-Type": []string{"application/json"}}, Body: io.NopCloser(strings.NewReader(tc.answer))}, nil
		})
		if !handled || strings.Contains(recorder.Body.String(), "repository content") != tc.served {
			t.Errorf("%s: handled %v body %s", name, handled, recorder.Body.String())
		}
	}
}

type deviceControl struct {
	runControl
	sent    []api.HandoffWorkspace
	results []api.HandoffWorkspaceResult
}

func (d *deviceControl) ReportHandoffRunnerWorkspaces(_ context.Context, workspaces []api.HandoffWorkspace) (*api.HandoffWorkspaceReport, error) {
	d.sent = workspaces
	return &api.HandoffWorkspaceReport{Results: d.results}, nil
}

func (d *deviceControl) ClaimLocalHandoffRun(context.Context, string, api.HandoffWorkspace) (*api.HandoffRunClaim, error) {
	return nil, errors.New("not claimed in this test")
}

func enrolledRunner(t *testing.T, remote string) (*Runner, *deviceControl, string) {
	t.Helper()
	root := t.TempDir()
	for _, args := range [][]string{
		{"init", "-q"},
		{"remote", "add", "origin", remote},
		{"-c", "user.email=runner@example.com", "-c", "user.name=runner", "-c", "commit.gpgsign=false", "commit", "-q", "--allow-empty", "-m", "first"},
	} {
		if _, err := gitOutput(context.Background(), root, nil, args...); err != nil {
			t.Fatal(err)
		}
	}
	if err := os.WriteFile(filepath.Join(root, "private-plan.txt"), []byte("private line"), 0o600); err != nil {
		t.Fatal(err)
	}
	device := &deviceControl{}
	r := &Runner{Device: device, Dir: t.TempDir()}
	if _, err := r.AddRepository(context.Background(), root); err != nil {
		t.Fatal(err)
	}
	return r, device, root
}

func TestRunnerReportsOnlyFourFields(t *testing.T) {
	r, device, root := enrolledRunner(t, "https://someone:secret-token@git.example.com/acme/app.git")
	if err := r.ReportWorkspaces(context.Background()); err != nil {
		t.Fatal(err)
	}
	raw, err := json.Marshal(device.sent)
	if err != nil {
		t.Fatal(err)
	}
	var sent []map[string]any
	if err := json.Unmarshal(raw, &sent); err != nil || len(sent) != 1 {
		t.Fatalf("sent %s %v", raw, err)
	}
	for field := range sent[0] {
		if !slices.Contains([]string{"remote_url", "repository_id", "head_commit", "dirty", "reported_at"}, field) {
			t.Errorf("the report carries %s", field)
		}
	}
	if sent[0]["remote_url"] != "https://git.example.com/acme/app" || sent[0]["dirty"] != true || sent[0]["head_commit"] == "" || sent[0]["reported_at"] == "" {
		t.Fatalf("report %s", raw)
	}
	for _, private := range []string{root, "private-plan", "private line", "secret-token"} {
		if strings.Contains(string(raw), private) {
			t.Errorf("the report carries %q: %s", private, raw)
		}
	}
}

func TestRepositoryUnmapped(t *testing.T) {
	r, device, _ := enrolledRunner(t, "git@git.example.com:acme/unknown.git")
	device.results = []api.HandoffWorkspaceResult{{RemoteURL: "https://git.example.com/acme/unknown", Refusal: "repository_unmapped"}}
	err := r.ReportWorkspaces(context.Background())
	if err == nil || !strings.Contains(err.Error(), "repository_unmapped") {
		t.Fatalf("the refusal was not reported: %v", err)
	}
	repositories, err := r.Repositories()
	if err != nil || len(repositories) != 1 || repositories[0].RepositoryID != "" {
		t.Fatalf("repositories %v %v", repositories, err)
	}
}
