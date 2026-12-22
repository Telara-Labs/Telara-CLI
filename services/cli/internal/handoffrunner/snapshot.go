package handoffrunner

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"os"
	"os/exec"
	"path"
	"path/filepath"
	"sort"
	"strings"
	"time"
	"unicode/utf8"

	"gitlab.com/telara-labs/telara-cli/services/cli/internal/api"
)

const (
	workspaceListTool  = "telara_workspace_list_files"
	workspaceReadTool  = "telara_workspace_read_file"
	workspacePatchTool = "telara_workspace_propose_patch"

	maxWorkspaceRead     = 1 << 20
	maxWorkspacePatch    = 1 << 20
	workspacePageSize    = 500
	maxSessionRequest    = 16 << 20
	maxAdmissionResponse = 4 << 20
)

var (
	errRunnerNotEnrolled     = errors.New("runner_not_enrolled: this device has no receiver key (run: telara receiver install)")
	errRepositoryNotEnrolled = errors.New("repository_not_enrolled: this device has not enrolled the run's repository (run: telara handoff runner repository add <path>)")
	errWorkspaceChanged      = errors.New("workspace_changed: the repository changed while the run was being claimed")
)

var secretNames = []string{
	".env*", "*.env", "*.pem", "*.key", "*.p12", "*.pfx", "*.jks", "*.keystore", "*.tfstate", "*.tfstate.*",
	"id_rsa*", "id_dsa*", "id_ecdsa*", "id_ed25519*", ".netrc", ".npmrc", ".pypirc", ".git-credentials", "credentials", "credentials.json",
}

var secretDirectories = map[string]bool{".git": true, ".aws": true, ".ssh": true, ".gnupg": true, ".kube": true}

type DeviceControl interface {
	Control
	ReportHandoffRunnerWorkspaces(ctx context.Context, workspaces []api.HandoffWorkspace) (*api.HandoffWorkspaceReport, error)
	ClaimLocalHandoffRun(ctx context.Context, executionID string, workspace api.HandoffWorkspace) (*api.HandoffRunClaim, error)
}

type detailReporter interface {
	ReportHandoffRunDetail(ctx context.Context, executionID, incarnationID, status string, detail api.HandoffRunDetail) (bool, string, error)
}

type Repository struct {
	Path         string    `json:"path"`
	RemoteURL    string    `json:"remote_url"`
	RepositoryID string    `json:"repository_id,omitempty"`
	ConsentAt    time.Time `json:"consent_at"`
}

func (r *Runner) repositoriesPath() string { return filepath.Join(r.Dir, "repositories.json") }

func (r *Runner) snapshotsDir() string { return filepath.Join(r.Dir, "snapshots") }

func (r *Runner) Repositories() ([]Repository, error) {
	raw, err := os.ReadFile(r.repositoriesPath())
	if errors.Is(err, os.ErrNotExist) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	var repositories []Repository
	if err := json.Unmarshal(raw, &repositories); err != nil {
		return nil, fmt.Errorf("the enrolled repositories cannot be read: %w", err)
	}
	return repositories, nil
}

func (r *Runner) writeRepositories(repositories []Repository) error {
	raw, err := json.Marshal(repositories)
	if err != nil {
		return err
	}
	if err := os.MkdirAll(r.Dir, 0o700); err != nil {
		return err
	}
	tmp := r.repositoriesPath() + ".tmp"
	if err := os.WriteFile(tmp, raw, 0o600); err != nil {
		return err
	}
	return os.Rename(tmp, r.repositoriesPath())
}

func gitOutput(ctx context.Context, root string, stdin []byte, args ...string) ([]byte, error) {
	cmd := exec.CommandContext(ctx, "git", append([]string{"-C", root, "-c", "core.fsmonitor=false", "-c", "core.quotePath=false"}, args...)...)
	cmd.Stdin = bytes.NewReader(stdin)
	var out, stderr bytes.Buffer
	cmd.Stdout, cmd.Stderr = &out, &stderr
	if err := cmd.Run(); err != nil {
		return out.Bytes(), fmt.Errorf("git %s: %w: %s", args[0], err, strings.TrimSpace(stderr.String()))
	}
	return out.Bytes(), nil
}

func repositoryRoot(ctx context.Context, dir string) (string, error) {
	out, err := gitOutput(ctx, dir, nil, "rev-parse", "--show-toplevel")
	if err != nil {
		return "", fmt.Errorf("%s is not a git working tree: %w", dir, err)
	}
	return filepath.EvalSymlinks(strings.TrimRight(string(out), "\r\n"))
}

func (r *Runner) AddRepository(ctx context.Context, dir string) (Repository, error) {
	root, err := repositoryRoot(ctx, dir)
	if err != nil {
		return Repository{}, err
	}
	remote, err := gitOutput(ctx, root, nil, "remote", "get-url", "origin")
	if err != nil {
		return Repository{}, fmt.Errorf("the repository needs an origin remote so Telara can match it: %w", err)
	}
	repositories, err := r.Repositories()
	if err != nil {
		return Repository{}, err
	}
	added := Repository{Path: root, RemoteURL: normalizeRemote(strings.TrimSpace(string(remote))), ConsentAt: r.clock().UTC()}
	kept := repositories[:0]
	for _, repository := range repositories {
		if repository.Path != root {
			kept = append(kept, repository)
		}
	}
	return added, r.writeRepositories(append(kept, added))
}

func (r *Runner) RemoveRepository(dir string) error {
	absolute, err := filepath.Abs(dir)
	if err != nil {
		return err
	}
	if resolved, err := filepath.EvalSymlinks(absolute); err == nil {
		absolute = resolved
	}
	repositories, err := r.Repositories()
	if err != nil {
		return err
	}
	kept := []Repository{}
	for _, repository := range repositories {
		if repository.Path != absolute {
			kept = append(kept, repository)
		}
	}
	if len(kept) == len(repositories) {
		return fmt.Errorf("%s is not an enrolled repository", absolute)
	}
	return r.writeRepositories(kept)
}

func normalizeRemote(remote string) string {
	if scheme := strings.Index(remote, "://"); scheme >= 0 {
		rest := remote[scheme+3:]
		if at := strings.Index(rest, "@"); at >= 0 && (strings.Index(rest, "/") < 0 || at < strings.Index(rest, "/")) {
			rest = rest[at+1:]
		}
		remote = "https://" + rest
	} else if at := strings.Index(remote, "@"); at >= 0 && strings.Contains(remote[at:], ":") {
		host, repository, _ := strings.Cut(remote[at+1:], ":")
		remote = "https://" + host + "/" + repository
	}
	return strings.TrimSuffix(strings.TrimSuffix(remote, "/"), ".git")
}

func workspaceState(ctx context.Context, repository Repository, now time.Time) (api.HandoffWorkspace, error) {
	head, err := gitOutput(ctx, repository.Path, nil, "rev-parse", "HEAD")
	if err != nil {
		return api.HandoffWorkspace{}, err
	}
	status, err := gitOutput(ctx, repository.Path, nil, "status", "--porcelain")
	if err != nil {
		return api.HandoffWorkspace{}, err
	}
	return api.HandoffWorkspace{
		RemoteURL: repository.RemoteURL, RepositoryID: repository.RepositoryID,
		HeadCommit: strings.TrimSpace(string(head)), Dirty: len(bytes.TrimSpace(status)) > 0, ReportedAt: now.UTC(),
	}, nil
}

func (r *Runner) ReportWorkspaces(ctx context.Context) error {
	if r.Device == nil {
		return nil
	}
	repositories, err := r.Repositories()
	if err != nil {
		return err
	}
	_, statErr := os.Stat(r.repositoriesPath())
	if errors.Is(statErr, os.ErrNotExist) {
		return nil
	}
	states := []api.HandoffWorkspace{}
	var unreadable []error
	for _, repository := range repositories {
		state, err := workspaceState(ctx, repository, r.clock())
		if err != nil {
			unreadable = append(unreadable, fmt.Errorf("%s is left out of the report: %w", repository.Path, err))
			continue
		}
		states = append(states, state)
	}
	report, err := r.Device.ReportHandoffRunnerWorkspaces(ctx, states)
	if err != nil {
		return errors.Join(append(unreadable, fmt.Errorf("report repositories: %w", err))...)
	}
	changed := false
	for _, result := range report.Results {
		for i := range repositories {
			if repositories[i].RemoteURL != result.RemoteURL {
				continue
			}
			if result.Refusal != "" {
				unreadable = append(unreadable, fmt.Errorf("%s: Telara refused it: %s", repositories[i].Path, result.Refusal))
			}
			if repositories[i].RepositoryID != result.RepositoryID {
				repositories[i].RepositoryID, changed = result.RepositoryID, true
			}
		}
	}
	if changed {
		unreadable = append(unreadable, r.writeRepositories(repositories))
	}
	return errors.Join(unreadable...)
}

func (r *Runner) enrolledRepository(id string) (Repository, error) {
	repositories, err := r.Repositories()
	if err != nil {
		return Repository{}, err
	}
	for _, repository := range repositories {
		if repository.RepositoryID == id {
			return repository, nil
		}
	}
	return Repository{}, errRepositoryNotEnrolled
}

type snapshot struct {
	root     string
	files    []string
	present  map[string]bool
	refused  map[string]string
	excluded int
}

func secretPath(relative string) bool {
	parts := strings.Split(relative, "/")
	for _, part := range parts[:len(parts)-1] {
		if secretDirectories[strings.ToLower(part)] {
			return true
		}
	}
	name := strings.ToLower(parts[len(parts)-1])
	for _, pattern := range secretNames {
		if matched, err := path.Match(pattern, name); err != nil || matched {
			return true
		}
	}
	return secretDirectories[name]
}

func nulPaths(raw []byte) []string {
	var paths []string
	for _, entry := range strings.Split(string(raw), "\x00") {
		if entry != "" {
			paths = append(paths, entry)
		}
	}
	return paths
}

func takeSnapshot(ctx context.Context, repository, destination string) (*snapshot, error) {
	source, err := filepath.EvalSymlinks(repository)
	if err != nil {
		return nil, err
	}
	listed, err := gitOutput(ctx, source, nil, "ls-files", "-z", "--cached", "--others", "--exclude-standard")
	if err != nil {
		return nil, err
	}
	candidates := nulPaths(listed)
	ignored := map[string]bool{}
	if len(candidates) > 0 {
		out, err := gitOutput(ctx, source, []byte(strings.Join(candidates, "\x00")+"\x00"), "check-ignore", "--no-index", "-z", "--stdin")
		var exit *exec.ExitError
		if err != nil && (!errors.As(err, &exit) || exit.ExitCode() != 1) {
			return nil, err
		}
		for _, entry := range nulPaths(out) {
			ignored[entry] = true
		}
	}
	if err := os.MkdirAll(destination, 0o700); err != nil {
		return nil, err
	}
	s := &snapshot{root: destination, present: map[string]bool{}, refused: map[string]string{}}
	seen := map[string]bool{}
	for _, relative := range candidates {
		if seen[relative] {
			continue
		}
		seen[relative] = true
		if ignored[relative] || secretPath(relative) {
			s.excluded++
			continue
		}
		if !filepath.IsLocal(filepath.FromSlash(relative)) {
			s.refused[relative] = "path_outside_snapshot"
			continue
		}
		if err := s.copyFile(source, relative, ignored); err != nil {
			return nil, fmt.Errorf("copy %s: %w", relative, err)
		}
	}
	sort.Strings(s.files)
	return s, nil
}

func (s *snapshot) copyFile(source, relative string, ignored map[string]bool) error {
	full := filepath.Join(source, filepath.FromSlash(relative))
	resolved, err := filepath.EvalSymlinks(full)
	if errors.Is(err, os.ErrNotExist) {
		return nil
	}
	if err != nil {
		s.refused[relative] = "unresolvable_link"
		return nil
	}
	if resolved != full {
		target, err := filepath.Rel(source, resolved)
		if err != nil || !filepath.IsLocal(target) {
			s.refused[relative] = "path_outside_snapshot"
			return nil
		}
		if ignored[filepath.ToSlash(target)] || secretPath(filepath.ToSlash(target)) {
			s.excluded++
			return nil
		}
	}
	before, err := os.Lstat(resolved)
	if err != nil {
		return err
	}
	if !before.Mode().IsRegular() {
		s.refused[relative] = "not_a_regular_file"
		return nil
	}
	in, err := os.Open(resolved)
	if err != nil {
		return err
	}
	defer in.Close()
	opened, err := in.Stat()
	if err != nil || !os.SameFile(before, opened) {
		return errWorkspaceChanged
	}
	target := filepath.Join(s.root, filepath.FromSlash(relative))
	if err := os.MkdirAll(filepath.Dir(target), 0o700); err != nil {
		return err
	}
	out, err := os.OpenFile(target, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o600)
	if err != nil {
		return err
	}
	_, err = io.Copy(out, in)
	if closeErr := out.Close(); err == nil {
		err = closeErr
	}
	if err != nil {
		return err
	}
	s.files = append(s.files, relative)
	s.present[relative] = true
	return nil
}

func (s *snapshot) remove() {
	if s != nil {
		_ = os.RemoveAll(s.root)
	}
}

func (s *snapshot) clean(requested string) (string, error) {
	cleaned := path.Clean(requested)
	if requested == "" || path.IsAbs(requested) || cleaned == ".." || strings.HasPrefix(cleaned, "../") || !filepath.IsLocal(filepath.FromSlash(cleaned)) {
		return "", errors.New("path_outside_snapshot")
	}
	return cleaned, nil
}

func (s *snapshot) list(prefix, pageToken string) map[string]any {
	files := []string{}
	next := ""
	for i := sort.SearchStrings(s.files, pageToken); i < len(s.files); i++ {
		name := s.files[i]
		if name == pageToken || !strings.HasPrefix(name, prefix) {
			continue
		}
		if len(files) == workspacePageSize {
			next = files[len(files)-1]
			break
		}
		files = append(files, name)
	}
	refused := map[string]string{}
	if pageToken == "" {
		for name, reason := range s.refused {
			if strings.HasPrefix(name, prefix) {
				refused[name] = reason
			}
		}
	}
	return map[string]any{"files": files, "next_page_token": next, "refused": refused, "excluded_files": s.excluded}
}

func (s *snapshot) read(requested string, offset, length int64) (map[string]any, error) {
	relative, err := s.clean(requested)
	if err != nil {
		return nil, err
	}
	if reason := s.refused[relative]; reason != "" {
		return nil, errors.New(reason)
	}
	if !s.present[relative] {
		return nil, errors.New("not_in_snapshot")
	}
	if length == 0 {
		length = maxWorkspaceRead
	}
	if offset < 0 || length < 0 || length > maxWorkspaceRead {
		return nil, fmt.Errorf("offset must not be negative and length must be at most %d bytes", maxWorkspaceRead)
	}
	file, err := os.Open(filepath.Join(s.root, filepath.FromSlash(relative)))
	if err != nil {
		return nil, err
	}
	defer file.Close()
	info, err := file.Stat()
	if err != nil {
		return nil, err
	}
	data, err := io.ReadAll(io.NewSectionReader(file, offset, length))
	if err != nil {
		return nil, err
	}
	encoding, content := "utf-8", string(data)
	if !utf8.Valid(data) {
		encoding, content = "base64", base64.StdEncoding.EncodeToString(data)
	}
	return map[string]any{"path": relative, "offset": offset, "bytes": len(data), "size": info.Size(), "eof": offset+int64(len(data)) >= info.Size(), "encoding": encoding, "content": content}, nil
}

type workspaceTools struct {
	snapshot *snapshot
	patch    func(ctx context.Context, patch api.HandoffProposedPatch) error
}

type workspaceCall struct {
	ID     json.RawMessage `json:"id"`
	Method string          `json:"method"`
	Params struct {
		Name      string `json:"name"`
		Arguments struct {
			PathPrefix  string `json:"path_prefix"`
			PageToken   string `json:"page_token"`
			Path        string `json:"path"`
			Offset      int64  `json:"offset"`
			Length      int64  `json:"length"`
			UnifiedDiff string `json:"unified_diff"`
		} `json:"arguments"`
	} `json:"params"`
}

func isWorkspaceTool(name string) bool {
	return name == workspaceListTool || name == workspaceReadTool || name == workspacePatchTool
}

func admissionReceipt(contentType string, body []byte, id json.RawMessage) (string, bool) {
	candidates := [][]byte{body}
	if strings.HasPrefix(contentType, "text/event-stream") {
		candidates = nil
		for _, line := range bytes.Split(body, []byte("\n")) {
			if data, ok := bytes.CutPrefix(line, []byte("data:")); ok {
				candidates = append(candidates, bytes.TrimSpace(data))
			}
		}
	}
	for _, candidate := range candidates {
		var answer struct {
			ID     json.RawMessage `json:"id"`
			Error  json.RawMessage `json:"error"`
			Result struct {
				IsError           bool `json:"isError"`
				StructuredContent struct {
					Admitted      bool   `json:"admitted"`
					DispositionID string `json:"disposition_id"`
				} `json:"structuredContent"`
			} `json:"result"`
		}
		if json.Unmarshal(candidate, &answer) != nil || !bytes.Equal(bytes.TrimSpace(answer.ID), bytes.TrimSpace(id)) {
			continue
		}
		receipt := answer.Result.StructuredContent
		if len(answer.Error) > 0 || answer.Result.IsError || !receipt.Admitted || receipt.DispositionID == "" {
			return "", false
		}
		return receipt.DispositionID, true
	}
	return "", false
}

func (w *workspaceTools) serve(out http.ResponseWriter, in *http.Request, body []byte, forward func(*http.Request, []byte) (*http.Response, error)) bool {
	var batch []workspaceCall
	if json.Unmarshal(body, &batch) == nil {
		for _, call := range batch {
			if isWorkspaceTool(call.Params.Name) {
				http.Error(out, "repository tools are not accepted in a batch", http.StatusBadRequest)
				return true
			}
		}
		return false
	}
	var call workspaceCall
	if json.Unmarshal(body, &call) != nil || call.Method != "tools/call" || !isWorkspaceTool(call.Params.Name) {
		return false
	}
	response, err := forward(in, body)
	if err != nil {
		http.Error(out, "Telara could not be reached, so nothing was read", http.StatusBadGateway)
		return true
	}
	defer response.Body.Close()
	answer, err := io.ReadAll(io.LimitReader(response.Body, maxAdmissionResponse+1))
	if err != nil || len(answer) > maxAdmissionResponse {
		http.Error(out, "Telara's admission answer could not be read, so nothing was read", http.StatusBadGateway)
		return true
	}
	disposition, admitted := admissionReceipt(response.Header.Get("Content-Type"), answer, call.ID)
	if session := response.Header.Get("Mcp-Session-Id"); session != "" {
		out.Header().Set("Mcp-Session-Id", session)
	}
	if !admitted || response.StatusCode != http.StatusOK {
		out.Header().Set("Content-Type", response.Header.Get("Content-Type"))
		out.WriteHeader(response.StatusCode)
		_, _ = out.Write(answer)
		return true
	}
	result, err := w.answer(in.Context(), call, disposition)
	text, failed := "", err != nil
	if failed {
		result, text = map[string]any{"error": err.Error()}, err.Error()
	} else {
		encoded, encodeErr := json.Marshal(result)
		if encodeErr != nil {
			http.Error(out, "the result could not be encoded", http.StatusInternalServerError)
			return true
		}
		text = string(encoded)
	}
	out.Header().Set("Content-Type", "application/json")
	_ = json.NewEncoder(out).Encode(map[string]any{"jsonrpc": "2.0", "id": call.ID, "result": map[string]any{
		"content": []any{map[string]any{"type": "text", "text": text}}, "structuredContent": result, "isError": failed,
	}})
	return true
}

func (w *workspaceTools) answer(ctx context.Context, call workspaceCall, disposition string) (map[string]any, error) {
	arguments := call.Params.Arguments
	switch call.Params.Name {
	case workspaceListTool:
		return w.snapshot.list(arguments.PathPrefix, arguments.PageToken), nil
	case workspaceReadTool:
		return w.snapshot.read(arguments.Path, arguments.Offset, arguments.Length)
	}
	if arguments.UnifiedDiff == "" || len(arguments.UnifiedDiff) > maxWorkspacePatch {
		return nil, fmt.Errorf("unified_diff is required and must be at most %d bytes", maxWorkspacePatch)
	}
	if err := w.patch(ctx, api.HandoffProposedPatch{DispositionID: disposition, UnifiedDiff: arguments.UnifiedDiff}); err != nil {
		return nil, fmt.Errorf("the patch was not stored: %w", err)
	}
	return map[string]any{"stored_for_review": true, "bytes": len(arguments.UnifiedDiff)}, nil
}

func digestOf(parts ...string) string {
	sum := sha256.Sum256([]byte(strings.Join(parts, "\x00")))
	return "sha256:" + hex.EncodeToString(sum[:])
}
