package discovery

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"sort"
	"strconv"
	"strings"
)

const ProcessScope = "running_processes:local"

const ContainerProvider = "container"

type RunningAI struct {
	ClientID string
	Name     string
	Path     string
	Signer   string
	Via      string
}

type processSignature struct {
	ClientID string
	Name     string
	Binaries []string
}

var processSignatures = []processSignature{
	{ClientClaudeCode, "Claude Code", []string{"claude", "claude-code"}},
	{"claude_desktop", "Claude Desktop", []string{"claude desktop"}},
	{ClientCursor, "Cursor", []string{"cursor", "cursor-agent"}},
	{ClientWindsurf, "Windsurf", []string{"windsurf", "devin"}},
	{ClientCodex, "Codex", []string{"codex"}},
	{ClientGemini, "Gemini CLI", []string{"gemini"}},
	{ClientAmazonQ, "Amazon Q", []string{"q", "qchat", "kiro-cli"}},
	{ClientGoose, "Goose", []string{"goose", "goosed"}},
	{"amp", "Amp", []string{"amp"}},
	{"cline", "Cline", []string{"cline"}},
	{ClientOpenCode, "OpenCode", []string{"opencode"}},
	{ClientGrok, "Grok", []string{"grok"}},
	{"zed", "Zed", []string{"zed", "zed-editor"}},
	{"chatgpt_desktop", "ChatGPT", []string{"chatgpt"}},
	{"", "Aider", []string{"aider"}},
	{"", "OpenHands", []string{"openhands"}},
	{"", "Ollama", []string{"ollama"}},
	{"", "LM Studio", []string{"lm studio", "lmstudio"}},
	{"", "GitHub Copilot", []string{"copilot", "copilot-language-server"}},
}

var containerImages = []string{
	"ollama/ollama", "open-webui/open-webui", "berriai/litellm", "localai/localai",
	"vllm/vllm-openai", "mintplexlabs/anythingllm", "langflowai/langflow",
	"flowiseai/flowise", "openhands/openhands", "all-hands-ai/openhands",
}

type processSystem struct {
	goos    string
	run     func(ctx context.Context, name string, args ...string) ([]byte, error)
	lookup  func(name string) (string, error)
	readDir func(string) ([]os.DirEntry, error)
	link    func(string) (string, error)
	read    func(string) ([]byte, error)
}

func hostSystem() processSystem {
	return processSystem{
		goos: runtime.GOOS,
		run: func(ctx context.Context, name string, args ...string) ([]byte, error) {
			return exec.CommandContext(ctx, name, args...).Output()
		},
		lookup:  exec.LookPath,
		readDir: os.ReadDir,
		link:    os.Readlink,
		read:    os.ReadFile,
	}
}

func ScanProcesses(ctx context.Context) (found []RunningAI, unread []string) {
	return scanProcesses(ctx, hostSystem())
}

func scanProcesses(ctx context.Context, sys processSystem) (found []RunningAI, unread []string) {
	paths, err := sys.executables(ctx)
	if err != nil {
		unread = append(unread, "processes: "+err.Error())
	}
	seen := map[string]bool{}
	for _, path := range paths {
		sig, ok := matchProcess(path)
		if !ok || seen[path] {
			continue
		}
		seen[path] = true
		found = append(found, RunningAI{ClientID: sig.ClientID, Name: sig.Name, Path: path, Signer: sys.signer(ctx, path), Via: "process"})
	}
	for _, engine := range []string{"docker", "podman"} {
		containers, err := sys.containers(ctx, engine)
		if err != nil {
			unread = append(unread, engine+": "+err.Error())
		}
		found = append(found, containers...)
	}
	sort.Slice(found, func(i, j int) bool { return found[i].Path < found[j].Path })
	return found, unread
}

func matchProcess(path string) (processSignature, bool) {
	base := path[strings.LastIndexAny(path, `/\`)+1:]
	base = strings.TrimSuffix(strings.ToLower(base), ".exe")
	lower := strings.ToLower(path)
	if base == "claude" && (strings.Contains(lower, "claude.app/") || strings.Contains(lower, "anthropicclaude")) {
		base = "claude desktop"
	}
	for _, sig := range processSignatures {
		for _, binary := range sig.Binaries {
			if base == binary {
				return sig, true
			}
		}
	}
	return processSignature{}, false
}

func (s processSystem) executables(ctx context.Context) ([]string, error) {
	switch s.goos {
	case "linux":
		entries, err := s.readDir("/proc")
		if err != nil {
			return nil, err
		}
		var paths []string
		hidden := 0
		for _, e := range entries {
			if _, err := strconv.Atoi(e.Name()); err != nil {
				continue
			}
			path, err := s.link("/proc/" + e.Name() + "/exe")
			switch {
			case err == nil:
				paths = append(paths, strings.TrimSuffix(path, " (deleted)"))
			case errors.Is(err, os.ErrNotExist):
			default:
				if name, err := s.read("/proc/" + e.Name() + "/comm"); err == nil {
					paths = append(paths, strings.TrimSpace(string(name)))
				} else if !errors.Is(err, os.ErrNotExist) {
					hidden++
				}
			}
		}
		if hidden > 0 {
			return paths, fmt.Errorf("%d processes could not be read", hidden)
		}
		return paths, nil
	case "windows":
		out, err := s.run(ctx, "powershell", "-NoProfile", "-NonInteractive", "-Command",
			"Get-Process | ForEach-Object { if ($_.Path) { $_.Path } else { $_.ProcessName } }")
		if err != nil {
			return nil, err
		}
		return lines(out), nil
	default:
		out, err := s.run(ctx, "ps", "-axo", "comm=")
		if err != nil {
			return nil, err
		}
		return lines(out), nil
	}
}

func lines(out []byte) []string {
	var found []string
	for _, line := range strings.Split(string(out), "\n") {
		if line = strings.TrimSpace(line); line != "" {
			found = append(found, line)
		}
	}
	return found
}

func (s processSystem) signer(ctx context.Context, path string) string {
	if !filepath.IsAbs(path) && s.goos != "windows" {
		return ""
	}
	switch s.goos {
	case "darwin":
		out, err := s.run(ctx, "sh", "-c", `codesign -dv --verbose=2 "$1" 2>&1`, "sh", path)
		if err != nil {
			return ""
		}
		for _, line := range lines(out) {
			if who, ok := strings.CutPrefix(line, "Authority="); ok {
				return who
			}
		}
	case "windows":
		quoted := "'" + strings.ReplaceAll(path, "'", "''") + "'"
		out, err := s.run(ctx, "powershell", "-NoProfile", "-NonInteractive", "-Command",
			"$s = Get-AuthenticodeSignature -LiteralPath "+quoted+"; if ($s.Status -eq 'Valid') { $s.SignerCertificate.Subject }")
		if err == nil {
			return strings.TrimSpace(string(out))
		}
	}
	return ""
}

func (s processSystem) containers(ctx context.Context, engine string) ([]RunningAI, error) {
	if _, err := s.lookup(engine); err != nil {
		if errors.Is(err, exec.ErrNotFound) {
			return nil, nil
		}
		return nil, err
	}
	out, err := s.run(ctx, engine, "ps", "--no-trunc", "--format", "{{.Image}}")
	if err != nil {
		return nil, fmt.Errorf("running containers could not be listed: %w", err)
	}
	var found []RunningAI
	seen := map[string]bool{}
	for _, image := range lines(out) {
		repo := imageRepository(image)
		for _, known := range containerImages {
			if repo == known && !seen[image] {
				seen[image] = true
				found = append(found, RunningAI{Name: known, Path: image, Via: "container"})
			}
		}
	}
	return found, nil
}

func imageRepository(image string) string {
	image, _, _ = strings.Cut(image, "@")
	parts := strings.Split(image, "/")
	last := len(parts) - 1
	parts[last], _, _ = strings.Cut(parts[last], ":")
	if len(parts) > 1 && (strings.ContainsAny(parts[0], ".:") || parts[0] == "localhost") {
		parts = parts[1:]
	}
	return strings.ToLower(strings.Join(parts, "/"))
}

func AppendProcesses(report *DiscoveryReport, found []RunningAI, unread []string, observedAt string) {
	scope := CollectionScope{SourceScope: ProcessScope, ProviderNamespace: "running_processes", PathClass: "user_global", CollectionStatus: WireCollectionComplete}
	if len(unread) > 0 {
		scope.CollectionStatus, scope.ErrorClass = WireCollectionPartial, "source_unreadable"
	}
	report.Scopes = append(report.Scopes, scope)
	for _, f := range found {
		provider := f.ClientID
		if provider == "" {
			provider = ContainerProvider
			if f.Via == "process" {
				provider = "local_process"
			}
		}
		entry, _ := json.Marshal([]string{f.Via, f.Path})
		report.ResourceAssertions = append(report.ResourceAssertions, ResourceAssertion{
			SourceScope:             ProcessScope,
			SourceAssertionID:       ProcessScope + "|" + string(entry),
			ProviderNamespace:       provider,
			ResourceKind:            ResourceKindLogicalAgent,
			ServerName:              f.Name,
			Transport:               TransportUnknown,
			CredentialClass:         WireCredentialUnknown,
			ControlState:            WireControlDiscoveredUnmediated,
			ObservedAt:              observedAt,
			ObservedProcessIdentity: f.Path,
			ObservedVia:             f.Via,
			ProcessSigner:           f.Signer,
		})
	}
	sort.Slice(report.Scopes, func(i, j int) bool { return report.Scopes[i].SourceScope < report.Scopes[j].SourceScope })
	sort.Slice(report.ResourceAssertions, func(i, j int) bool {
		return report.ResourceAssertions[i].SourceAssertionID < report.ResourceAssertions[j].SourceAssertionID
	})
}
