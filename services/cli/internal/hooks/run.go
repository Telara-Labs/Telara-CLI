package hooks

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"strings"
	"time"
)

const CheckTimeout = 10 * time.Second

var ErrNotSignedIn = errors.New("not signed in, run telara login")

type Endpoint struct {
	URL    string
	Bearer string
}

func EvaluateURL(mcpURL string) (string, error) {
	u, err := url.Parse(strings.TrimSpace(mcpURL))
	if err != nil || u.Host == "" || (u.Scheme != "https" && u.Scheme != "http") {
		return "", fmt.Errorf("the Telara MCP address %q is not a URL", mcpURL)
	}
	path := strings.TrimSuffix(strings.TrimRight(u.Path, "/"), "/sse")
	if trimmed, found := strings.CutSuffix(path, "/v1/mcp"); found {
		path = trimmed
	} else {
		path = strings.TrimSuffix(path, "/mcp")
	}
	u.Path, u.RawPath, u.RawQuery, u.Fragment = path+"/v1/policy/evaluate", "", "", ""
	return u.String(), nil
}

type Call struct {
	Client        string         `json:"client"`
	ClientVersion string         `json:"client_version"`
	Tool          string         `json:"client_tool"`
	Input         map[string]any `json:"tool_input"`
	MCPServerURL  string         `json:"mcp_server_url"`
	SessionID     string         `json:"session_id"`
	ToolUseID     string         `json:"tool_use_id"`
	CWD           string         `json:"cwd"`
}

type Verdict struct {
	Decision    string `json:"decision"`
	Reason      string `json:"reason"`
	ApprovalURL string `json:"approval_url"`
}

type hookPayload struct {
	SessionID string         `json:"session_id"`
	CWD       string         `json:"cwd"`
	ToolName  string         `json:"tool_name"`
	ToolInput map[string]any `json:"tool_input"`
	ToolUseID string         `json:"tool_use_id"`
}

type Runner struct {
	Client    string
	FailOpen  bool
	Endpoint  func(cwd string) (Endpoint, error)
	ServerURL func(cwd, toolName string, endpoint Endpoint) (string, error)
	HTTP      *http.Client
}

func (r Runner) Run(ctx context.Context, stdin io.Reader, stdout, stderr io.Writer) error {
	switch r.Client {
	case CursorClient:
		return r.runCursor(ctx, stdin, stdout, stderr)
	case CodexClient:
		return r.runCodex(ctx, stdin, stdout, stderr)
	}
	reason, err := r.check(ctx, stdin)
	if err != nil {
		if r.FailOpen {
			fmt.Fprintf(stderr, "Telara could not check this action, allowing it: %v\n", err)
			return nil
		}
		reason = fmt.Sprintf("Telara could not check this action: %v", err)
	}
	if reason == "" {
		return nil
	}
	return json.NewEncoder(stdout).Encode(map[string]any{"hookSpecificOutput": map[string]any{
		"hookEventName":            "PreToolUse",
		"permissionDecision":       "deny",
		"permissionDecisionReason": reason,
	}})
}

func (r Runner) check(ctx context.Context, stdin io.Reader) (string, error) {
	raw, err := io.ReadAll(stdin)
	if err != nil {
		return "", fmt.Errorf("read the hook input: %w", err)
	}
	var payload hookPayload
	if err := json.Unmarshal(raw, &payload); err != nil || payload.ToolName == "" {
		return "", errors.New("the hook input names no tool")
	}
	return r.decide(ctx, payload, "")
}

func (r Runner) decide(ctx context.Context, payload hookPayload, statedURL string) (string, error) {
	endpoint, err := r.Endpoint(payload.CWD)
	if err != nil {
		return "", err
	}
	serverURL := statedURL
	if serverURL == "" && r.ServerURL != nil {
		if serverURL, err = r.ServerURL(payload.CWD, payload.ToolName, endpoint); err != nil {
			return "", err
		}
	}
	v, err := Evaluate(ctx, r.HTTP, endpoint, Call{
		Client: r.Client, Tool: payload.ToolName, Input: payload.ToolInput, MCPServerURL: serverURL,
		SessionID: payload.SessionID, ToolUseID: payload.ToolUseID, CWD: payload.CWD,
	})
	if err != nil {
		return "", err
	}
	switch v.Decision {
	case "allow":
		return "", nil
	case "approval_required":
		if v.ApprovalURL != "" {
			return fmt.Sprintf("Telara: %s. Approve at %s, then retry.", v.Reason, v.ApprovalURL), nil
		}
		return fmt.Sprintf("Telara: %s. Ask a reviewer to approve it, then retry.", v.Reason), nil
	case "deny":
		return "Telara: " + v.Reason + ".", nil
	default:
		return "", fmt.Errorf("unknown decision %q", v.Decision)
	}
}
