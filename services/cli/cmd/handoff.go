package cmd

import (
	"context"
	"crypto/rand"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/url"
	"os"
	"os/exec"
	"os/signal"
	"path/filepath"
	"regexp"
	"strings"
	"syscall"
	"time"

	"github.com/spf13/cobra"
	"gitlab.com/telara-labs/telara-cli/services/cli/internal/api"
	"gitlab.com/telara-labs/telara-cli/services/cli/internal/auth"
	"gitlab.com/telara-labs/telara-cli/services/cli/internal/dpop"
	"gitlab.com/telara-labs/telara-cli/services/cli/internal/handoffrunner"
)

var (
	handoffRunnerDir      string
	handoffRunnerCodexBin string
	handoffRunnerMCPURL   string
	handoffRunnerOnce     bool
	handoffRunnerInterval time.Duration
	handoffRunnerBeat     time.Duration
)

var handoffCmd = &cobra.Command{
	Use:   "handoff",
	Short: "Work handed to you through Telara",
}

var handoffRunnerCmd = &cobra.Command{
	Use:   "runner",
	Short: "Run work you accepted for your own Codex, on this machine",
	Long: `The runner starts your own Codex for handoffs you accepted for it, on this
machine, under your own Telara login and your own Codex login. Each run gets a
fresh thread whose only tools are that work's grant: Codex's own shell, file,
image, web and browser tools are off, and the runner proves it before any input
and checks every model request. On macOS the Codex process is also confined to
the runner's home and the run's empty directory, with no network but the run's
own loopback proxies. It stops when Telara says stop or the grant ends.

Set up once:
  telara handoff runner setup
  telara handoff runner login     sign in to Codex inside the runner's own home
  telara handoff runner check     show what Codex can reach, and prove it is contained

Then:
  telara handoff runner run`,
}

func handoffRunner() (*handoffrunner.Runner, error) {
	dir := handoffRunnerDir
	if dir == "" {
		home, err := os.UserHomeDir()
		if err != nil {
			return nil, err
		}
		dir = filepath.Join(home, ".telara", "handoff-runner")
	}
	mcpURL := handoffRunnerMCPURL
	if mcpURL == "" {
		mcpURL = streamableDefaultMCPURL()
	}
	return &handoffrunner.Runner{CodexBin: handoffRunnerCodexBin, Dir: dir, MCPURL: mcpURL, Heartbeat: handoffRunnerBeat, Log: os.Stderr}, nil
}

var handoffRunnerSetupCmd = &cobra.Command{
	Use:   "setup",
	Short: "Create the runner's private directories and its own key",
	RunE: func(cmd *cobra.Command, args []string) error {
		r, err := handoffRunner()
		if err != nil {
			return err
		}
		if err := r.PrepareHome(); err != nil {
			return err
		}
		key, err := r.LoadKey()
		if err != nil {
			return err
		}
		fmt.Fprintf(os.Stdout, "Runner directory: %s\nRunner key: %s (thumbprint %s)\nNext, sign in to Codex inside it: telara handoff runner login\n", r.Dir, r.KeyPath(), key.Thumbprint())
		return nil
	},
}

var handoffRunnerLoginCmd = &cobra.Command{
	Use:   "login [program] [arguments]",
	Args:  cobra.ArbitraryArgs,
	Short: "Sign in to Codex inside the runner's own isolated home",
	Long: `Runs "codex login" with the runner's own Codex home, or "<program> login" for an
enrolled program with that program's own isolated home, so the runner uses your
account without your everyday configuration. For a program that signs in with
another command, add it after the name, for example "login claude auth login".
Your sign-in stays on this machine; Telara never receives it.`,
	RunE: func(cmd *cobra.Command, args []string) error {
		r, err := handoffRunner()
		if err != nil {
			return err
		}
		if err := r.PrepareHome(); err != nil {
			return err
		}
		var login *exec.Cmd
		if len(args) > 0 {
			if login, err = r.AgentLogin(args[0], args[1:]...); err != nil {
				return err
			}
		} else {
			login = exec.Command(handoffRunnerCodexBin, "login")
			login.Env = append(os.Environ(), "CODEX_HOME="+r.CodexHome())
		}
		login.Stdin, login.Stdout, login.Stderr = os.Stdin, os.Stdout, os.Stderr
		return login.Run()
	},
}

var handoffRunnerCheckCmd = &cobra.Command{
	Use:   "check",
	Short: "Show what the runner's Codex can reach, and prove it is contained",
	Long: `Starts Codex exactly as a run would, with a local stand-in for a grant session,
and reports the process confinement in force, the tools Codex offers the model,
and the outcome of native reads and writes outside the run's directory (reading
/etc/passwd, listing /Users and your home, writing a temporary file, running a
command). It needs no Telara login and sends nothing to a model. It fails unless
the tools are the grant session's alone, the stand-in's one tool is offered to the
model directly, and every native attempt is refused.`,
	RunE: func(cmd *cobra.Command, args []string) error {
		r, err := handoffRunner()
		if err != nil {
			return err
		}
		if err := r.PrepareHome(); err != nil {
			return err
		}
		return r.Check(os.Stdout)
	},
}

var handoffRunnerEnrollCmd = &cobra.Command{
	Use:   "enroll <program> <absolute path>",
	Short: "Allow the runner to start an agent program installed on this device",
	Args:  cobra.ExactArgs(2),
	RunE: func(cmd *cobra.Command, args []string) error {
		r, err := handoffRunner()
		if err != nil {
			return err
		}
		if err := r.Enroll(args[0], args[1]); err != nil {
			return err
		}
		fmt.Fprintf(os.Stdout, "Enrolled %s: %s\n", args[0], args[1])
		return nil
	},
}

func handoffDevice() (*api.Client, *dpop.Key, error) {
	client, err := receiverClient(false)
	if err != nil {
		return nil, nil, err
	}
	key, ok := client.Prover.(*dpop.Key)
	if !ok {
		return nil, nil, errors.New("the device has no receiver key")
	}
	client.HTTPClient.Timeout = 60 * time.Second
	return client, key, nil
}

func reportRepositories(ctx context.Context, r *handoffrunner.Runner) {
	device, deviceKey, err := handoffDevice()
	if err == nil {
		r.Device, r.DeviceKey = device, deviceKey
		err = r.ReportWorkspaces(ctx)
	}
	if err != nil {
		fmt.Fprintf(os.Stderr, "Recorded on this device. Telara was not told yet, and the running runner sends it: %v\n", err)
	}
}

var handoffRunnerRepositoryCmd = &cobra.Command{
	Use:   "repository",
	Short: "Repositories on this device that handoffs may read",
}

var handoffRunnerRepositoryAddCmd = &cobra.Command{
	Use:   "add <path>",
	Short: "Enroll a repository and record your consent that the agent reads its files",
	Long: `Enrolls a git working tree on this device. For a handoff placed here the runner
copies the tracked and untracked files that git does not ignore, without secret
files, and the agent reads that copy through Telara under your own vendor login.
Proposed changes come back as a patch for you to review. Telara receives the
remote URL, the head commit and whether there are uncommitted changes, never file
names or content.`,
	Args: cobra.ExactArgs(1),
	RunE: func(cmd *cobra.Command, args []string) error {
		r, err := handoffRunner()
		if err != nil {
			return err
		}
		added, err := r.AddRepository(cmd.Context(), args[0])
		if err != nil {
			return err
		}
		fmt.Fprintf(os.Stdout, "Enrolled %s (%s). An agent doing your handed-off work can read its files under your own vendor login.\n", added.Path, added.RemoteURL)
		reportRepositories(cmd.Context(), r)
		return nil
	},
}

var handoffRunnerRepositoryRemoveCmd = &cobra.Command{
	Use:   "remove <path>",
	Short: "Withdraw a repository",
	Args:  cobra.ExactArgs(1),
	RunE: func(cmd *cobra.Command, args []string) error {
		r, err := handoffRunner()
		if err != nil {
			return err
		}
		if err := r.RemoveRepository(args[0]); err != nil {
			return err
		}
		fmt.Fprintf(os.Stdout, "Withdrew %s.\n", args[0])
		reportRepositories(cmd.Context(), r)
		return nil
	},
}

var handoffRunnerRepositoryListCmd = &cobra.Command{
	Use:   "list",
	Short: "Enrolled repositories",
	Args:  cobra.NoArgs,
	RunE: func(cmd *cobra.Command, args []string) error {
		r, err := handoffRunner()
		if err != nil {
			return err
		}
		repositories, err := r.Repositories()
		if err != nil {
			return err
		}
		if len(repositories) == 0 {
			fmt.Fprintln(os.Stdout, "No repositories enrolled. Add one with: telara handoff runner repository add <path>")
		}
		for _, repository := range repositories {
			fmt.Fprintf(os.Stdout, "%s\t%s\tconsented %s\n", repository.Path, repository.RemoteURL, repository.ConsentAt.Format(time.RFC3339))
		}
		return nil
	},
}

var handoffRunnerRunCmd = &cobra.Command{
	Use:   "run",
	Short: "Start your own Codex for the handoffs you accepted for it",
	RunE: func(cmd *cobra.Command, args []string) error {
		token, err := auth.LoadToken(prefs.APIURL)
		if err != nil {
			return fmt.Errorf("not logged in — run: telara login")
		}
		r, err := handoffRunner()
		if err != nil {
			return err
		}
		if err := r.PrepareHome(); err != nil {
			return err
		}
		key, err := r.LoadKey()
		if err != nil {
			return err
		}
		client := api.NewClient(prefs.APIURL, token)
		client.HTTPClient.Timeout = 60 * time.Second
		// Claim, input and report prove the runner's key; the run's session is bound
		// to it, and the runner's MCP proxy proves it on every call.
		client.Prover = key
		r.Control = client
		r.Key = key
		if device, deviceKey, deviceErr := handoffDevice(); deviceErr != nil {
			fmt.Fprintf(os.Stderr, "handoff runner: repository work is not available: %v\n", deviceErr)
		} else {
			r.Device, r.DeviceKey = device, deviceKey
		}
		ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
		defer stop()
		if handoffRunnerOnce {
			return r.Once(ctx)
		}
		return r.Loop(ctx, handoffRunnerInterval)
	},
}

func init() {
	for _, c := range []*cobra.Command{handoffRunnerSetupCmd, handoffRunnerLoginCmd, handoffRunnerCheckCmd, handoffRunnerEnrollCmd, handoffRunnerRunCmd} {
		c.Flags().StringVar(&handoffRunnerDir, "dir", "", "the runner's own directory (default ~/.telara/handoff-runner)")
		c.Flags().StringVar(&handoffRunnerCodexBin, "codex-bin", "codex", "the codex program")
	}
	handoffRunnerRunCmd.Flags().StringVar(&handoffRunnerMCPURL, "mcp-url", "", "Telara MCP endpoint the grant session attaches to (default from the API URL)")
	handoffRunnerRunCmd.Flags().BoolVar(&handoffRunnerOnce, "once", false, "serve the waiting runs and exit")
	handoffRunnerRunCmd.Flags().DurationVar(&handoffRunnerInterval, "interval", 15*time.Second, "how often to list runs when the wait is unavailable or has failed (Telara normally wakes the runner, with a 5 minute fallback)")
	handoffRunnerRunCmd.Flags().DurationVar(&handoffRunnerBeat, "heartbeat", 30*time.Second, "how often a running run is reported to keep its session and grant fresh (at most 30s, so Telara does not end the run as abandoned); a stop arrives on the held wait, within about 15s plus one heartbeat")
	for _, c := range []*cobra.Command{handoffRunnerRepositoryAddCmd, handoffRunnerRepositoryRemoveCmd, handoffRunnerRepositoryListCmd} {
		c.Flags().StringVar(&handoffRunnerDir, "dir", "", "the runner's own directory (default ~/.telara/handoff-runner)")
		handoffRunnerRepositoryCmd.AddCommand(c)
	}
	handoffRunnerCmd.AddCommand(handoffRunnerRepositoryCmd)
	handoffRunnerCmd.AddCommand(handoffRunnerSetupCmd, handoffRunnerLoginCmd, handoffRunnerCheckCmd, handoffRunnerEnrollCmd, handoffRunnerRunCmd)
	handoffCmd.AddCommand(handoffRunnerCmd)
	handoffRequestCmd.Flags().StringVar(&handoffRequestFlags.brief, "brief", "", "JSON file in the telara_handoff_request input schema, or - for standard input")
	handoffRequestCmd.Flags().StringVar(&handoffRequestFlags.requestID, "request-id", "", "UUID that identifies this request")
	handoffRequestCmd.Flags().StringVar(&handoffRequestFlags.person, "to-person", "", "User ID of the person being asked")
	handoffRequestCmd.Flags().StringVar(&handoffRequestFlags.team, "to-team", "", "Team ID being asked")
	handoffRequestCmd.Flags().StringVar(&handoffRequestFlags.task, "task", "", "UUID of the tracked task")
	handoffRequestCmd.Flags().BoolVar(&handoffRequestFlags.json, "json", false, "Print the raw result")
	handoffRequestCmd.Flags().BoolVar(&handoffRequestFlags.orchestrate, "orchestrate", false, "Draft a work plan from {text, references, named_people, targets}; a target is read only unless its access is write; nothing is contacted until you confirm it")
	handoffCmd.AddCommand(handoffRequestCmd)
	rootCmd.AddCommand(handoffCmd)
}

const (
	handoffBriefMaxBytes  = 64 << 10
	handoffExitRefused    = 2
	handoffRequestTimeout = 2 * time.Minute
)

type handoffRequestOptions struct {
	brief, requestID, person, team, task string
	json, orchestrate                    bool
}

var (
	handoffRequestFlags handoffRequestOptions
	handoffExit         = os.Exit
)

var handoffRequestCmd = &cobra.Command{
	Use:   "request",
	Short: "Ask a person or team, or let organization rules choose",
	Args:  cobra.NoArgs,
	RunE: func(cmd *cobra.Command, args []string) error {
		if handoffRequestFlags.orchestrate {
			return runHandoffOrchestrate(cmd)
		}
		arguments, requestID, err := handoffRequestArguments(handoffRequestFlags, cmd.InOrStdin())
		if err != nil {
			return err
		}
		key, err := auth.LoadMCPKey(prefs.APIURL)
		if err != nil {
			return errors.New("not signed in to Telara on this machine (run: telara login, then telara install)")
		}
		ctx := cmd.Context()
		if ctx == nil {
			ctx = context.Background()
		}
		ctx, cancel := context.WithTimeout(ctx, handoffRequestTimeout)
		defer cancel()
		if handoffRequestFlags.requestID == "" {
			fmt.Fprintln(cmd.ErrOrStderr(), "Request ID "+requestID)
		}
		caller := &mcpCaller{endpoint: streamableDefaultMCPURL(), key: key, http: publishHTTPClient()}
		code, err := sendHandoffRequest(ctx, caller, arguments, handoffRequestFlags.json, cmd.OutOrStdout())
		if err != nil {
			return &verbatimError{fmt.Errorf("%w. Retry with --request-id %s", err, requestID)}
		}
		if code != 0 {
			handoffExit(code)
		}
		return nil
	},
}

var handoffRequestIDPattern = regexp.MustCompile(`^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$`)

func newHandoffRequestID() (string, error) {
	var id [16]byte
	if _, err := rand.Read(id[:]); err != nil {
		return "", fmt.Errorf("create a request ID: %w", err)
	}
	id[6] = id[6]&0x0f | 0x40
	id[8] = id[8]&0x3f | 0x80
	return fmt.Sprintf("%x-%x-%x-%x-%x", id[:4], id[4:6], id[6:8], id[8:10], id[10:]), nil
}

func handoffRequestIdentity(requestID string) (string, error) {
	if requestID == "" {
		return newHandoffRequestID()
	}
	if !handoffRequestIDPattern.MatchString(requestID) || requestID == "00000000-0000-0000-0000-000000000000" {
		return "", errors.New("--request-id must be a UUID")
	}
	return requestID, nil
}

func readHandoffBrief(path string, stdin io.Reader) ([]byte, error) {
	source := stdin
	switch path {
	case "":
		return nil, errors.New("--brief is required")
	case "-":
	default:
		file, err := os.Open(path)
		if err != nil {
			return nil, fmt.Errorf("read the brief file: %w", err)
		}
		defer file.Close()
		source = file
	}
	raw, err := io.ReadAll(io.LimitReader(source, handoffBriefMaxBytes+1))
	if err != nil {
		return nil, fmt.Errorf("read the brief: %w", err)
	}
	if len(raw) > handoffBriefMaxBytes {
		return nil, fmt.Errorf("the brief is over the %d byte limit", handoffBriefMaxBytes)
	}
	if strings.TrimSpace(string(raw)) == "" {
		return nil, errors.New("the brief is empty")
	}
	return raw, nil
}

func handoffRequestArguments(options handoffRequestOptions, stdin io.Reader) (map[string]any, string, error) {
	requestID, err := handoffRequestIdentity(options.requestID)
	if err != nil {
		return nil, "", err
	}
	if options.person != "" && options.team != "" {
		return nil, "", errors.New("give --to-person or --to-team, not both")
	}
	raw, err := readHandoffBrief(options.brief, stdin)
	if err != nil {
		return nil, "", err
	}
	var arguments map[string]any
	if err := json.Unmarshal(raw, &arguments); err != nil || arguments == nil {
		return nil, "", errors.New("the brief must be one JSON object")
	}
	arguments["request_id"] = requestID
	arguments["source"] = "cli"
	if options.task != "" {
		arguments["task_id"] = options.task
	}
	if options.person != "" {
		arguments["target_person_id"] = options.person
		delete(arguments, "target_team_id")
	}
	if options.team != "" {
		arguments["target_team_id"] = options.team
		delete(arguments, "target_person_id")
	}
	person, _ := arguments["target_person_id"].(string)
	team, _ := arguments["target_team_id"].(string)
	if person != "" || team != "" {
		delete(arguments, "route")
	} else if arguments["route"] == nil {
		arguments["route"] = map[string]any{}
	}
	return arguments, requestID, nil
}

func sendHandoffRequest(ctx context.Context, caller *mcpCaller, arguments map[string]any, rawJSON bool, out io.Writer) (int, error) {
	if err := caller.initialize(ctx); err != nil {
		return 0, err
	}
	raw, err := caller.rpc(ctx, "tools/call", map[string]any{"name": "telara_handoff_request", "arguments": arguments})
	if err != nil {
		return 0, err
	}
	var result struct {
		IsError bool `json:"isError"`
		Content []struct {
			Text string `json:"text"`
		} `json:"content"`
		Structured struct {
			Status     string `json:"status"`
			Reason     string `json:"reason_code"`
			Root       string `json:"root_task_id"`
			Decision   string `json:"decision_id"`
			Assignment string `json:"assignment_id"`
			WorkRoot   string `json:"root_work_id"`
			Work       string `json:"work_id"`
			ErrorCode  string `json:"error_code"`
			Candidates []struct {
				Person   string `json:"person_id"`
				Name     string `json:"destination_name"`
				Eligible bool   `json:"eligible"`
				Why      string `json:"ineligible_reason"`
			} `json:"candidates"`
		} `json:"structuredContent"`
	}
	if err := json.Unmarshal(raw, &result); err != nil {
		return 0, fmt.Errorf("read the result: %w", err)
	}
	structured := result.Structured
	code := 0
	switch {
	case result.IsError, structured.Status == "refused", structured.Status == "needs_choice":
		code = handoffExitRefused
	case structured.Status != "routed_offer" && structured.Status != "awaiting_review":
		return 0, errors.New("the gateway returned no handoff result")
	}
	if rawJSON {
		fmt.Fprintln(out, string(raw))
		return code, nil
	}
	if result.IsError {
		if structured.ErrorCode == "idempotency_conflict" {
			fmt.Fprintln(out, "This request ID was already used with different content.")
		}
		for _, content := range result.Content {
			fmt.Fprintln(out, content.Text)
		}
		return code, nil
	}
	root := structured.Root
	if root == "" {
		root = structured.WorkRoot
	}
	switch structured.Status {
	case "refused":
		fmt.Fprintln(out, "Refused "+structured.Reason)
	default:
		fmt.Fprintln(out, structured.Status)
	}
	for _, line := range [][2]string{{"Root", root}, {"Decision", structured.Decision}, {"Assignment", structured.Assignment}, {"Work", structured.Work}} {
		if line[1] != "" {
			fmt.Fprintln(out, line[0]+" "+line[1])
		}
	}
	for i, candidate := range structured.Candidates {
		state := "eligible"
		if !candidate.Eligible {
			state = "not eligible " + candidate.Why
		}
		fmt.Fprintf(out, "%d. %s %s %s\n", i+1, candidate.Name, candidate.Person, state)
	}
	return code, nil
}

const handoffCommandsPath = "/v1/handoffs/commands"

type handoffPlanReference struct {
	SourceID       string `json:"source_id"`
	SourceRevision string `json:"source_revision"`
	Selector       string `json:"selector,omitempty"`
	CredentialID   string `json:"credential_id,omitempty"`
}

type handoffPlanBrief struct {
	Text        string                 `json:"text"`
	References  []handoffPlanReference `json:"references,omitempty"`
	NamedPeople []string               `json:"named_people,omitempty"`
	Targets     []handoffPlanTarget    `json:"targets,omitempty"`
}

type handoffPlanTarget struct {
	CatalogID    string `json:"catalog_id"`
	AccountID    string `json:"account_id,omitempty"`
	ResourceKind string `json:"resource_kind"`
	ResourceID   string `json:"resource_id"`
	CredentialID string `json:"credential_id,omitempty"`
	Access       string `json:"access"`
}

var handoffTargetAccess = map[string]string{
	"": "HANDOFF_TARGET_ACCESS_READ", "read": "HANDOFF_TARGET_ACCESS_READ", "write": "HANDOFF_TARGET_ACCESS_WRITE",
}

func handoffPlanTargets(targets []handoffPlanTarget) ([]handoffPlanTarget, error) {
	out := make([]handoffPlanTarget, 0, len(targets))
	for i, target := range targets {
		if target.CatalogID == "" || target.ResourceKind == "" || target.ResourceID == "" {
			return nil, fmt.Errorf("target %d needs catalog_id, resource_kind and resource_id", i+1)
		}
		access, known := handoffTargetAccess[target.Access]
		if !known {
			return nil, fmt.Errorf("target %d has access %q, use read or write", i+1, target.Access)
		}
		target.Access = access
		out = append(out, target)
	}
	return out, nil
}

type handoffOrchestrateBody struct {
	RequestID      string                 `json:"request_id"`
	Text           string                 `json:"text"`
	References     []handoffPlanReference `json:"references,omitempty"`
	NamedPersonIDs []string               `json:"named_person_ids,omitempty"`
	RootWorkID     string                 `json:"root_work_id,omitempty"`
	Targets        []handoffPlanTarget    `json:"targets,omitempty"`
}

type handoffCommandBody struct {
	CommandKey  string                 `json:"command_key"`
	Orchestrate handoffOrchestrateBody `json:"orchestrate"`
}

type handoffPlanView struct {
	Root       string `json:"root_work_id"`
	Revision   string `json:"revision"`
	Digest     string `json:"plan_digest"`
	Status     string `json:"status"`
	WaitsFor   string `json:"waits_for"`
	Restricted int    `json:"restricted_part_count"`
	Parts      []struct {
		ID        string `json:"part_id"`
		Objective string `json:"objective"`
		Person    string `json:"receiver_person_id"`
		Team      string `json:"receiver_team_id"`
		Status    string `json:"status"`
		Hold      string `json:"hold_reason"`
	} `json:"parts"`
	Unavailable []string `json:"unavailable"`
	SplitReason string   `json:"split_reason"`
}

func handoffOrchestrateCommand(options handoffRequestOptions, stdin io.Reader) (handoffCommandBody, error) {
	var body handoffCommandBody
	requestID, err := handoffRequestIdentity(options.requestID)
	if err != nil {
		return body, err
	}
	if options.team != "" {
		return body, errors.New("--to-team cannot be used with --orchestrate")
	}
	raw, err := readHandoffBrief(options.brief, stdin)
	if err != nil {
		return body, err
	}
	var brief handoffPlanBrief
	decoder := json.NewDecoder(strings.NewReader(string(raw)))
	decoder.DisallowUnknownFields()
	if err := decoder.Decode(&brief); err != nil {
		return body, fmt.Errorf("the brief must be one JSON object with text, references, named_people and targets: %w", err)
	}
	if _, err := decoder.Token(); err != io.EOF {
		return body, errors.New("the brief must be one JSON object")
	}
	if strings.TrimSpace(brief.Text) == "" {
		return body, errors.New("the brief needs text")
	}
	if options.person != "" {
		brief.NamedPeople = append(brief.NamedPeople, options.person)
	}
	targets, err := handoffPlanTargets(brief.Targets)
	if err != nil {
		return body, err
	}
	body.CommandKey = requestID
	body.Orchestrate = handoffOrchestrateBody{RequestID: requestID, Text: brief.Text, References: brief.References, NamedPersonIDs: brief.NamedPeople, RootWorkID: options.task, Targets: targets}
	return body, nil
}

func runHandoffOrchestrate(cmd *cobra.Command) error {
	body, err := handoffOrchestrateCommand(handoffRequestFlags, cmd.InOrStdin())
	if err != nil {
		return err
	}
	token, err := auth.LoadToken(prefs.APIURL)
	if err != nil {
		return errors.New("not signed in to Telara on this machine (run: telara login)")
	}
	ctx := cmd.Context()
	if ctx == nil {
		ctx = context.Background()
	}
	ctx, cancel := context.WithTimeout(ctx, handoffRequestTimeout)
	defer cancel()
	if handoffRequestFlags.requestID == "" {
		fmt.Fprintln(cmd.ErrOrStderr(), "Request ID "+body.CommandKey)
	}
	code, err := sendHandoffOrchestrate(ctx, api.NewClient(prefs.APIURL, token), body, handoffRequestFlags.json, cmd.OutOrStdout())
	if err != nil {
		return &verbatimError{fmt.Errorf("%w. Retry with --request-id %s", err, body.CommandKey)}
	}
	if code != 0 {
		handoffExit(code)
	}
	return nil
}

func sendHandoffOrchestrate(ctx context.Context, client *api.Client, body handoffCommandBody, rawJSON bool, out io.Writer) (int, error) {
	var raw json.RawMessage
	if err := client.Post(ctx, handoffCommandsPath, body, &raw); err != nil {
		var refused *api.APIError
		if errors.As(err, &refused) && refused.StatusCode >= 400 && refused.StatusCode < 500 && refused.StatusCode != 401 {
			fmt.Fprintln(out, "Refused "+refused.Message)
			return handoffExitRefused, nil
		}
		return 0, err
	}
	var result struct {
		Plan *handoffPlanView `json:"plan"`
	}
	if err := json.Unmarshal(raw, &result); err != nil {
		return 0, fmt.Errorf("read the result: %w", err)
	}
	if result.Plan == nil || result.Plan.Root == "" {
		return 0, errors.New("Telara returned no plan")
	}
	if rawJSON {
		fmt.Fprintln(out, string(raw))
		return 0, nil
	}
	printHandoffPlan(out, *result.Plan, client.BaseURL)
	return 0, nil
}

func handoffEnumText(value, prefix string) string {
	return strings.ReplaceAll(strings.ToLower(strings.TrimPrefix(value, prefix)), "_", " ")
}

func printHandoffPlan(out io.Writer, plan handoffPlanView, apiURL string) {
	fmt.Fprintf(out, "Work %s\nRevision %s\nStatus %s\n", plan.Root, plan.Revision, handoffEnumText(plan.Status, "HANDOFF_PLAN_STATUS_"))
	if plan.WaitsFor != "" {
		fmt.Fprintln(out, "Waits for "+handoffEnumText(plan.WaitsFor, ""))
	}
	for i, part := range plan.Parts {
		receiver := "no receiver"
		switch {
		case part.Person != "":
			receiver = "person " + part.Person
		case part.Team != "":
			receiver = "team " + part.Team
		}
		line := fmt.Sprintf("%d. %s (%s, %s", i+1, part.Objective, receiver, handoffEnumText(part.Status, "HANDOFF_PART_STATUS_"))
		if part.Hold != "" {
			line += ", " + handoffEnumText(part.Hold, "")
		}
		fmt.Fprintln(out, line+")")
	}
	if plan.Restricted > 0 {
		fmt.Fprintf(out, "Parts you cannot see %d\n", plan.Restricted)
	}
	for _, source := range plan.Unavailable {
		fmt.Fprintln(out, "Not read "+source)
	}
	if plan.SplitReason != "" {
		fmt.Fprintln(out, "Kept as one part "+handoffEnumText(plan.SplitReason, ""))
	}
	if host, ok := strings.CutPrefix(strings.TrimRight(apiURL, "/"), "https://api."); ok {
		fmt.Fprintln(out, "Work view https://app."+host+"/approvals?tab=handoffs&root_work_id="+url.QueryEscape(plan.Root))
	} else {
		fmt.Fprintln(out, "Open the work in Telara under Approvals, Handoffs.")
	}
}
