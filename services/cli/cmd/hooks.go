package cmd

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"os"
	"os/exec"
	"time"

	"github.com/spf13/cobra"

	"gitlab.com/telara-labs/telara-cli/services/cli/internal/api"
	"gitlab.com/telara-labs/telara-cli/services/cli/internal/auth"
	"gitlab.com/telara-labs/telara-cli/services/cli/internal/hooks"
)

var hookClients = map[string]string{"claude-code": "claude_code", "cursor": hooks.CursorClient, "codex": hooks.CodexClient}

var (
	hooksClient string
	hooksScope  string
	hooksFail   string
)

var hooksCmd = &cobra.Command{
	Use:   "hooks",
	Short: "Check your coding agent's tool calls against your organization's policy",
}

var hooksInstallCmd = &cobra.Command{
	Use:   "install",
	Short: "Check every tool call before the coding agent runs it",
	Long: `Add a PreToolUse hook to the coding client's settings. Before the client runs a
command, edits a file or calls a tool, Telara answers whether your
organization's policy allows it.

By default a call that cannot be checked is refused. --fail open allows it
instead and prints a warning.`,
	Args: cobra.NoArgs,
	RunE: runHooksInstall,
}

var hooksUninstallCmd = &cobra.Command{
	Use:   "uninstall",
	Short: "Remove the tool call check",
	Args:  cobra.NoArgs,
	RunE:  runHooksUninstall,
}

var hooksStatusCmd = &cobra.Command{
	Use:   "status",
	Short: "Show where the tool call check is installed",
	Args:  cobra.NoArgs,
	RunE:  runHooksStatus,
}

var hooksRunCmd = &cobra.Command{
	Use:    "run",
	Short:  "Check one tool call read from stdin (called by the coding client)",
	Hidden: true,
	Args:   cobra.ArbitraryArgs,
	RunE:   runHooksRun,
}

func hookTarget() (client, home, cwd string, err error) {
	client, known := hookClients[hooksClient]
	if !known {
		return "", "", "", fmt.Errorf("unsupported --client %q, use claude-code, cursor or codex", hooksClient)
	}
	if hooksFail != "" && hooksFail != "open" && hooksFail != "closed" {
		return "", "", "", fmt.Errorf("--fail must be open or closed, not %q", hooksFail)
	}
	if home, err = os.UserHomeDir(); err != nil {
		return "", "", "", err
	}
	if cwd, err = os.Getwd(); err != nil {
		return "", "", "", err
	}
	return client, home, cwd, nil
}

func hookEndpoint(config hooks.ClaudeConfig, cwd string) (hooks.Endpoint, error) {
	endpoint, found, err := config.TelaraEndpoint(cwd)
	if err != nil || found {
		return endpoint, err
	}
	key, err := auth.LoadMCPKey(prefs.APIURL)
	if errors.Is(err, auth.ErrNoMCPKey) || errors.Is(err, os.ErrNotExist) {
		return hooks.Endpoint{}, hooks.ErrNotSignedIn
	}
	if err != nil {
		return hooks.Endpoint{}, err
	}
	evaluate, err := hooks.EvaluateURL(streamableDefaultMCPURL())
	if err != nil {
		return hooks.Endpoint{}, err
	}
	return hooks.Endpoint{URL: evaluate, Bearer: key}, nil
}

func hookSettingsPath(client, scope, home, cwd string) (string, error) {
	switch client {
	case hooks.CursorClient:
		return hooks.CursorHooksPath(scope, home, cwd)
	case hooks.CodexClient:
		return hooks.CodexHooksPath(scope, home, cwd, os.Getenv("CODEX_HOME"))
	}
	return hooks.ClaudeSettingsPath(scope, home, cwd)
}

func runHooksInstall(cmd *cobra.Command, _ []string) error {
	client, home, cwd, err := hookTarget()
	if err != nil {
		return err
	}
	failOpen := hooksFail == "open"
	if _, err := hookEndpoint(hooks.ClaudeConfig{Home: home}, cwd); err != nil {
		return err
	}
	if !failOpen && client == "claude_code" {
		ctx, cancel := context.WithTimeout(cmd.Context(), 30*time.Second)
		defer cancel()
		out, err := exec.CommandContext(ctx, "claude", "--version").Output()
		supported := false
		if err == nil {
			supported, err = hooks.SupportsBlockingHooks(string(out))
		}
		if err != nil || !supported {
			return fmt.Errorf("update Claude Code to %s or later, or install with --fail open", hooks.MinimumClaudeVersion)
		}
	}
	path, err := hookSettingsPath(client, hooksScope, home, cwd)
	if err != nil {
		return err
	}
	switch client {
	case hooks.CursorClient:
		err = hooks.InstallCursor(path, failOpen)
	case hooks.CodexClient:
		err = hooks.InstallCodex(path, failOpen)
	default:
		err = hooks.Install(path, failOpen)
	}
	if err != nil {
		return err
	}
	fmt.Fprintf(cmd.OutOrStdout(), "Telara now checks every tool call. Settings: %s\n", path)
	if client == hooks.CodexClient {
		fmt.Fprintln(cmd.OutOrStdout(), hooks.CodexLimits)
	}
	return nil
}

func runHooksUninstall(cmd *cobra.Command, _ []string) error {
	client, home, cwd, err := hookTarget()
	if err != nil {
		return err
	}
	path, err := hookSettingsPath(client, hooksScope, home, cwd)
	if err != nil {
		return err
	}
	var removed bool
	if client == hooks.CursorClient {
		removed, err = hooks.UninstallCursor(path)
	} else {
		removed, err = hooks.Uninstall(path)
	}
	if err != nil {
		return err
	}
	if !removed {
		fmt.Fprintf(cmd.OutOrStdout(), "Nothing to remove in %s\n", path)
		return nil
	}
	fmt.Fprintf(cmd.OutOrStdout(), "Removed the Telara check from %s\n", path)
	return nil
}

func runHooksStatus(cmd *cobra.Command, _ []string) error {
	client, home, cwd, err := hookTarget()
	if err != nil {
		return err
	}
	scopes := []string{"managed", "global", "project"}
	if client == hooks.CodexClient {
		scopes = scopes[1:]
	}
	for _, scope := range scopes {
		path, err := hookSettingsPath(client, scope, home, cwd)
		if err != nil {
			return err
		}
		read := hooks.ReadStatus
		if client == hooks.CursorClient {
			read = hooks.ReadCursorStatus
		}
		status, err := read(path)
		if err != nil {
			return fmt.Errorf("%s: %w", path, err)
		}
		state := "not installed"
		if status.Installed {
			state = "installed, refuses a call it cannot check"
			if status.FailOpen {
				state = "installed, allows a call it cannot check"
			}
			if client == hooks.CodexClient && !hooks.CodexSeen(home) {
				state = "installed, not yet trusted (no check has arrived from Codex)"
			}
		}
		fmt.Fprintf(cmd.OutOrStdout(), "%-8s %s (%s)\n", scope, state, path)
	}
	return nil
}

var hooksBundleOut string

var hooksBundleCmd = &cobra.Command{
	Use:   "bundle",
	Short: "Write the managed hook files an MDM places on each system",
	Args:  cobra.NoArgs,
	RunE: func(cmd *cobra.Command, _ []string) error {
		manifest, err := hooks.Bundle(hooksClient, hooksBundleOut)
		if err != nil {
			return err
		}
		for file, destination := range manifest {
			fmt.Fprintf(cmd.OutOrStdout(), "%s -> %s\n", file, destination)
		}
		return nil
	},
}

func runHooksRun(cmd *cobra.Command, _ []string) error {
	client, home, _, err := hookTarget()
	if err != nil {
		return err
	}
	config := hooks.ClaudeConfig{Home: home}
	serverURL := config.ServerURL
	if client != "claude_code" {
		serverURL = nil
	}
	if client == hooks.CodexClient {
		if err := hooks.MarkCodexSeen(home); err != nil {
			fmt.Fprintf(cmd.ErrOrStderr(), "Telara: %v\n", err)
		}
	}
	runner := hooks.Runner{
		Client:    client,
		FailOpen:  hooksFail == "open",
		Endpoint:  func(cwd string) (hooks.Endpoint, error) { return hookEndpoint(config, cwd) },
		ServerURL: serverURL,
		HTTP:      &http.Client{Transport: api.NewTransport()},
	}
	return runner.Run(cmd.Context(), cmd.InOrStdin(), cmd.OutOrStdout(), cmd.ErrOrStderr())
}

func init() {
	for _, c := range []*cobra.Command{hooksInstallCmd, hooksUninstallCmd, hooksStatusCmd, hooksRunCmd} {
		c.Flags().StringVar(&hooksClient, "client", "claude-code", "Coding client to check")
		c.Flags().StringVar(&hooksFail, "fail", "", "open: allow a call that cannot be checked")
		hooksCmd.AddCommand(c)
	}
	for _, c := range []*cobra.Command{hooksInstallCmd, hooksUninstallCmd} {
		c.Flags().StringVar(&hooksScope, "scope", "global", "Settings file to change: global, project or managed")
	}
	hooksBundleCmd.Flags().StringVar(&hooksClient, "client", "claude-code", "Coding client to bundle")
	hooksBundleCmd.Flags().StringVar(&hooksBundleOut, "out", "", "Directory to write the files into")
	_ = hooksBundleCmd.MarkFlagRequired("out")
	hooksCmd.AddCommand(hooksBundleCmd)
	rootCmd.AddCommand(hooksCmd)
}
