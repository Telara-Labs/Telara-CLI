package cmd

import (
	"context"
	"errors"
	"fmt"
	"io"
	"net/http"
	"os"
	"os/exec"

	"github.com/spf13/cobra"

	"gitlab.com/telara-labs/telara-cli/services/cli/internal/api"
	"gitlab.com/telara-labs/telara-cli/services/cli/internal/config"
	"gitlab.com/telara-labs/telara-cli/services/cli/internal/discovery"
	"gitlab.com/telara-labs/telara-cli/services/cli/internal/hooks"
	"gitlab.com/telara-labs/telara-cli/services/cli/internal/mcpguard"
)

var mcpGuardName string

var mcpGuardCmd = &cobra.Command{
	Use:   "guard --name <server> -- <command> [args]",
	Short: "Run a local MCP server under your organization's policy",
	Long: `Start a local stdio MCP server and check every tool call it receives before the
server sees it. A call that is denied, needs approval or cannot be checked is
answered with an error and is not run. Everything else passes unchanged.`,
	Args: cobra.MinimumNArgs(1),
	RunE: runMCPGuard,
}

func runMCPGuard(cmd *cobra.Command, args []string) error {
	home, err := os.UserHomeDir()
	if err != nil {
		return err
	}
	cwd, err := os.Getwd()
	if err != nil {
		return err
	}
	config := hooks.ClaudeConfig{Home: home}
	httpClient := &http.Client{Transport: api.NewTransport()}
	guard := mcpguard.Guard{
		Server: mcpGuardName,
		Evaluate: func(ctx context.Context, tool string, input map[string]any) (hooks.Verdict, error) {
			endpoint, err := hookEndpoint(config, cwd)
			if err != nil {
				fmt.Fprintf(cmd.ErrOrStderr(), "telara mcp guard: %v\n", err)
				return hooks.Verdict{}, err
			}
			return hooks.Evaluate(ctx, httpClient, endpoint, hooks.Call{
				Client: mcpguard.ClientName, Tool: tool, Input: input, CWD: cwd,
			})
		},
	}
	child := exec.CommandContext(cmd.Context(), args[0], args[1:]...)
	child.Stderr = cmd.ErrOrStderr()
	serverIn, err := child.StdinPipe()
	if err != nil {
		return err
	}
	serverOut, err := child.StdoutPipe()
	if err != nil {
		return err
	}
	if err := child.Start(); err != nil {
		return fmt.Errorf("start the MCP server: %w", err)
	}
	relayErr := guard.Run(cmd.Context(), cmd.InOrStdin(), cmd.OutOrStdout(), serverIn, serverOut)
	return errors.Join(relayErr, child.Wait())
}

func guardLocalServers(out io.Writer) error {
	home, cwd, exe, err := guardTargets()
	if err != nil {
		return err
	}
	states, err := mcpguard.Wrap(home, cwd, exe)
	printGuardStates(out, states)
	return err
}

func restoreLocalServers(out io.Writer) error {
	home, cwd, _, err := guardTargets()
	if err != nil {
		return err
	}
	states, err := mcpguard.Restore(home, cwd)
	for _, s := range states {
		fmt.Fprintf(out, "Restored %s\n", s.Path)
	}
	if len(states) == 0 && err == nil {
		fmt.Fprintln(out, "No guarded configuration to restore.")
	}
	return err
}

func guardTargets() (home, cwd, exe string, err error) {
	if home, err = os.UserHomeDir(); err != nil {
		return
	}
	if cwd, err = os.Getwd(); err != nil {
		return
	}
	exe, err = os.Executable()
	return
}

func localServerStates() ([]mcpguard.ServerState, error) {
	home, cwd, _, err := guardTargets()
	if err != nil {
		return nil, err
	}
	return mcpguard.Status(home, cwd)
}

func guardReportStates(states []mcpguard.ServerState) []discovery.GuardState {
	out := make([]discovery.GuardState, 0, len(states))
	for _, s := range states {
		out = append(out, discovery.GuardState{Path: s.Path, Server: s.Server, Guarded: s.Guarded, Reason: s.Reason})
	}
	return out
}

func printGuardStates(out io.Writer, states []mcpguard.ServerState) {
	telara := discovery.NormalizeEndpointHost(config.ScanSubmitEndpoint())
	for _, s := range states {
		if s.Remote && discovery.NormalizeEndpointHost(s.Address) == telara {
			continue
		}
		name := s.Server
		if name == "" {
			name = "(all servers)"
		}
		kind := "Local"
		if s.Remote {
			kind = "Remote"
		}
		switch {
		case s.Guarded:
			fmt.Fprintf(out, "%s server %s: guarded (%s)\n", kind, name, s.Path)
		default:
			reason := s.Reason
			if reason != "" {
				reason = ": " + reason
			}
			fmt.Fprintf(out, "%s server %s: not guarded%s (%s)\n", kind, name, reason, s.Path)
		}
	}
}

func init() {
	mcpGuardCmd.Flags().StringVar(&mcpGuardName, "name", "", "Server name your policy knows")
	_ = mcpGuardCmd.MarkFlagRequired("name")
	mcpCmd.AddCommand(mcpGuardCmd)
}
