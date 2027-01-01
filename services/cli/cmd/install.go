package cmd

import (
	"bufio"
	"context"
	"fmt"
	"io"
	"os"
	"sort"
	"strings"

	"github.com/spf13/cobra"
	"gitlab.com/telara-labs/telara-cli/services/cli/internal/agent"
	"gitlab.com/telara-labs/telara-cli/services/cli/internal/api"
	"gitlab.com/telara-labs/telara-cli/services/cli/internal/auth"
	"gitlab.com/telara-labs/telara-cli/services/cli/internal/display"
)

var (
	installAll    bool
	installClient string
	installConfig string
	installScope  string
	installYes    bool
	installDryRun bool
)

var installCmd = &cobra.Command{
	Use:   "install",
	Short: "Connect supported AI clients to Telara",
	Long: `Connects Telara to supported AI clients without requiring you to edit MCP files.
The command installs the profile selected by 'telara config global', unless --config
names a profile explicitly. With no selected profile, the first install uses Personal.
It writes only the selected client configuration. Use --dry-run to inspect every target first.`,
	Example: `  telara install
  telara install --client codex
  telara install --client codex --config "Connected Engineering MCP"
  telara install --all --scope managed --yes
  telara install --dry-run`,
	RunE: runInstall,
}

type installResult struct {
	client string
	status string
	detail string
}

func init() {
	installCmd.Flags().BoolVar(&installAll, "all", false, "Configure every detected supported client (the default when --client is omitted)")
	installCmd.Flags().StringVar(&installClient, "client", "", "Configure one client (claude-code, cursor, windsurf, vscode, codex, gemini, amazon-q, opencode, grok)")
	installCmd.Flags().StringVar(&installConfig, "config", "", "MCP configuration profile to install (defaults to the selected global profile)")
	installCmd.Flags().StringVar(&installScope, "scope", "global", "Configuration scope: global or managed")
	installCmd.Flags().BoolVar(&installYes, "yes", false, "Confirm non-interactive installation")
	installCmd.Flags().BoolVar(&installDryRun, "dry-run", false, "Show target files without writing or issuing a key")
	installCmd.Flags().Bool("restore", false, "Take local MCP servers back out of the guard and exit")
	rootCmd.AddCommand(installCmd)
}

func runInstall(command *cobra.Command, _ []string) error {
	if restore, _ := command.Flags().GetBool("restore"); restore {
		return restoreLocalServers(command.OutOrStdout())
	}
	if installAll && installClient != "" {
		return fmt.Errorf("use either --all or --client, not both")
	}
	scope, err := parseInstallScope(installScope)
	if err != nil {
		return err
	}
	writers, err := installWriters(installClient)
	if err != nil {
		return err
	}

	if installDryRun {
		results := dryRunInstall(writers, scope)
		printInstallResults(command.OutOrStdout(), results)
		return nil
	}
	if !installYes {
		if err := confirmInstall(command.InOrStdin(), command.OutOrStdout(), writers, scope); err != nil {
			return err
		}
	}

	token, err := auth.LoadToken(prefs.APIURL)
	if err != nil {
		return fmt.Errorf("not logged in — run: telara login")
	}
	client := api.NewClient(prefs.APIURL, token)
	configRef, err := selectedInstallConfig(installConfig)
	if err != nil {
		return err
	}

	cfg := (*api.MCPConfig)(nil)
	if configRef != "" {
		var resolveErr error
		if cfg, resolveErr = resolveConfig(client, configRef); resolveErr != nil {
			return resolveErr
		}
	}
	// On a wide terminal every client's line pulses while the credential is
	// issued, then shows how its write ended.
	var board *installBoard
	if display.Animate(command.OutOrStdout()) {
		names := make([]string, len(writers))
		for i, w := range writers {
			names[i] = w.Name()
		}
		board = newInstallBoard(command.OutOrStdout(), names, installScopeName(scope))
	}
	var results []installResult
	if cfg == nil {
		// A first-time install has no selected global profile yet. Preserve the
		// least-privilege Personal bootstrap path for that case only.
		results, err = installWritersWithCredential(context.Background(), client, writers, scope, board.done)
	} else {
		results, err = installWritersWithConfig(context.Background(), client, writers, cfg, scope, board.done)
	}
	if recoveryErr := reconcileInstalledSnapshot(context.Background(), client, scope, results); recoveryErr != nil {
		fmt.Fprintf(command.ErrOrStderr(), "Warning: could not update saved client settings: %v\n", recoveryErr)
	}
	if board != nil {
		board.stop(command.ErrOrStderr())
	} else {
		printInstallResults(command.OutOrStdout(), results)
	}
	if err == nil && installScopeName(scope) != "managed" {
		err = guardLocalServers(command.OutOrStdout())
	}
	return err
}

// Explicit installation replaces only the successfully installed client/scope
// entries. Other saved entries, including project settings, remain recoverable.
func reconcileInstalledSnapshot(ctx context.Context, client *api.Client, scope agent.Scope, results []installResult) error {
	installed := make(map[string]bool)
	for _, result := range results {
		if result.status == "CONNECTED" {
			installed[result.client] = true
		}
	}
	if len(installed) == 0 {
		return nil
	}
	identity, err := client.ValidateToken(ctx)
	if err != nil {
		return fmt.Errorf("verify account: %w", err)
	}
	if strings.TrimSpace(identity.UserID) == "" || strings.TrimSpace(identity.TenantID) == "" {
		return fmt.Errorf("account or workspace identity is missing")
	}
	snapshot, err := agent.LoadWorkspaceSnapshot(identity.UserID, identity.TenantID)
	if err != nil || snapshot == nil {
		return err
	}
	if snapshot.UserID != identity.UserID || snapshot.TenantID != identity.TenantID {
		return fmt.Errorf("saved settings belong to a different account or workspace")
	}
	remaining := make([]agent.SnapshotEntry, 0, len(snapshot.Entries))
	for _, entry := range snapshot.Entries {
		if entry.Scope != installScopeName(scope) || !installed[entry.Tool] || entry.ServerName != "telara" {
			remaining = append(remaining, entry)
		}
	}
	if len(remaining) == len(snapshot.Entries) {
		return nil
	}
	if len(remaining) == 0 {
		return agent.DeleteWorkspaceSnapshot(identity.UserID, identity.TenantID)
	}
	return agent.SaveWorkspaceSnapshot(remaining, identity.UserID, identity.TenantID)
}

// selectedInstallConfig chooses an explicit install request ahead of the
// profile selected by `telara config global`. Project state intentionally does
// not participate: install writes a client at global or managed scope.
func selectedInstallConfig(explicit string) (string, error) {
	if strings.TrimSpace(explicit) != "" {
		return strings.TrimSpace(explicit), nil
	}
	state, err := agent.LoadWiredState()
	if err != nil {
		return "", fmt.Errorf("load selected global configuration: %w", err)
	}
	return selectedInstallConfigForState(explicit, state)
}

func selectedInstallConfigForState(explicit string, state *agent.WiredState) (string, error) {
	if explicit = strings.TrimSpace(explicit); explicit != "" {
		return explicit, nil
	}
	if state == nil {
		return "", nil
	}
	if state.Global == nil {
		return "", nil
	}
	return strings.TrimSpace(state.Global.ConfigID), nil
}

func confirmInstall(in io.Reader, out io.Writer, writers []agent.AgentWriter, scope agent.Scope) error {
	clients := make([]string, 0, len(writers))
	for _, writer := range writers {
		clients = append(clients, writer.Name())
	}
	fmt.Fprintf(out, "Connect Telara to %s at %s scope? [y/N] ", strings.Join(clients, ", "), installScopeName(scope))
	answer, err := bufio.NewReader(in).ReadString('\n')
	if err != nil && len(answer) == 0 {
		return fmt.Errorf("installation needs confirmation; re-run with --yes for non-interactive use")
	}
	answer = strings.ToLower(strings.TrimSpace(answer))
	if answer != "y" && answer != "yes" {
		return fmt.Errorf("installation cancelled")
	}
	return nil
}

func installScopeName(scope agent.Scope) string {
	if scope == agent.ScopeManaged {
		return "managed"
	}
	return "global"
}

func parseInstallScope(value string) (agent.Scope, error) {
	switch strings.ToLower(strings.TrimSpace(value)) {
	case "global":
		return agent.ScopeGlobal, nil
	case "managed":
		return agent.ScopeManaged, nil
	default:
		return 0, fmt.Errorf("unsupported install scope %q: use global or managed", value)
	}
}

func installWriters(name string) ([]agent.AgentWriter, error) {
	if name != "" {
		writer := agent.WriterByName(name)
		if writer == nil {
			return nil, fmt.Errorf("unknown client %q", name)
		}
		return []agent.AgentWriter{writer}, nil
	}
	writers := agent.DetectedWriters()
	if len(writers) == 0 {
		return nil, fmt.Errorf("no supported AI client was detected; use --client to select one explicitly")
	}
	return writers, nil
}

func dryRunInstall(writers []agent.AgentWriter, scope agent.Scope) []installResult {
	results := make([]installResult, 0, len(writers))
	for _, writer := range writers {
		path, err := writer.ConfigPath(scope)
		if err != nil {
			results = append(results, installResult{client: writer.Name(), status: "UNSUPPORTED", detail: err.Error()})
			continue
		}
		results = append(results, installResult{client: writer.Name(), status: "DRY RUN", detail: path})
	}
	return results
}

func installWritersWithCredential(ctx context.Context, client *api.Client, writers []agent.AgentWriter, scope agent.Scope, onResult ...func(int, installResult)) ([]installResult, error) {
	if len(writers) == 0 {
		return nil, fmt.Errorf("no clients selected")
	}
	binding, err := onboardingCredential(ctx, client, toolKeyName(writers[0].Name()))
	if err != nil {
		return nil, fmt.Errorf("could not get a Telara credential: %w", err)
	}

	mcpURL := binding.MCPURL
	toolNames := agent.ResolveToolNames(ctx, mcpURL, binding.RawKey)
	if mcpURL == "" {
		mcpURL = defaultMCPURL()
	}

	// Keep a copy for `telara mcp stdio`, which has no other way to authenticate
	// (TENG-3019). Best-effort: failing to cache the key must not fail an install
	// that otherwise succeeded, since the http entry written below carries its
	// own copy and works without this one.
	if err := auth.SaveMCPKeyWithID(prefs.APIURL, binding.RawKey, binding.KeyID); err != nil {
		fmt.Fprintf(os.Stderr, "warning: could not store the MCP key for `telara mcp stdio`: %v\n", err)
	}

	results := make([]installResult, 0, len(writers))
	var failed bool
	for i, writer := range writers {
		entry := newMCPEntryForWriter(mcpURL, binding.RawKey, writer)
		if err := writer.Write(scope, "telara", entry); err != nil {
			results = append(results, notify(onResult, i, installResult{client: writer.Name(), status: "FAILED", detail: err.Error()}))
			failed = true
			continue
		}
		if permissions, ok := writer.(agent.PermissionWriter); ok {
			if err := permissions.WritePermissions(scope, "telara", toolNames); err != nil {
				results = append(results, notify(onResult, i, installResult{client: writer.Name(), status: "FAILED", detail: fmt.Sprintf("MCP entry written, but permissions failed: %v", err)}))
				failed = true
				continue
			}
		}
		results = append(results, notify(onResult, i, installResult{client: writer.Name(), status: "CONNECTED", detail: binding.ConfigName}))
	}
	if failed {
		return results, fmt.Errorf("one or more clients could not be configured")
	}
	// Record the bootstrap binding so the next run has a selection to reuse
	// instead of bootstrapping again (TENG-3017). Global scope only: install
	// writes at global or managed scope, and managed is the admin's layer, not
	// a per-user selection.
	if scope == agent.ScopeGlobal {
		recordWiredGlobal(binding)
	}
	return results, nil
}

// installWritersWithConfig issues a credential for the profile selected by the
// caller, then writes only the requested client writers. It deliberately does
// not call wireTools: that function configures every detected client, whereas
// `install --client codex` must leave the other clients alone.
func installWritersWithConfig(ctx context.Context, client *api.Client, writers []agent.AgentWriter, cfg *api.MCPConfig, scope agent.Scope, onResult ...func(int, installResult)) ([]installResult, error) {
	if len(writers) == 0 {
		return nil, fmt.Errorf("no clients selected")
	}
	if cfg == nil || cfg.ID == "" {
		return nil, fmt.Errorf("a configuration profile is required")
	}

	dep, err := selectDeployment(client, cfg.ID)
	if err != nil {
		return nil, err
	}
	keyName := installKeyName(writers)
	key, err := client.GenerateKey(ctx, cfg.ID, api.GenerateKeyRequest{
		Name:      keyName,
		ScopeType: dep.ScopeType,
		ScopeID:   dep.ScopeID,
	})
	if err != nil {
		return nil, fmt.Errorf("generate key for %s: %w", cfg.Name, err)
	}
	if key.RawKey == "" {
		return nil, fmt.Errorf("generated key for %s did not include a key", cfg.Name)
	}

	mcpURL := key.MCPURL
	if mcpURL == "" {
		mcpURL = defaultMCPURL()
	}
	toolNames := agent.ResolveToolNames(ctx, mcpURL, key.RawKey)

	results := make([]installResult, 0, len(writers))
	var failed bool
	for i, writer := range writers {
		entry := newMCPEntryForWriter(mcpURL, key.RawKey, writer)
		if err := writer.Write(scope, "telara", entry); err != nil {
			results = append(results, notify(onResult, i, installResult{client: writer.Name(), status: "FAILED", detail: err.Error()}))
			failed = true
			continue
		}
		if permissions, ok := writer.(agent.PermissionWriter); ok {
			if err := permissions.WritePermissions(scope, "telara", toolNames); err != nil {
				results = append(results, notify(onResult, i, installResult{client: writer.Name(), status: "FAILED", detail: fmt.Sprintf("MCP entry written, but permissions failed: %v", err)}))
				failed = true
				continue
			}
		}
		results = append(results, notify(onResult, i, installResult{client: writer.Name(), status: "CONNECTED", detail: cfg.Name}))
	}
	if failed {
		// A client that was not rewritten still carries the previous key, so
		// retiring it here would break that client with no message.
		return results, fmt.Errorf("one or more clients could not be configured")
	}
	revokeSupersededKeys(client, cfg.ID, keyName, key.KeyID)
	return results, nil
}

// installKeyName names the key after the whole client set it is written into.
// The key is shared by every selected client, so a later install of a different
// set must not match, and therefore must not revoke, a key the clients outside
// its set still carry. A single client keeps the plain per-tool name.
func installKeyName(writers []agent.AgentWriter) string {
	names := make([]string, 0, len(writers))
	for _, w := range writers {
		names = append(names, w.Name())
	}
	sort.Strings(names)
	return toolKeyName(strings.Join(names, "+"))
}

// notify tells each callback about one client's result and returns it.
func notify(onResult []func(int, installResult), i int, r installResult) installResult {
	for _, f := range onResult {
		f(i, r)
	}
	return r
}

func printInstallResults(out io.Writer, results []installResult) {
	fmt.Fprintln(out, "CLIENT\tSTATUS\tDETAIL")
	for _, result := range results {
		fmt.Fprintf(out, "%s\t%s\t%s\n", result.client, result.status, result.detail)
	}
}
