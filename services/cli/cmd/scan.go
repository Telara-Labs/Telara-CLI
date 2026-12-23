package cmd

import (
	"context"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"golang.org/x/term"
	"io"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"time"

	"github.com/spf13/cobra"
	"gitlab.com/telara-labs/telara-cli/services/cli/internal/api"
	"gitlab.com/telara-labs/telara-cli/services/cli/internal/config"
	"gitlab.com/telara-labs/telara-cli/services/cli/internal/discovery"
	"gitlab.com/telara-labs/telara-cli/services/cli/internal/display"
	"gitlab.com/telara-labs/telara-cli/services/cli/internal/mcpquarantine"
	"gitlab.com/telara-labs/telara-cli/services/cli/internal/schedule"
	"gitlab.com/telara-labs/telara-cli/services/cli/internal/skillshare"
	"gitlab.com/telara-labs/telara-cli/services/cli/internal/version"
)

var scanCmd = &cobra.Command{
	Use:   "scan",
	Short: "Report this machine's AI clients and skills, and apply administrator removals",
	Long: `Scan the AI client MCP configurations and agent skills on this machine.

Reports which MCP servers are configured (credential class only — never values),
which skills are installed (name and content hash — never the body), and
coverage per client/scope, then submits the result to Telara for AI estate
inventory.

THIS COMMAND ALSO ENFORCES. If an administrator has withdrawn a skill, scan
moves your copy out of the agent's load path into ~/.telara/quarantine/skills/
and leaves a note saying who removed it and how to request it back. Nothing is
deleted, including skills you wrote yourself. This is the only thing scan
changes on your machine, and it is said here rather than done quietly: removal
is not real if the copy already installed keeps loading.

Use --dry-run to print exactly what would leave this machine. It submits
nothing and quarantines nothing.`,
	RunE: runScan,
}

func init() {
	scanCmd.Flags().Bool("dry-run", false, "Print the discovery report as indented JSON and submit nothing")
	scanCmd.Flags().Bool("json", false, "Emit machine-readable JSON output")
	scanCmd.Flags().Bool("install-schedule", false, "Install the recurring daily scan and exit")
	scanCmd.Flags().Bool("uninstall-schedule", false, "Remove the recurring daily scan and exit")
	scanCmd.Flags().Bool("schedule-status", false, "Show whether the recurring scan is installed and exit")
	scanCmd.Flags().Bool("quiet", false, "Print warnings and errors only, for unattended runs")
	rootCmd.AddCommand(scanCmd)
}

func runScan(cmd *cobra.Command, args []string) error {
	dryRun, _ := cmd.Flags().GetBool("dry-run")
	asJSON, _ := cmd.Flags().GetBool("json")
	if quiet, _ := cmd.Flags().GetBool("quiet"); quiet {
		restore, err := discardStdout()
		if err != nil {
			return err
		}
		defer restore()
	}

	// Schedule management short-circuits the scan itself. These exist so the
	// recurring job is inspectable and revocable by the person whose machine it
	// runs on — an endpoint agent nobody can see or turn off is malware
	// behaviour, not security tooling.
	if v, _ := cmd.Flags().GetBool("schedule-status"); v {
		st := schedule.Current()
		state := "not installed"
		if st.Installed {
			state = "installed"
		}
		display.PrintKV(os.Stdout, "Recurring scan:", state)
		if st.Path != "" {
			display.PrintKV(os.Stdout, "Unit file:", st.Path)
		}
		display.PrintKV(os.Stdout, "Submits to:", config.ScanSubmitEndpoint())
		return nil
	}
	if v, _ := cmd.Flags().GetBool("uninstall-schedule"); v {
		if err := schedule.Uninstall(); err != nil {
			return err
		}
		fmt.Fprintln(os.Stdout, "Recurring estate scan removed.")
		return nil
	}
	if v, _ := cmd.Flags().GetBool("install-schedule"); v {
		st, err := schedule.Install()
		if err != nil {
			return err
		}
		fmt.Fprintf(os.Stdout, "Recurring estate scan installed (%s)\n", st.Path)
		return nil
	}

	// The scan destination is compiled in and cannot be redirected at runtime.
	// prefs.APIURL / --api-url / TELARA_API_URL deliberately do NOT apply here:
	// discovery evidence must reach the tenant's own estate, and a runtime knob
	// would let anyone redirect a fleet's output or point their own machine at
	// nothing to vanish from inventory.
	endpoint := config.ScanSubmitEndpoint()
	if config.ScanEndpointIsOverridden() {
		fmt.Fprintf(os.Stderr, "WARNING: this is a non-production build; scans submit to %s\n", endpoint)
	}

	var token string
	if !dryRun {
		var err error
		token, _, err = reportingCredential(context.Background(), endpoint, endpoint)
		if errors.Is(err, errNotEnrolled) {
			return fmt.Errorf("%w: sign in with telara login, or enroll with telara device enroll --key-file", err)
		}
		if err != nil {
			return err
		}
	}

	// ENFORCEMENT RUNS FIRST, before the machine is described (TENG-2760).
	//
	// An admin's removal has to reach the copy already on disk, or removal is
	// advisory: the skill keeps loading everywhere it was installed. Quarantining
	// BEFORE the scan means the report describes the machine as it now is, rather
	// than reporting a skill this very run was about to move.
	//
	// Skipped on --dry-run: that flag promises to change nothing, and moving
	// somebody's files would be the largest possible violation of it.
	var enforcement *enforcementReport
	if !dryRun {
		enforcement = enforceRemovals(endpoint, token, asJSON)
		enforcement.MCP = enforceMCPBlocks(endpoint, token, asJSON)
	}

	// A wide terminal watches a radar while the machine is scanned. The
	// scheduled scan has no terminal and prints as before.
	var board *scanBoard
	if !asJSON && !dryRun && display.Animate(os.Stdout) {
		board = newScanBoard(os.Stdout)
	}

	startedAt := time.Now().UTC()
	// MCP configuration and agent skills are two asset classes on the same
	// machine. Skills scan their own scopes (see ScopeGlobalSkills), so the
	// results concatenate without either class shadowing the other's coverage.
	results := append(discovery.ScanAll(), discovery.ScanSkills()...)
	completedAt := time.Now().UTC()
	if board != nil {
		// Let the sweep finish one turn, so a fast scan is still seen.
		if wait := radarTurn - time.Since(startedAt); wait > 0 {
			time.Sleep(wait)
		}
	}

	report := discovery.BuildReport(
		discovery.CollectorIdentity{
			CollectorKind:     "telara-cli-endpoint",
			CollectorVersion:  version.Version,
			InstallationKey:   installationKey(),
			DeviceLabelClass:  deviceLabelClass(),
			NonHumanPrincipal: false,
		},
		newScanID(),
		startedAt,
		completedAt,
		results,
	)

	// Configurations pointing at this tenant's own Telara endpoint are
	// discovered-managed; everything else stays discovered-unmediated. Matching
	// is on host, not on the server's display name.
	discovery.ApplyManagedEndpoints(&report, []string{endpoint})

	localServers, localServersErr := localServerStates()
	if localServersErr != nil {
		fmt.Fprintf(os.Stderr, "WARNING: local MCP servers could not all be checked for the guard: %v\n", localServersErr)
	}
	discovery.ApplyGuardStates(&report, results, guardReportStates(localServers))

	// Where OAuth clients' credentials sit on this machine, present or taken
	// out by a credential strip (TENG-3921). Key names only, never a value.
	if home, err := os.UserHomeDir(); err == nil {
		var strips []mcpquarantine.CredentialStrip
		if enforcement != nil && enforcement.MCP != nil {
			strips = enforcement.MCP.strips
		}
		bindings, complete := mcpquarantine.CredentialBindings(home, strips)
		discovery.AppendCredentialBindings(&report, bindings, complete, completedAt.UTC().Format(time.RFC3339Nano))
	}

	processCtx, cancelProcesses := context.WithTimeout(context.Background(), 30*time.Second)
	running, unread := discovery.ScanProcesses(processCtx)
	cancelProcesses()
	discovery.AppendProcesses(&report, running, unread, completedAt.UTC().Format(time.RFC3339Nano))
	for _, source := range unread {
		fmt.Fprintf(os.Stderr, "WARNING: running AI programs could not all be listed (%s)\n", source)
	}

	summary := discovery.Summarize(report)
	if board != nil {
		board.found(summary.ScopesTotal, summary.ScopesComplete, summary.ScopesPartial, len(report.ResourceAssertions))
	}

	if dryRun {
		enc := json.NewEncoder(os.Stdout)
		enc.SetIndent("", "  ")
		if err := enc.Encode(report); err != nil {
			return fmt.Errorf("encode dry-run report: %w", err)
		}
		// Coverage on stderr so stdout remains valid JSON for piping/inspection.
		printCoverage(os.Stderr, summary, len(report.ResourceAssertions))
		fmt.Fprintln(os.Stderr, "Dry run — nothing was submitted.")
		return nil
	}

	client := api.NewClient(endpoint, token)
	spinner := display.NewSpinner()
	if board != nil {
		board.submit()
	} else if !asJSON {
		spinner.Start("Submitting discovery report...")
	}
	resp, err := client.SubmitDiscoveryReport(context.Background(), report)
	if err != nil {
		if board != nil {
			board.stop(false)
		} else if !asJSON {
			spinner.Fail("Failed to submit discovery report")
		}
		return err
	}
	if board != nil {
		board.stop(true)
	} else if !asJSON {
		spinner.Success("Discovery report submitted")
	}

	if asJSON {
		out := map[string]interface{}{
			"localServers": localServers,
			"coverage":     summary,
			"servers":      len(report.ResourceAssertions),
			"scanId":       report.ScanID,
			"response":     resp,
		}
		if enforcement != nil {
			out["enforcement"] = enforcement
		}
		enc := json.NewEncoder(os.Stdout)
		enc.SetIndent("", "  ")
		return enc.Encode(out)
	}

	if board == nil {
		printCoverage(os.Stdout, summary, len(report.ResourceAssertions))
	}
	printGuardStates(os.Stdout, localServers)
	display.PrintKV(os.Stdout, "Collection run:", resp.CollectionRunID)
	if resp.Duplicate {
		display.PrintKV(os.Stdout, "Duplicate:", "true (already ingested)")
	}
	display.PrintKV(os.Stdout, "Accepted assertions:", fmt.Sprintf("%d", resp.AcceptedAssertionCount))
	if resp.RejectedAssertionCount > 0 {
		display.PrintKV(os.Stdout, "Rejected assertions:", fmt.Sprintf("%d", resp.RejectedAssertionCount))
	}
	if shouldOfferTAP(display.StdoutIsTTY() && term.IsTerminal(int(os.Stdin.Fd())), asJSON, dryRun, prefs) {
		offerTAP(os.Stdin, os.Stdout, realTapSteps(os.Stdin, os.Stdout, os.Stderr))
	}
	return nil
}

// radarTurn is one sweep of the scan radar.
const radarTurn = display.RadarTurnFrames * 80 * time.Millisecond

func printCoverage(w io.Writer, summary discovery.CoverageSummary, serverCount int) {
	display.PrintKV(w, "Scopes scanned:", fmt.Sprintf("%d", summary.ScopesTotal))
	display.PrintKV(w, "Complete:", fmt.Sprintf("%d", summary.ScopesComplete))
	display.PrintKV(w, "Partial:", fmt.Sprintf("%d", summary.ScopesPartial))
	display.PrintKV(w, "Failed:", fmt.Sprintf("%d", summary.ScopesFailed))
	display.PrintKV(w, "Servers found:", fmt.Sprintf("%d", serverCount))
}

func newScanID() string {
	// google/uuid is not a dependency; use a timestamp + random suffix.
	var b [8]byte
	_, _ = rand.Read(b[:])
	return fmt.Sprintf("scan-%d-%s", time.Now().UTC().UnixNano(), hex.EncodeToString(b[:]))
}

func deviceLabelClass() string {
	switch runtime.GOOS {
	case "darwin":
		return "macos"
	case "windows":
		return "windows"
	case "linux":
		return "linux"
	default:
		return runtime.GOOS
	}
}

// installationKey returns a stable per-machine opaque key. It is never a raw
// hostname or username — preferably a hash of OS machine-id, otherwise a
// persisted random value under the CLI config directory.
func installationKey() string {
	h := sha256.New()
	h.Write([]byte("telara-cli-endpoint/v1"))
	h.Write([]byte{0})
	h.Write([]byte(runtime.GOOS))
	h.Write([]byte{0})
	h.Write([]byte(runtime.GOARCH))

	for _, path := range []string{"/etc/machine-id", "/var/lib/dbus/machine-id"} {
		if raw, err := os.ReadFile(path); err == nil {
			trimmed := strings.TrimSpace(string(raw))
			if trimmed != "" {
				h.Write([]byte{0})
				h.Write([]byte(trimmed))
				return hex.EncodeToString(h.Sum(nil))
			}
		}
	}

	if dir, err := config.ConfigDir(); err == nil {
		path := filepath.Join(dir, "installation.key")
		if raw, err := os.ReadFile(path); err == nil {
			key := strings.TrimSpace(string(raw))
			if len(key) >= 32 {
				return key
			}
		}
		var buf [32]byte
		if _, err := rand.Read(buf[:]); err == nil {
			key := hex.EncodeToString(buf[:])
			_ = os.WriteFile(path, []byte(key+"\n"), 0o600)
			return key
		}
	}

	return hex.EncodeToString(h.Sum(nil))
}

// enforceRemovals quarantines skills an admin has withdrawn (TENG-2760).
//
// BEST EFFORT, and deliberately so. A scan that cannot reach the server still
// has to report what is on this machine — inventory is the thing that always
// works. Failing the whole run because the deny list was unreachable would trade
// the guaranteed value for the conditional one.
//
// The consequence is stated plainly rather than implied: enforcement on the disk
// path is only as timely as the next scan, so worst-case exposure after a removal
// is one scan interval. The MCP path has no such window — telara_skill_load
// re-resolves on every call and caches nothing — which is why loading a skill
// over MCP is the stronger surface.
func enforceRemovals(endpoint, token string, asJSON bool) *enforcementReport {
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()

	rep := &enforcementReport{Quarantined: []skillshare.QuarantineAction{}, Reinstated: []skillshare.ReinstateAction{}, Errors: []string{}}
	// Warnings go to stderr in every mode. With --json stdout carries the report,
	// so stderr is free, and a machine caller reads the same facts in rep.
	warn := func(format string, a ...interface{}) {
		msg := fmt.Sprintf(format, a...)
		rep.Complete = false
		rep.Errors = append(rep.Errors, msg)
		fmt.Fprintf(os.Stderr, "WARNING: %s\n", msg)
	}

	denied, err := api.NewClient(endpoint, token).ListDeniedSkills(ctx)
	if err != nil {
		warn("could not fetch withdrawn skills (%v); nothing was quarantined this run", err)
		return rep
	}
	rep.Checked = true
	rep.Complete = true

	home, err := os.UserHomeDir()
	if err != nil {
		warn("cannot resolve home directory; nothing was quarantined")
		return rep
	}

	// A removal an administrator lifted comes back (TENG-3921). Only after the
	// deny list was fetched: the early return above means a failed fetch never
	// reads as "nothing is denied".
	reinstated, rerr := skillshare.Reinstate(home, denied)
	for _, a := range reinstated {
		rep.Reinstated = append(rep.Reinstated, a)
		if !asJSON {
			if a.Kind == "reinstated" {
				fmt.Fprintf(os.Stderr, "Reinstated skill %q (your administrator lifted its removal) -> %s\n", a.SkillName, a.To)
			} else {
				fmt.Fprintf(os.Stderr, "Skill %q was not reinstated: %s\n", a.SkillName, a.Note)
			}
		}
	}
	if rerr != nil {
		warn("%v", rerr)
	}
	if len(denied) == 0 {
		return rep
	}

	actions, err := skillshare.Enforce(home, denied)
	// Report what DID happen before reporting the failure: a partial enforcement
	// that says only "error" reads as though nothing moved, when files did.
	for _, a := range actions {
		rep.Quarantined = append(rep.Quarantined, a)
		if !asJSON {
			fmt.Fprintf(os.Stderr, "Quarantined %q (withdrawn by your administrator) -> %s\n", a.SkillName, a.To)
		}
	}
	if err != nil {
		warn("%v", err)
	}
	return rep
}

// enforcementReport is what a scan says about removal enforcement. Complete is
// true only when the deny list was fetched and every withdrawn skill found was
// moved. A machine reading --json must not have to infer success from silence.
type enforcementReport struct {
	Checked     bool                          `json:"checked"`
	Complete    bool                          `json:"complete"`
	Quarantined []skillshare.QuarantineAction `json:"quarantined"`
	Reinstated  []skillshare.ReinstateAction  `json:"reinstated"`
	Errors      []string                      `json:"errors"`
	// MCP is the blocked MCP server enforcement (TENG-3921).
	MCP *mcpEnforcementReport `json:"mcp,omitempty"`
}

func discardStdout() (restore func(), err error) {
	null, err := os.OpenFile(os.DevNull, os.O_WRONLY, 0)
	if err != nil {
		return nil, fmt.Errorf("open %s: %w", os.DevNull, err)
	}
	saved := os.Stdout
	os.Stdout = null
	return func() {
		os.Stdout = saved
		_ = null.Close()
	}, nil
}
