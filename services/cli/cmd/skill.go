package cmd

import (
	"bufio"
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"strings"
	"time"
	"unicode/utf8"

	"github.com/spf13/cobra"
	"gitlab.com/telara-labs/telara-cli/services/cli/internal/agent"
	"gitlab.com/telara-labs/telara-cli/services/cli/internal/api"
	"gitlab.com/telara-labs/telara-cli/services/cli/internal/auth"
	"gitlab.com/telara-labs/telara-cli/services/cli/internal/config"
	"gitlab.com/telara-labs/telara-cli/services/cli/internal/discovery"
	"gitlab.com/telara-labs/telara-cli/services/cli/internal/skillshare"
)

// skill.go is the consent-gated share path (TENG-1998).
//
// Separate command tree from `telara scan` deliberately. Scan is unattended,
// scheduled daily, and never reads a skill body. Share is interactive,
// per-skill, and uploads the body on purpose. Folding share into scan would put
// a body upload on a cron.

var skillCmd = &cobra.Command{
	Use:   "skill",
	Short: "Share and manage agent skills",
	Long: `Share a locally installed agent skill with your team, your enterprise, or publicly.

Sharing uploads the skill's CONTENT, unlike 'telara scan', which only ever reports
that a skill exists. Every share runs a secret scan first, on this machine, before
anything is sent.`,
}

var skillListCmd = &cobra.Command{
	Use:   "list",
	Short: "List skills installed on this machine and skills shared with you",
	RunE:  runSkillList,
}

var skillSyncCmd = &cobra.Command{
	Use:   "sync",
	Short: "Install the skills assigned to you and remove the ones no longer assigned",
	Args:  cobra.NoArgs,
	RunE:  runSkillSync,
}

var skillShareCmd = &cobra.Command{
	Use:   "share <skill-name>",
	Short: "Share a locally installed skill",
	Args:  cobra.ExactArgs(1),
	RunE:  runSkillShare,
}

var skillInstallCmd = &cobra.Command{
	Use:   "install <skill-name|skill-id|publisher/name[@version]>, or --bundle <bundle-name|bundle-id>",
	Short: "Install a shared skill or a TAP primitive onto this machine",
	Long: `Download an approved shared skill and write it where your agent will load it.

A publisher/name ref installs a TAP primitive your tenant has promoted, the
same as ` + "`telara tap pull`" + `.

The registry's content hash is VERIFIED before anything is written, and the body
is re-scanned locally. Only clients with a real skills directory can be written
to; for the others, connect them to Telara's MCP server and use telara_skill_load.`,
	Args: cobra.ExactArgs(1),
	RunE: runSkillInstall,
}

var skillRequestCmd = &cobra.Command{
	Use:   "request <skill-name>",
	Short: "Ask for a skill: reinstate a removed one, or promote one tenant-wide",
	Long: `Ask an administrator for a skill.

Use this when a skill you need was withdrawn, or when one that exists at team
scope should reach the whole organisation. A request is not an approval — it
creates something for an admin to decide on.

If your copy was quarantined, the REMOVED.md note beside it names the content
hash; pass it with --hash to ask for that exact version.`,
	Args: cobra.ExactArgs(1),
	RunE: runSkillRequest,
}

var skillRequestsCmd = &cobra.Command{
	Use:   "requests",
	Short: "List skill requests awaiting a decision",
	Long: `Show outstanding skill requests.

Administrators see every open request. Everyone else sees their own.`,
	RunE: runSkillRequests,
}

var skillResolveCmd = &cobra.Command{
	Use:   "resolve <request-id>",
	Short: "Grant or decline a skill request (administrators only)",
	Long: `Decide one skill request.

Granting records the DECISION, not the grant itself: publish or reinstate the
skill as a separate, deliberate act. A click on a queue item must not silently
change what every colleague's agent loads.`,
	Args: cobra.ExactArgs(1),
	RunE: runSkillResolve,
}

var skillPendingCmd = &cobra.Command{
	Use:   "pending",
	Short: "List skills awaiting promotion review (administrators only)",
	Long: `Show skills waiting for a tenant admin to approve.

Only a TENANT-WIDE audience needs approval. Sharing to yourself, a team, a
project or a named person is live immediately, so a healthy queue is short.

Each row carries the version and content hash, because approval attaches to
CONTENT rather than to a name — you approve specific bytes.`,
	RunE: runSkillPending,
}

var skillApproveCmd = &cobra.Command{
	Use:   "approve <skill-id>",
	Short: "Approve a skill for tenant-wide reach (administrators only)",
	Long: `Approve one pending skill.

You cannot approve your own skill: an approval nobody but the author saw is not
a review. Approving publishes it to everyone in the tenant, so read it first —
` + "`telara skill install <name> --dry-run`" + ` fetches and verifies without writing.`,
	Args: cobra.ExactArgs(1),
	RunE: func(cmd *cobra.Command, args []string) error { return runSkillDecision(cmd, args, true) },
}

// A separate command rather than `approve --reject`. Two verbs cannot be
// confused with each other, and neither can be reached by omitting a flag —
// which is the property that matters most on a gate that publishes text every
// colleague's agent will read and obey.
var skillRejectCmd = &cobra.Command{
	Use:   "reject <skill-id>",
	Short: "Refuse a skill tenant-wide reach (administrators only)",
	Long: `Reject one pending skill.

The skill is not deleted and the author keeps it: rejection refuses TENANT-WIDE
reach, nothing more. Use ` + "`telara skill request`" + ` semantics in reverse — say why in
--note, because a refusal with no reason reads as being ignored.`,
	Args: cobra.ExactArgs(1),
	RunE: func(cmd *cobra.Command, args []string) error { return runSkillDecision(cmd, args, false) },
}

var skillAdoptionCmd = &cobra.Command{
	Use:   "adoption",
	Short: "Show skills that are already spreading, as promotion candidates (administrators only)",
	Long: `Report which skills are installed across the fleet.

The input is what ` + "`telara scan`" + ` found on people's machines, not the shared
registry — so most of what appears here was never published through Telara at
all. That is the point: a skill on twelve laptops has an audience whether or not
anybody submitted it, and that is the better signal for what to promote.

Clusters are keyed on exact content. Two people who each edited a copy show up
as two rows; "variants" on a row says how many other versions of that name
exist, so an edited-copy split is visible rather than silently halving a count.`,
	RunE: runSkillAdoption,
}

var skillRevokeCmd = &cobra.Command{
	Use:   "revoke <skill-id>",
	Short: "Withdraw a shared skill",
	Args:  cobra.ExactArgs(1),
	RunE:  runSkillRevoke,
}

func init() {
	skillShareCmd.Flags().String("scope", "", "Legacy publication label: team | enterprise (required); --audience controls recipients.")
	skillShareCmd.Flags().String("audience", "", "Required recipients: tenant | team:<id> | project:<id> | user:<id>.")
	skillShareCmd.Flags().Bool("yes", false, "Skip the interactive prompt (still refuses on critical findings unless --force)")
	skillShareCmd.Flags().Bool("force", false, "Skip the LOCAL scan check. The server re-scans and may still refuse")
	skillShareCmd.Flags().Bool("dry-run", false, "Run the scan and print what would be sent, without sending it")

	skillInstallCmd.Flags().String("client", "claude-code", "Which agent client to install into, or 'all' for every detected one")
	skillInstallCmd.Flags().String("scope", "global", "Where to install: global | project")
	skillInstallCmd.Flags().Bool("force", false, "Overwrite a locally modified SKILL.md")
	skillInstallCmd.Flags().Bool("dry-run", false, "Fetch and verify, but write nothing")
	skillInstallCmd.Flags().Bool("bundle", false, "Install every skill in a released bundle")

	skillRequestCmd.Flags().String("reason", "", "Why you need it — an admin deciding on a bare name has nothing to decide with")
	skillRequestCmd.Flags().String("hash", "", "Ask for an exact version (the REMOVED.md note beside a quarantined copy names it)")
	skillRequestsCmd.Flags().Bool("all", false, "Include requests that have already been decided")
	skillResolveCmd.Flags().Bool("grant", false, "Grant the request")
	skillResolveCmd.Flags().Bool("decline", false, "Decline the request")
	skillResolveCmd.Flags().String("note", "", "Shown to the requester — a decline with no explanation reads as being ignored")

	for _, c := range []*cobra.Command{skillApproveCmd, skillRejectCmd} {
		c.Flags().Int("version", 0, "The exact version being decided on (from `telara skill pending`)")
		c.Flags().String("note", "", "Recorded with the decision and shown to the author")
		c.Flags().Bool("yes", false, "Skip the confirmation prompt. Requires --version: a scripted decision must name the bytes")
	}

	skillAdoptionCmd.Flags().Int("min-installs", 0, "Only show skills on at least this many machines (default 2)")
	skillAdoptionCmd.Flags().Bool("include-shared", false, "Also show skills that already have a registry entry")

	skillSyncCmd.Flags().String("client", "claude-code", "Which agent client to install into, or 'all' for every detected one")

	skillCmd.AddCommand(skillListCmd, skillSyncCmd, skillShareCmd, skillInstallCmd, skillRevokeCmd,
		skillRequestCmd, skillRequestsCmd, skillResolveCmd, skillAdoptionCmd,
		skillPendingCmd, skillApproveCmd, skillRejectCmd)
	rootCmd.AddCommand(skillCmd)
}

// localSkillsRoot is the user-global skills directory, matching the discovery
// scanner's global scope so `skill share` and `scan` agree on what is installed.
func localSkillsRoot() (string, error) {
	home, err := os.UserHomeDir()
	if err != nil {
		return "", fmt.Errorf("resolve home directory: %w", err)
	}
	return filepath.Join(home, ".claude", "skills"), nil
}

func runSkillList(cmd *cobra.Command, args []string) error {
	root, err := localSkillsRoot()
	if err != nil {
		return err
	}

	fmt.Println("Installed on this machine:")
	local := discovery.ScanSkills()
	var any bool
	for _, r := range local {
		for _, s := range r.Skills {
			any = true
			fmt.Printf("  %-28s %s\n", s.SkillName, shortHash(s.ContentHash))
		}
	}
	if !any {
		fmt.Printf("  (none found under %s)\n", root)
	}

	endpoint := config.ScanSubmitEndpoint()
	token, err := auth.LoadToken(endpoint)
	if err != nil {
		fmt.Println("\nNot logged in — run: telara login --token <tlrc_...> to see shared skills.")
		return nil
	}

	ctx, cancel := context.WithTimeout(cmd.Context(), 30*time.Second)
	defer cancel()
	resp, err := api.NewClient(endpoint, token).ListSharedSkills(ctx)
	if err != nil {
		return fmt.Errorf("list shared skills: %w", err)
	}

	fmt.Println("\nShared with you:")
	if len(resp.Skills) == 0 {
		fmt.Println("  (none)")
		return nil
	}
	sort.Slice(resp.Skills, func(i, j int) bool { return resp.Skills[i].Name < resp.Skills[j].Name })
	for _, s := range resp.Skills {
		// A PENDING skill is shared but not loadable by anyone. Without this
		// the line was identical to a live one, so an author had no way to see
		// that their enterprise share was still sitting in a review queue.
		state := ""
		switch {
		case s.Revoked:
			state = "  [revoked]"
		case s.ApprovalState == "pending":
			state = "  [awaiting approval — not loadable yet]"
		}
		// A narrower audience than the whole tenant is worth showing: it is the
		// difference between "everyone has this" and "one team does".
		audience := ""
		if s.TargetScopeType != "" && s.TargetScopeType != "tenant" {
			audience = "  ->" + s.TargetScopeType
		}
		fmt.Printf("  %-28s v%-3d %-11s %s%s%s\n", s.Name, s.Version, s.Scope, s.SkillID, audience, state)
	}
	return nil
}

func runSkillShare(cmd *cobra.Command, args []string) error {
	name := args[0]
	scopeRaw, _ := cmd.Flags().GetString("scope")
	audienceRaw, _ := cmd.Flags().GetString("audience")
	assumeYes, _ := cmd.Flags().GetBool("yes")
	force, _ := cmd.Flags().GetBool("force")
	dryRun, _ := cmd.Flags().GetBool("dry-run")

	// No default scope: the audience is the decision being made, and defaulting
	// it either way hides the most consequential field in the command.
	if strings.TrimSpace(scopeRaw) == "" {
		return fmt.Errorf("--scope is required (team | enterprise)")
	}
	scope, err := skillshare.ParseScope(scopeRaw)
	if err != nil {
		return err
	}
	targetScopeType, targetScopeID, err := skillshare.ParseAudience(audienceRaw)
	if err != nil {
		return err
	}

	root, err := localSkillsRoot()
	if err != nil {
		return err
	}
	skill, err := skillshare.LoadSkill(root, name)
	if err != nil {
		return err
	}

	req, findings := skillshare.BuildRequest(skill, scope, targetScopeType, targetScopeID, false)

	fmt.Printf("Skill:   %s\n", skill.Name)
	if skill.Version != "" {
		fmt.Printf("Version: %s\n", skill.Version)
	}
	fmt.Printf("Hash:    %s\n", shortHash(skill.ContentHash))
	fmt.Printf("Scope:   %s\n", scope)
	if targetScopeID == "" {
		fmt.Printf("Audience: %s\n", targetScopeType)
	} else {
		fmt.Printf("Audience: %s:%s\n", targetScopeType, targetScopeID)
	}
	fmt.Printf("Source:  %s\n\n", skill.Path)

	verdict := skillshare.Assess(findings, skillshare.DefaultPolicy())
	fmt.Printf("Files:   %d\n", len(skill.Files))
	for _, path := range skillshare.Unscanned(skill) {
		fmt.Printf("  ? %s is binary and is not scanned; a reviewer must approve it\n", path)
	}
	fmt.Printf("Scanning for secrets... %s\n", pluraliseFindings(len(findings)))
	for _, f := range findings {
		marker := "  ·"
		if f.Severity == skillshare.SeverityCritical {
			marker = "  !"
		}
		where := f.Path
		if where == "" {
			where = "SKILL.md"
		}
		fmt.Printf("%s %s line %d: %s (%s)\n", marker, where, f.Line, f.Excerpt, f.Category)
	}
	if len(findings) > 0 {
		fmt.Printf("\nRisk %d (threshold %d, %s)\n", verdict.Score, verdict.Threshold, verdict.PolicyVersion)
		// The server re-scans and decides. Saying so here keeps the CLI from
		// promising an outcome it does not control.
		if verdict.Blocked {
			fmt.Println("This exceeds the blocking threshold; the server will refuse it.")
		}
		fmt.Println()
	}

	if err := shareGate(findings, force); err != nil {
		return err
	}

	if dryRun {
		size := len(req.Body)
		if len(req.Files) > 0 {
			size = 0
			for _, f := range req.Files {
				size += len(f.Content)
			}
		}
		fmt.Printf("Dry run — %d bytes would be uploaded. Nothing was sent.\n", size)
		return nil
	}

	if scope.IsIrreversible() {
		return fmt.Errorf(
			"open-source sharing is not available.\n\n" +
				"It never published anywhere outside your tenant, while asking you to " +
				"consent to public disclosure. Publish to your team, or request " +
				"tenant-wide promotion from an admin.")
	} else if !assumeYes {
		if !confirm(fmt.Sprintf("Share %q with %s?", skill.Name, scope), false) {
			return fmt.Errorf("aborted")
		}
	}

	// Recorded only once a human has actually accepted the findings, so the
	// server stores a decision with an owner rather than a default.
	req.AcknowledgedRisk = len(findings) > 0

	endpoint := config.ScanSubmitEndpoint()
	token, err := auth.LoadToken(endpoint)
	if err != nil {
		return fmt.Errorf("not logged in — run: telara login --token <tlrc_...>")
	}
	ctx, cancel := context.WithTimeout(cmd.Context(), 60*time.Second)
	defer cancel()

	resp, err := api.NewClient(endpoint, token).ShareSkill(ctx, req)
	if err != nil {
		return fmt.Errorf("share skill: %w", err)
	}

	verb := "shared"
	if resp.Superseded {
		verb = "updated"
	}
	fmt.Printf("\n%s %s as v%d (%s), visible to %s\n", skill.Name, verb, resp.Version, resp.SkillID, resp.Scope)
	if resp.ApprovalState == "pending" {
		fmt.Println("NOT loadable yet: reaching the whole tenant needs approval from a tenant admin.")
	}
	// The SERVER's verdict, which is the enforcing one. Printed even on
	// success: warn-level findings do not block, and until now the author
	// never learned about them at all.
	printRiskVerdict(resp.Risk)
	return nil
}

func runSkillRevoke(cmd *cobra.Command, args []string) error {
	skillID := args[0]
	endpoint := config.ScanSubmitEndpoint()
	token, err := auth.LoadToken(endpoint)
	if err != nil {
		return fmt.Errorf("not logged in — run: telara login --token <tlrc_...>")
	}
	ctx, cancel := context.WithTimeout(cmd.Context(), 30*time.Second)
	defer cancel()

	if err := api.NewClient(endpoint, token).RevokeSkill(ctx, skillID); err != nil {
		return fmt.Errorf("revoke skill: %w", err)
	}
	fmt.Printf("%s revoked.\n", skillID)
	fmt.Println("Note: for open-source shares this stops Telara serving the skill; it cannot recall copies already taken.")
	return nil
}

// confirm asks for an explicit y/N. preApproved short-circuits it for
// non-interactive use, which the caller only passes when the user supplied the
// flags that mean "I know".
func confirm(prompt string, preApproved bool) bool {
	if preApproved {
		return true
	}
	fmt.Printf("%s [y/N]: ", prompt)
	reader := bufio.NewReader(os.Stdin)
	answer, err := reader.ReadString('\n')
	if err != nil {
		return false
	}
	answer = strings.ToLower(strings.TrimSpace(answer))
	return answer == "y" || answer == "yes"
}

func pluraliseFindings(n int) string {
	switch n {
	case 0:
		return "clean."
	case 1:
		return "1 finding"
	default:
		return fmt.Sprintf("%d findings", n)
	}
}

func shortHash(h string) string {
	h = strings.TrimPrefix(h, "sha256:")
	if len(h) > 12 {
		return h[:12]
	}
	return h
}

// shareGate decides whether a share may proceed given the scan result.
//
// A credential-grade finding REFUSES rather than prompts. Two reasons: a prompt
// normalises the decision, and --yes exists for automation — if critical
// findings were promptable, --yes would silently push credentials to a registry.
// Only --force, which a human must type per invocation, overrides it.
//
// Warn-level findings (internal hostnames, private IPs) do not block: they are
// real disclosure but often intentional in a team-scoped skill, and blocking
// them would train people to pass --force by reflex, which is what would make
// the critical gate useless.
func shareGate(findings []skillshare.Finding, force bool) error {
	if skillshare.HasCritical(findings) && !force {
		return fmt.Errorf("refusing to share: credential-grade findings above. Remove them, or re-run with --force to skip this local check (the server re-scans and may still refuse)")
	}
	return nil
}

// runSkillInstall fetches one approved skill and writes it to disk.
func runSkillInstall(cmd *cobra.Command, args []string) error {
	ref := args[0]
	clientName, _ := cmd.Flags().GetString("client")
	scopeName, _ := cmd.Flags().GetString("scope")
	force, _ := cmd.Flags().GetBool("force")
	dryRun, _ := cmd.Flags().GetBool("dry-run")

	scope, err := parseSkillScope(scopeName)
	if err != nil {
		return err
	}

	endpoint := config.ScanSubmitEndpoint()
	token, err := auth.LoadToken(endpoint)
	if err != nil {
		return fmt.Errorf("not logged in — run: telara login --token <tlrc_...>")
	}

	ctx, cancel := context.WithTimeout(cmd.Context(), 30*time.Second)
	defer cancel()
	if bundle, _ := cmd.Flags().GetBool("bundle"); bundle {
		targets, err := installTargets(clientName, scope)
		if err != nil {
			return err
		}
		if len(targets) == 0 {
			return fmt.Errorf("no agent client with a skills directory was detected")
		}
		return installBundle(ctx, api.NewClient(endpoint, token), ref, targets, force, dryRun)
	}
	// publisher/name[@version] is a TAP primitive (TENG-2962). A skill name
	// can never contain "/": WriteSkill refuses path-shaped names.
	if strings.Contains(ref, "/") {
		return installPrimitive(ctx, api.NewClient(endpoint, token), ref, clientName, scope, force, dryRun)
	}
	registry := api.NewClient(endpoint, token)
	detail, err := registry.GetSharedSkill(ctx, ref)
	if err != nil {
		return fmt.Errorf("fetch skill %q: %w", ref, err)
	}

	fmt.Printf("Skill:   %s (v%d, %s)\n", detail.Name, detail.Version, detail.Scope)
	fmt.Printf("Hash:    %s\n", detail.ContentHash)
	fmt.Printf("Shared by: %s\n", detail.SharedBy)
	if detail.StalePolicyVersion {
		fmt.Println("NOTE:    this skill's security assessment predates the current scanner rules.")
	}
	if len(detail.Files) > 0 {
		fmt.Printf("Files:   %d\n", len(detail.Files))
		for _, f := range detail.Files {
			fmt.Printf("  %s (%d bytes)\n", f.Path, len(f.Content))
		}
	} else if detail.AssetCount > 0 {
		fmt.Printf("NOTE:    this skill was published without its files. The author's folder had "+
			"%d more file(s), which are NOT installed.\n", detail.AssetCount)
	}
	printRiskVerdict(detail.Risk)

	targets, err := installTargets(clientName, scope)
	if err != nil {
		return err
	}
	if len(targets) == 0 {
		return fmt.Errorf("no agent client with a skills directory was detected")
	}

	return installSharedSkill(ctx, registry, detail, targets, force, dryRun)
}

// deniedLister is the one part of the registry client that install admission needs.
type deniedLister interface {
	ListDeniedSkills(ctx context.Context) ([]skillshare.DeniedSkill, error)
}

// installSharedSkill admits one fetched skill and then writes it into each target.
//
// Admission comes first and fails CLOSED (TENG-2760). `telara scan` quarantines the exact
// bytes an administrator withdrew, and this is what stops install from putting them
// straight back into the load path. If the withdrawn list cannot be read, nothing is
// installed: a skill is instruction text an agent obeys, so an install that cannot rule
// out a withdrawal must not proceed. --force overrides a local modification and nothing
// else, it never overrides a withdrawal. The dry run is admitted too, so it does not
// promise an install that would be refused.
func installSharedSkill(ctx context.Context, registry deniedLister, detail *api.SharedSkillDetail, targets []installTarget, force, dryRun bool) error {
	denied, err := registry.ListDeniedSkills(ctx)
	if err != nil {
		return fmt.Errorf("cannot confirm that %q was not withdrawn by your administrator, so nothing was installed (%w)", detail.Name, err)
	}
	if err := errors.Join(
		skillshare.AdmitInstall(detail.Name, detail.ContentHash, detail.Body, denied),
		skillshare.AdmitInstall(detail.Name, detail.TreeHash, detail.Body, denied),
	); err != nil {
		return err
	}

	if dryRun {
		for _, t := range targets {
			fmt.Printf("\n[dry-run] would install to %s/%s/SKILL.md\n", t.dir, detail.Name)
		}
		return nil
	}

	for _, t := range targets {
		var res *skillshare.InstallResult
		var werr error
		if len(detail.Files) > 0 {
			res, werr = skillshare.WriteSkillTree(t.dir, detail.Name, detail.Files, detail.ContentHash, detail.TreeHash, force)
		} else {
			res, werr = skillshare.WriteSkill(t.dir, detail.Name, detail.Body, detail.ContentHash, force)
		}
		if werr != nil {
			var modErr *skillshare.ErrLocalModification
			if errors.As(werr, &modErr) {
				return fmt.Errorf("%w\n\nRe-run with --force to overwrite it", werr)
			}
			return werr
		}
		verb := "Installed"
		if res.Overwrote {
			verb = "Updated"
		}
		fmt.Printf("\n%s %s -> %s\n", verb, t.client, res.Path)
	}
	return nil
}

var bundleIDShape = regexp.MustCompile(`^[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}$`)

type bundleRegistry interface {
	deniedLister
	ListBundles(ctx context.Context) ([]api.BundleSummary, error)
	ExportBundle(ctx context.Context, bundleID string) ([]api.BundleFile, error)
	GetSharedSkill(ctx context.Context, idOrName string) (*api.SharedSkillDetail, error)
}

type bundleManifest struct {
	Name    string `json:"name"`
	Version int32  `json:"version"`
	Items   []struct {
		Type string `json:"type"`
		Ref  string `json:"ref"`
		Hash string `json:"hash"`
	} `json:"items"`
	Folders          map[string]string `json:"folders"`
	HiddenItemCount  int               `json:"hidden_item_count"`
	NeededConnectors []string          `json:"needed_connectors"`
	Withheld         map[string]string `json:"withheld"`
}

func resolveBundleID(ctx context.Context, registry bundleRegistry, ref string) (string, error) {
	if bundleIDShape.MatchString(ref) {
		return ref, nil
	}
	bundles, err := registry.ListBundles(ctx)
	if err != nil {
		return "", fmt.Errorf("list bundles: %w", err)
	}
	var matches []string
	for _, b := range bundles {
		if b.Name == ref && !b.Revoked && b.ReleasedVersion > 0 {
			matches = append(matches, b.ID)
		}
	}
	switch len(matches) {
	case 0:
		return "", fmt.Errorf("no released bundle is named %q", ref)
	case 1:
		return matches[0], nil
	default:
		return "", fmt.Errorf("%d released bundles are named %q, install by id: %s", len(matches), ref, strings.Join(matches, ", "))
	}
}

type releasedTree struct{ name, hash, body string }

func sameSkillFiles(released, exported []skillshare.File) bool {
	if len(released) == 0 || len(released) != len(exported) {
		return false
	}
	byPath := make(map[string][]byte, len(exported))
	for _, f := range exported {
		byPath[f.Path] = f.Content
	}
	for _, f := range released {
		data, found := byPath[f.Path]
		if !found || !bytes.Equal(data, f.Content) {
			return false
		}
	}
	return true
}

func bundleSkills(ctx context.Context, registry bundleRegistry, files []api.BundleFile) (bundleManifest, []*api.SharedSkillDetail, []releasedTree, error) {
	var manifest bundleManifest
	var released []releasedTree
	content := map[string]api.BundleFile{}
	for _, f := range files {
		if _, twice := content[f.Path]; twice {
			return manifest, nil, nil, fmt.Errorf("the bundle export names %q twice", f.Path)
		}
		content[f.Path] = f
	}
	raw, ok := content["bundle.json"]
	if !ok {
		return manifest, nil, nil, fmt.Errorf("the bundle export carries no bundle.json")
	}
	delete(content, "bundle.json")
	if err := json.Unmarshal(raw.Content, &manifest); err != nil {
		return manifest, nil, nil, fmt.Errorf("read bundle.json: %w", err)
	}
	if manifest.HiddenItemCount > 0 || len(manifest.Withheld) > 0 {
		reasons := make([]string, 0, len(manifest.Withheld))
		for item, reason := range manifest.Withheld {
			reasons = append(reasons, item+" is "+reason)
		}
		sort.Strings(reasons)
		return manifest, nil, nil, fmt.Errorf("nothing was installed: %d items are hidden from you and %d are withheld %s",
			manifest.HiddenItemCount, len(manifest.Withheld), strings.Join(reasons, ", "))
	}

	var skills []*api.SharedSkillDetail
	names := map[string]bool{}
	for _, item := range manifest.Items {
		if item.Type == "connector" {
			continue
		}
		if item.Type != "skill" {
			return manifest, nil, nil, fmt.Errorf("nothing was installed: the bundle holds a %s (%s), which this command cannot install", item.Type, item.Ref)
		}
		folder := manifest.Folders[item.Type+":"+item.Ref]
		if folder == "" {
			return manifest, nil, nil, fmt.Errorf("the bundle export names no folder for skill %s", item.Ref)
		}
		var exported []skillshare.File
		for path, file := range content {
			if rest, inside := strings.CutPrefix(path, folder+"/"); inside {
				exported = append(exported, skillshare.File{Path: rest, Content: file.Content, Executable: file.Executable})
				delete(content, path)
			}
		}
		sort.Slice(exported, func(a, b int) bool { return exported[a].Path < exported[b].Path })
		body, executable := "", false
		tree := make([]discovery.TreeFile, 0, len(exported))
		for _, f := range exported {
			if f.Path == discovery.SkillFileName {
				body = string(f.Content)
			}
			executable = executable || f.Executable
			tree = append(tree, discovery.TreeFile{Path: f.Path, Content: f.Content, Executable: f.Executable})
		}
		if body == "" || skillshare.ContentHash(body) != item.Hash {
			return manifest, nil, nil, fmt.Errorf("nothing was installed: the exported %s of skill %s does not match the released hash", discovery.SkillFileName, item.Ref)
		}
		detail, err := registry.GetSharedSkill(ctx, item.Ref)
		if err != nil {
			return manifest, nil, nil, fmt.Errorf("fetch skill %s: %w", item.Ref, err)
		}
		if names[detail.Name] {
			return manifest, nil, nil, fmt.Errorf("nothing was installed: two skills in the bundle are named %q", detail.Name)
		}
		names[detail.Name] = true
		pinned := &api.SharedSkillDetail{Body: body}
		pinned.Name, pinned.ContentHash = detail.Name, item.Hash
		if len(exported) > 1 || executable {
			treeHash, err := discovery.TreeHash(tree)
			if err != nil {
				return manifest, nil, nil, fmt.Errorf("nothing was installed: the exported files of skill %q: %w", detail.Name, err)
			}
			pinned.Files, pinned.TreeHash = exported, treeHash
		}
		current := detail.ContentHash == item.Hash && len(detail.Files) <= 1
		if pinned.TreeHash != "" {
			current = detail.TreeHash == pinned.TreeHash
		}
		if current {
			pinned.Risk = detail.Risk
		} else if err := admitUnassessed(detail.Name, exported, body); err != nil {
			return manifest, nil, nil, fmt.Errorf("nothing was installed: %w", err)
		}
		if sameSkillFiles(detail.Files, exported) {
			released = append(released, releasedTree{name: detail.Name, hash: detail.TreeHash, body: body})
		}
		skills = append(skills, pinned)
	}
	if len(content) > 0 {
		return manifest, nil, nil, fmt.Errorf("nothing was installed: the bundle export carries %d files that belong to no listed skill", len(content))
	}
	return manifest, skills, released, nil
}

func admitUnassessed(name string, files []skillshare.File, body string) error {
	findings := skillshare.Scan(body)
	for _, file := range files {
		if file.Path == discovery.SkillFileName {
			continue
		}
		if !utf8.Valid(file.Content) || bytes.IndexByte(file.Content, 0) >= 0 {
			return fmt.Errorf("the pinned %q has no recorded risk and %s is binary, so it cannot be scanned here", name, file.Path)
		}
		findings = append(findings, skillshare.Scan(string(file.Content))...)
	}
	verdict := skillshare.Assess(findings, skillshare.DefaultPolicy())
	if verdict.Blocked || skillshare.HasCritical(findings) {
		return fmt.Errorf("the pinned %q has no recorded risk and the local scan refuses it (score %d of threshold %d)", name, verdict.Score, verdict.Threshold)
	}
	fmt.Printf("Scan:    the recorded risk of the pinned %q is unknown, a newer release exists. Local scan score %d of threshold %d\n", name, verdict.Score, verdict.Threshold)
	return nil
}

func installBundle(ctx context.Context, registry bundleRegistry, ref string, targets []installTarget, force, dryRun bool) error {
	id, err := resolveBundleID(ctx, registry, ref)
	if err != nil {
		return err
	}
	files, err := registry.ExportBundle(ctx, id)
	if err != nil {
		return fmt.Errorf("export bundle %q: %w", ref, err)
	}
	manifest, skills, released, err := bundleSkills(ctx, registry, files)
	if err != nil {
		return err
	}
	if len(skills) == 0 {
		return fmt.Errorf("bundle %q holds no skills to install", manifest.Name)
	}
	denied, err := registry.ListDeniedSkills(ctx)
	if err != nil {
		return fmt.Errorf("cannot confirm that no skill in %q was withdrawn by your administrator, so nothing was installed (%w)", manifest.Name, err)
	}
	for _, skill := range skills {
		if err := skillshare.AdmitInstall(skill.Name, skill.ContentHash, skill.Body, denied); err != nil {
			return fmt.Errorf("nothing was installed: %w", err)
		}
		if err := skillshare.AdmitInstall(skill.Name, skill.TreeHash, skill.Body, denied); err != nil {
			return fmt.Errorf("nothing was installed: %w", err)
		}
	}

	for _, tree := range released {
		if err := skillshare.AdmitInstall(tree.name, tree.hash, tree.body, denied); err != nil {
			return fmt.Errorf("nothing was installed: %w", err)
		}
	}

	fmt.Printf("Bundle:  %s (v%d, %d skills)\n", manifest.Name, manifest.Version, len(skills))
	if len(manifest.NeededConnectors) > 0 {
		fmt.Printf("Needs:   %s\n", strings.Join(manifest.NeededConnectors, ", "))
	}
	var failures []error
	for _, skill := range skills {
		printRiskVerdict(skill.Risk)
		if err := installSharedSkill(ctx, registry, skill, targets, force, dryRun); err != nil {
			failures = append(failures, fmt.Errorf("%s: %w", skill.Name, err))
		}
	}
	if len(failures) > 0 {
		return fmt.Errorf("%d of %d skills were not installed: %w", len(failures), len(skills), errors.Join(failures...))
	}
	return nil
}

type installTarget struct {
	client string
	dir    string
}

// installTargets resolves which clients to write into.
//
// A detected client with no skills directory is NAMED, with the alternative
// that actually works for it. Silently skipping would leave someone believing
// Cursor had the skill; failing outright would be unhelpful when claude-code is
// also present and did get it.
func installTargets(clientName string, scope agent.Scope) ([]installTarget, error) {
	var out []installTarget
	var withoutSkills []string

	for _, w := range agent.AllWriters() {
		if clientName != "all" && w.Name() != clientName {
			continue
		}
		if clientName == "all" && !w.Detect() {
			continue
		}
		sw, ok := w.(agent.SkillsWriter)
		if !ok {
			withoutSkills = append(withoutSkills, w.Name())
			continue
		}
		dir, err := sw.SkillsDir(scope)
		if err != nil {
			return nil, err
		}
		out = append(out, installTarget{client: w.Name(), dir: dir})
	}

	for _, name := range withoutSkills {
		fmt.Fprintf(os.Stderr,
			"%s has no skills directory — connect it to Telara's MCP server and use "+
				"telara_skill_load instead of installing to disk.\n", name)
	}
	if len(out) == 0 && clientName != "all" && len(withoutSkills) == 0 {
		return nil, fmt.Errorf("unknown client %q", clientName)
	}
	return out, nil
}

// parseSkillScope is deliberately NOT cmd/install.go's parseInstallScope.
//
// That one accepts global|managed, because an MCP config can be deployed by an
// enterprise administrator. Skills accept global|project instead: a skill is
// workspace-shaped (a project can reasonably carry its own runbook) and there
// is no managed skills directory to write to. Same word, different axis.
func parseSkillScope(name string) (agent.Scope, error) {
	switch strings.ToLower(strings.TrimSpace(name)) {
	case "global", "":
		return agent.ScopeGlobal, nil
	case "project":
		return agent.ScopeProject, nil
	default:
		return 0, fmt.Errorf("scope must be 'global' or 'project', got %q", name)
	}
}

// printRiskVerdict shows what the SERVER recorded.
//
// Printed on share and on install alike. The CLI used to discard this entirely,
// so an author never saw the warn-level findings that did not block — the ones
// worth acting on before somebody else loads the skill.
func printRiskVerdict(v *api.RiskVerdict) {
	if v == nil {
		return
	}
	fmt.Printf("Scan:    score %d of threshold %d", v.Score, v.Threshold)
	if v.PolicyVersion != "" {
		fmt.Printf(" (%s)", v.PolicyVersion)
	}
	fmt.Println()
	for _, fr := range v.FiredRules {
		marker := " "
		if fr.Severity == "critical" {
			marker = "!"
		}
		fmt.Printf("  %s %s %s line %d (%s, %d pts) — %s\n",
			marker, fr.RuleID, fr.Name, fr.Line, fr.Severity, fr.Points, fr.Explanation)
	}
}

// authedClient returns an API client for the pinned scan endpoint.
func authedClient() (*api.Client, error) {
	endpoint := config.ScanSubmitEndpoint()
	token, err := auth.LoadToken(endpoint)
	if err != nil {
		return nil, fmt.Errorf("not logged in — run: telara login --token <tlrc_...>")
	}
	return api.NewClient(endpoint, token), nil
}

func runSkillRequest(cmd *cobra.Command, args []string) error {
	client, err := authedClient()
	if err != nil {
		return err
	}
	reason, _ := cmd.Flags().GetString("reason")
	hash, _ := cmd.Flags().GetString("hash")

	ctx, cancel := context.WithTimeout(cmd.Context(), 30*time.Second)
	defer cancel()
	id, err := client.RequestSkill(ctx, args[0], hash, reason)
	if err != nil {
		return fmt.Errorf("request %q: %w", args[0], err)
	}
	fmt.Printf("Requested %q (%s).\n", args[0], id)
	fmt.Println("An administrator decides; you are not blocked from using anything you already have.")
	return nil
}

func runSkillRequests(cmd *cobra.Command, args []string) error {
	client, err := authedClient()
	if err != nil {
		return err
	}
	all, _ := cmd.Flags().GetBool("all")

	ctx, cancel := context.WithTimeout(cmd.Context(), 30*time.Second)
	defer cancel()
	requests, err := client.ListSkillRequests(ctx, all)
	if err != nil {
		return fmt.Errorf("list skill requests: %w", err)
	}
	if len(requests) == 0 {
		fmt.Println("No skill requests.")
		return nil
	}
	for _, r := range requests {
		fmt.Printf("  %-38s %-28s %-10s %s\n", r.RequestID, r.SkillName, r.State, r.RequestedBy)
		if r.Reason != "" {
			fmt.Printf("      reason: %s\n", r.Reason)
		}
		if r.ResolutionNote != "" {
			fmt.Printf("      decided by %s: %s\n", r.ResolvedBy, r.ResolutionNote)
		}
	}
	return nil
}

func runSkillPending(cmd *cobra.Command, args []string) error {
	client, err := authedClient()
	if err != nil {
		return err
	}
	ctx, cancel := context.WithTimeout(cmd.Context(), 30*time.Second)
	defer cancel()
	skills, err := client.ListPendingSkills(ctx)
	if err != nil {
		return fmt.Errorf("list pending skills: %w", err)
	}
	if len(skills) == 0 {
		fmt.Println("Nothing is waiting for approval.")
		return nil
	}
	fmt.Printf("%d skill(s) awaiting tenant-wide approval:\n\n", len(skills))
	for _, s := range skills {
		fmt.Printf("  %-30s v%d  %d of %d approvals\n", s.Name, s.Version, s.ApprovalsRecorded, s.ApprovalsRequired)
		fmt.Printf("      id:     %s\n", s.SkillID)
		fmt.Printf("      from:   %s\n", s.SharedBy)
		// The hash is printed because it is what the decision attaches to. A
		// reviewer approving by name alone cannot tell a superseded version from
		// the one they read.
		fmt.Printf("      bytes:  %s\n", s.ContentHash)
		fmt.Println()
	}
	fmt.Println("Read one before deciding:  telara skill install <name> --dry-run")
	fmt.Println("Then:                      telara skill approve <id> --version <n>")
	return nil
}

// validateSkillDecisionFlags refuses the one combination that would decide
// blind.
//
// Skipping the prompt AND omitting the version would apply the decision to
// whatever happens to be pending at the moment the script runs. Approval
// attaches to CONTENT, so that is not a convenience — it is a race in which an
// author can supersede a skill between a reviewer reading it and a scheduled
// job approving something nobody saw.
func validateSkillDecisionFlags(version int, assumeYes bool) error {
	if assumeYes && version <= 0 {
		return fmt.Errorf("--yes requires --version: a decision made without a prompt must name the bytes it applies to")
	}
	return nil
}

// runSkillDecision records an approval or a rejection.
//
// The version is what the decision attaches to, so it is either given
// explicitly or confirmed interactively against what the queue currently holds.
// It is never silently resolved: if the author supersedes the skill between a
// reviewer reading it and deciding, a version-less approval would land on bytes
// nobody reviewed.
func runSkillDecision(cmd *cobra.Command, args []string, approve bool) error {
	skillID := args[0]
	version, _ := cmd.Flags().GetInt("version")
	note, _ := cmd.Flags().GetString("note")
	assumeYes, _ := cmd.Flags().GetBool("yes")

	verb := "Approve"
	if !approve {
		verb = "Reject"
	}

	// Checked BEFORE authenticating, so the refusal does not depend on being
	// logged in and can be exercised without a server.
	if err := validateSkillDecisionFlags(version, assumeYes); err != nil {
		return err
	}

	client, err := authedClient()
	if err != nil {
		return err
	}

	ctx, cancel := context.WithTimeout(cmd.Context(), 30*time.Second)
	defer cancel()

	if version <= 0 {
		// Resolve from the queue, then SHOW what is about to be decided and ask.
		// This is ergonomics, not a shortcut: the reviewer still sees and
		// confirms the exact version and hash.
		pending, lerr := client.ListPendingSkills(ctx)
		if lerr != nil {
			return fmt.Errorf("look up the pending version: %w", lerr)
		}
		var match *api.PendingSkill
		for i := range pending {
			if pending[i].SkillID == skillID {
				match = &pending[i]
				break
			}
		}
		if match == nil {
			return fmt.Errorf("%s is not awaiting approval; run `telara skill pending` to see what is", skillID)
		}
		fmt.Printf("%s %q v%d\n", verb, match.Name, match.Version)
		fmt.Printf("  from:  %s\n", match.SharedBy)
		fmt.Printf("  bytes: %s\n", match.ContentHash)
		if approve {
			fmt.Println("  This publishes it to everyone in the tenant.")
		}
		if !confirm(verb+"?", false) {
			fmt.Println("Nothing was recorded.")
			return nil
		}
		version = match.Version
	}

	result, err := client.ApproveSkill(ctx, skillID, version, approve, note)
	if err != nil {
		// Self-approval, a stale version and a non-tenant audience all arrive
		// here with an actionable message from the server. Passing it through
		// verbatim is the point — "approval refused" alone tells a reviewer
		// nothing about which of those it was.
		return fmt.Errorf("record decision: %w", err)
	}

	if !approve {
		fmt.Printf("Rejected. %s keeps the skill; it simply does not reach the tenant.\n", skillID)
		return nil
	}
	if result.Published {
		fmt.Printf("Approved and PUBLISHED. %s is now loadable by everyone in the tenant.\n", skillID)
		return nil
	}
	fmt.Printf("Approved (%d of %d). Still pending until quorum is met.\n",
		result.ApprovalsRecorded, result.ApprovalsRequired)
	return nil
}

func runSkillAdoption(cmd *cobra.Command, args []string) error {
	client, err := authedClient()
	if err != nil {
		return err
	}
	minInstalls, _ := cmd.Flags().GetInt("min-installs")
	includeShared, _ := cmd.Flags().GetBool("include-shared")

	ctx, cancel := context.WithTimeout(cmd.Context(), 60*time.Second)
	defer cancel()
	report, err := client.ListSkillAdoption(ctx, minInstalls, includeShared)
	if err != nil {
		return fmt.Errorf("read skill adoption: %w", err)
	}

	if len(report.Skills) == 0 {
		// The denominator is printed even when nothing qualifies, because the
		// two reasons for an empty report need different responses: nobody has
		// copied anything, versus no machine has enrolled and there is nothing
		// to report FROM.
		fmt.Printf("No skill is installed on %d or more of the %d machines reporting.\n",
			report.MinInstallsApplied, report.TotalDevicesReporting)
		if report.TotalDevicesReporting == 0 {
			fmt.Println("No machine has run `telara scan` yet, so the estate has nothing to count.")
		}
		return nil
	}

	fmt.Printf("Skills installed on %d+ of %d reporting machines:\n\n",
		report.MinInstallsApplied, report.TotalDevicesReporting)
	for _, s := range report.Skills {
		fmt.Printf("  %-30s %d machines", s.SkillName, s.InstallCount)
		if s.PrincipalCount != nil {
			fmt.Printf("  %d people", *s.PrincipalCount)
		} else {
			// Never printed as 0. An unrecorded principal count and a real zero
			// mean opposite things to somebody deciding whether to promote.
			fmt.Printf("  (people: not recorded)")
		}
		fmt.Println()
		if s.Description != "" {
			fmt.Printf("      %s\n", s.Description)
		}
		fmt.Printf("      %s\n", s.ContentHash)
		if s.NameVariantCount > 0 {
			fmt.Printf("      %d other version(s) of this name exist — the true reach is split across them\n",
				s.NameVariantCount)
		}
		if s.HasExecutable {
			fmt.Println("      ships a runnable script")
		}
		if s.Denied {
			fmt.Println("      ON THE DENY LIST and still spreading — enforcement is not reaching these machines")
		}
		if s.AlreadyShared {
			fmt.Printf("      already in the registry (%s) as %s\n", s.SharedApprovalState, s.SharedSkillID)
		}
		fmt.Println()
	}
	if !includeShared {
		fmt.Println("Skills already in the registry are hidden; pass --include-shared to see them.")
	}
	return nil
}

func runSkillResolve(cmd *cobra.Command, args []string) error {
	grant, _ := cmd.Flags().GetBool("grant")
	decline, _ := cmd.Flags().GetBool("decline")
	// Never defaulted. Defaulting would grant or decline something on the
	// reviewer's behalf, which is the one thing a review command must not do.
	if grant == decline {
		return fmt.Errorf("pass exactly one of --grant or --decline")
	}
	client, err := authedClient()
	if err != nil {
		return err
	}
	note, _ := cmd.Flags().GetString("note")

	ctx, cancel := context.WithTimeout(cmd.Context(), 30*time.Second)
	defer cancel()
	if err := client.ResolveSkillRequest(ctx, args[0], grant, note); err != nil {
		return fmt.Errorf("resolve %s: %w", args[0], err)
	}
	if grant {
		fmt.Printf("Granted %s.\n", args[0])
		fmt.Println("This records the decision. Publish or reinstate the skill as a separate step.")
	} else {
		fmt.Printf("Declined %s.\n", args[0])
	}
	return nil
}

type assignmentRegistry interface {
	ListMySkillAssignments(ctx context.Context) ([]api.SkillAssignment, error)
	GetSharedSkill(ctx context.Context, idOrName string) (*api.SharedSkillDetail, error)
	ListDeniedSkills(ctx context.Context) ([]skillshare.DeniedSkill, error)
	ReportSkillAssignmentStates(ctx context.Context, deviceKey string, states []api.SkillAssignmentState) error
}

func runSkillSync(cmd *cobra.Command, args []string) error {
	clientName, _ := cmd.Flags().GetString("client")
	endpoint := config.ScanSubmitEndpoint()
	token, err := auth.LoadToken(endpoint)
	if err != nil {
		return fmt.Errorf("not logged in — run: telara login --token <tlrc_...>")
	}
	targets, err := installTargets(clientName, agent.ScopeGlobal)
	if err != nil {
		return err
	}
	if len(targets) == 0 {
		return fmt.Errorf("no agent client with a skills directory was detected")
	}
	home, err := os.UserHomeDir()
	if err != nil {
		return fmt.Errorf("resolve home directory: %w", err)
	}
	ctx, cancel := context.WithTimeout(cmd.Context(), 10*time.Minute)
	defer cancel()
	return syncAssignedSkills(ctx, api.NewClient(endpoint, token), home, targets)
}

func syncAssignedSkills(ctx context.Context, registry assignmentRegistry, home string, targets []installTarget) error {
	assigned, err := registry.ListMySkillAssignments(ctx)
	if err != nil {
		return fmt.Errorf("list your assigned skills: %w", err)
	}
	denied, err := registry.ListDeniedSkills(ctx)
	if err != nil {
		return fmt.Errorf("cannot confirm which skills were withdrawn, so nothing was changed: %w", err)
	}
	record, err := skillshare.LoadAssignedSkills(home)
	if err != nil {
		return err
	}

	var states []api.SkillAssignmentState
	var failures []error
	current := map[string]bool{}
	for _, item := range assigned {
		current[item.ItemID] = true
		state, err := installAssignedSkill(ctx, registry, record, item, targets, denied)
		if err != nil {
			failures = append(failures, fmt.Errorf("%s: %w", item.Name, err))
		}
		states = append(states, api.SkillAssignmentState{ItemID: item.ItemID, State: state, TreeHash: item.TreeHash})
	}
	for id, item := range record.Items {
		if current[id] {
			continue
		}
		removed, kept, err := skillshare.RemoveUnassigned(item)
		for _, dir := range removed {
			fmt.Printf("Removed %s\n", dir)
		}
		for _, dir := range kept {
			fmt.Printf("Kept %s, which was changed on this machine. Delete it yourself if you no longer want it.\n", dir)
		}
		if err != nil {
			failures = append(failures, fmt.Errorf("remove %s: %w", item.Name, err))
			continue
		}
		delete(record.Items, id)
	}
	if err := skillshare.SaveAssignedSkills(home, record); err != nil {
		return fmt.Errorf("record the assigned skills: %w", err)
	}
	if len(states) > 0 {
		if err := registry.ReportSkillAssignmentStates(ctx, record.DeviceKey, states); err != nil {
			failures = append(failures, fmt.Errorf("report what this machine installed: %w", err))
		}
	}
	return errors.Join(failures...)
}

func installAssignedSkill(ctx context.Context, registry assignmentRegistry, record skillshare.AssignedSkills, item api.SkillAssignment, targets []installTarget, denied []skillshare.DeniedSkill) (string, error) {
	if item.ItemType != "skill" {
		how := "telara tap pull"
		if item.ItemType == "bundle" {
			how = "telara skill install --bundle " + item.ItemID
		}
		return "failed", fmt.Errorf("assigned %ss are not installed by skill sync, install it with %s", item.ItemType, how)
	}
	detail, err := registry.GetSharedSkill(ctx, item.ItemID)
	if err != nil {
		return "failed", err
	}
	if detail.ContentHash != item.ContentHash {
		return "failed", fmt.Errorf("the released version changed during the sync, run it again")
	}
	if err := errors.Join(
		skillshare.AdmitInstall(detail.Name, detail.ContentHash, detail.Body, denied),
		skillshare.AdmitInstall(detail.Name, detail.TreeHash, detail.Body, denied),
	); err != nil {
		return "not_accepted", err
	}
	previous := record.Items[item.ItemID]
	installed := skillshare.AssignedSkill{Name: detail.Name, Dirs: map[string]string{}}
	for dir, digest := range previous.Dirs {
		installed.Dirs[dir] = digest
	}
	for _, target := range targets {
		dir := filepath.Join(target.dir, detail.Name)
		digest, digestErr := skillshare.DirDigest(dir)
		untouched := digestErr == nil && previous.Dirs[dir] == digest
		if len(detail.Files) > 0 {
			_, err = skillshare.WriteSkillTree(target.dir, detail.Name, detail.Files, detail.ContentHash, detail.TreeHash, untouched)
		} else {
			_, err = skillshare.WriteSkill(target.dir, detail.Name, detail.Body, detail.ContentHash, untouched)
		}
		if err != nil {
			var changed *skillshare.ErrLocalModification
			if errors.As(err, &changed) {
				return "conflict", err
			}
			return "failed", err
		}
		written, err := skillshare.DirDigest(dir)
		if err != nil {
			return "failed", err
		}
		installed.Dirs[dir] = written
		record.Items[item.ItemID] = installed
		fmt.Printf("Installed %s -> %s\n", target.client, dir)
	}
	return "delivered", nil
}
