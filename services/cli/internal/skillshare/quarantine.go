package skillshare

// quarantine.go enforces an admin's removal on this machine (TENG-2760).
//
// Revoking a skill stopped Telara SERVING it and did nothing about the copy
// already on disk, which keeps loading forever. For instruction text an agent
// reads and obeys, that made removal advisory: the thing an admin removed was
// still running everywhere it had been installed.
//
// QUARANTINE, NOT DELETE. The skill is moved out of the load path rather than
// destroyed. That is not squeamishness — this control also covers skills a user
// WROTE THEMSELVES and never shared, because an admin can remove anything
// deployed in the tenant, and deleting those destroys an employee's own work.
// Moving stops it loading, which is the entire security goal, while remaining
// reversible if the removal was a mistake and leaving the person evidence of
// what happened and how to ask for it back.
//
// This is the one place the CLI writes outside its own config. `telara scan`
// otherwise reports that a skill EXISTS and never its body; enforcement makes
// it an agent that moves files on somebody's machine, which the command says
// out loud rather than doing quietly.

import (
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"time"

	"gitlab.com/telara-labs/telara-cli/services/cli/internal/discovery"
)

// DeniedSkill is one active removal, as the server reports it.
type DeniedSkill struct {
	ContentHash string `json:"content_hash"`
	SkillName   string `json:"skill_name,omitempty"`
	Reason      string `json:"reason,omitempty"`
	DeniedBy    string `json:"denied_by,omitempty"`
	DeniedAt    string `json:"denied_at,omitempty"`
}

// QuarantineAction records one enforcement, for the operator and for the report.
type QuarantineAction struct {
	SkillName   string `json:"skillName"`
	ContentHash string `json:"contentHash"`
	From        string `json:"from"`
	To          string `json:"to"`
	Reason      string `json:"reason,omitempty"`
	// Retained is where the original bytes were kept when the skill could not be
	// renamed into place (a different filesystem). Empty after a plain move.
	Retained string `json:"retained,omitempty"`
}

// QuarantineRoot is where withdrawn skills go.
//
// Under ~/.telara rather than beside the skills directory on purpose: anything
// left inside a client's skills root risks being re-discovered as a skill, and
// the point is to take it OUT of every load path, not to rename it in place.
func QuarantineRoot(homeDir string) string {
	return filepath.Join(homeDir, ".telara", "quarantine", "skills")
}

// Enforce quarantines every installed skill whose content hash appears in the
// tenant's deny list.
//
// Matching is by CONTENT HASH ONLY. An admin refused specific bytes, and a name
// match would quarantine an unrelated skill somebody happens to have named the
// same thing — expensive, because this moves real files. The tradeoff is stated
// rather than hidden: editing one byte produces a different hash and escapes
// the entry. That copy is not invisible, though — its hash then matches no
// approved entry, which is exactly the drift the estate already surfaces.
func Enforce(homeDir string, denied []DeniedSkill) ([]QuarantineAction, error) {
	if len(denied) == 0 {
		return nil, nil
	}
	byHash := make(map[string]DeniedSkill, len(denied))
	for _, d := range denied {
		if h := strings.TrimSpace(d.ContentHash); h != "" {
			byHash[h] = d
		}
	}
	if len(byHash) == 0 {
		return nil, nil
	}

	var actions []QuarantineAction
	var failures []string

	// The roots come from discovery's own definition, so enforcement can only
	// ever reach a directory discovery already considers a skill root. A deny
	// entry names a HASH, never a path, so nothing the server sends can steer
	// this somewhere else.
	for _, root := range discovery.SkillRoots() {
		if _, err := os.Stat(root); err != nil {
			// An absent root is the ordinary case on most machines.
			continue
		}
		walkErr := filepath.WalkDir(root, func(path string, entry fs.DirEntry, walkErr error) error {
			if walkErr != nil {
				failures = append(failures, walkErr.Error())
				if entry != nil && entry.IsDir() {
					return fs.SkipDir
				}
				return nil
			}
			if entry.IsDir() || entry.Name() != discovery.SkillFileName {
				return nil
			}
			raw, err := os.ReadFile(path)
			if err != nil {
				failures = append(failures, err.Error())
				return nil
			}
			denial, denied := denialFor(byHash, filepath.Dir(path), raw)
			if !denied {
				return nil
			}
			action, qerr := quarantineSkillDir(homeDir, root, filepath.Dir(path), denial)
			if qerr != nil {
				failures = append(failures, qerr.Error())
				return nil
			}
			if action != nil {
				actions = append(actions, *action)
			}
			return fs.SkipDir
		})
		if walkErr != nil {
			failures = append(failures, walkErr.Error())
		}
	}
	installed, installedFailures := enforceInstalled(homeDir, byHash)
	actions = append(actions, installed...)
	failures = append(failures, installedFailures...)

	if len(failures) > 0 {
		return actions, fmt.Errorf("quarantine incomplete: %s", strings.Join(failures, "; "))
	}
	return actions, nil
}

func denialFor(byHash map[string]DeniedSkill, dir string, skillFile []byte) (DeniedSkill, bool) {
	if denial, ok := byHash[ContentHash(string(skillFile))]; ok {
		return denial, true
	}
	tree, ok := discovery.SkillTreeHash(dir)
	if !ok {
		return DeniedSkill{}, false
	}
	denial, ok := byHash[tree]
	return denial, ok
}

func enforceInstalled(homeDir string, byHash map[string]DeniedSkill) ([]QuarantineAction, []string) {
	record, err := LoadAssignedSkills(homeDir)
	if err != nil {
		return nil, []string{err.Error()}
	}
	var dirs []string
	for _, item := range record.Items {
		for dir := range item.Dirs {
			dirs = append(dirs, dir)
		}
	}
	sort.Strings(dirs)
	var actions []QuarantineAction
	var failures []string
	for _, dir := range dirs {
		raw, err := os.ReadFile(filepath.Join(dir, discovery.SkillFileName))
		if errors.Is(err, fs.ErrNotExist) {
			continue
		}
		if err != nil {
			failures = append(failures, err.Error())
			continue
		}
		denial, denied := denialFor(byHash, dir, raw)
		if !denied {
			continue
		}
		action, err := quarantineSkillDir(homeDir, filepath.Dir(dir), dir, denial)
		if err != nil {
			failures = append(failures, err.Error())
			continue
		}
		if action != nil {
			actions = append(actions, *action)
		}
	}
	return actions, failures
}

// installedSkillHash reads one installed skill's content hash.
//
// Computed here rather than taken from the discovery report so enforcement acts
// on what is on disk RIGHT NOW. A report built moments earlier is a description
// of the past, and this moves files.
func installedSkillHash(root, name string) (string, bool) {
	raw, err := os.ReadFile(filepath.Join(root, name, discovery.SkillFileName))
	if err != nil {
		return "", false
	}
	return ContentHash(string(raw)), true
}

// quarantineOne moves a single skill directory out of the load path.
func quarantineOne(homeDir, root, name string, entry DeniedSkill) (*QuarantineAction, error) {
	// Refuse anything path-shaped before touching the filesystem. The name comes
	// from a directory we enumerated rather than from the server, but this is
	// the operation that moves files, so it re-checks rather than trusting a
	// caller — the same reasoning as the install path.
	if name != filepath.Base(name) || strings.ContainsAny(name, `/\`) || strings.HasPrefix(name, ".") {
		return nil, fmt.Errorf("refusing to quarantine unsafe skill name %q", name)
	}
	return quarantineSkillDir(homeDir, root, filepath.Join(root, name), entry)
}

// quarantineSkillDir moves a discovered skill directory, including a nested
// package such as .codex/skills/.system/imagegen. The path is always derived
// from the local filesystem walk, never supplied by the server.
func quarantineSkillDir(homeDir, root, from string, entry DeniedSkill) (*QuarantineAction, error) {
	name := filepath.Base(from)
	if name == "." || name == string(filepath.Separator) || strings.HasPrefix(name, ".") {
		return nil, fmt.Errorf("refusing to quarantine unsafe skill path %q", from)
	}
	rel, err := filepath.Rel(root, from)
	if err != nil || rel == "." || strings.HasPrefix(rel, ".."+string(filepath.Separator)) || rel == ".." {
		return nil, fmt.Errorf("refusing to quarantine %q outside %s", from, root)
	}

	// Confirm the directory really sits under the root we enumerated. A symlink
	// pointing elsewhere must not turn enforcement into a way to move arbitrary
	// directories.
	realRoot, err := filepath.EvalSymlinks(root)
	if err != nil {
		return nil, fmt.Errorf("resolve skills root: %w", err)
	}
	realFrom, err := filepath.EvalSymlinks(from)
	if err != nil {
		if os.IsNotExist(err) {
			return nil, nil
		}
		return nil, fmt.Errorf("resolve skill directory: %w", err)
	}
	if !strings.HasPrefix(realFrom, realRoot+string(os.PathSeparator)) {
		return nil, fmt.Errorf("refusing to quarantine %q: it resolves outside %s", name, realRoot)
	}

	// Timestamped so repeated removals of a re-created skill each keep their
	// evidence instead of overwriting the previous one.
	//
	// The collision suffix is load-bearing, not defensive padding: a user who
	// re-creates a withdrawn skill and scans again within the same second would
	// otherwise produce the same destination, and renaming onto an existing
	// non-empty directory FAILS — so the enforcement would silently not happen
	// and the skill would stay in the load path. Which is precisely the case
	// this control exists for.
	base := filepath.Join(QuarantineRoot(homeDir),
		fmt.Sprintf("%s-%s", name, time.Now().UTC().Format("20060102T150405Z")))
	if err := os.MkdirAll(filepath.Dir(base), 0o700); err != nil {
		return nil, fmt.Errorf("create quarantine directory: %w", err)
	}
	to := base
	for i := 2; ; i++ {
		if _, err := os.Lstat(to); os.IsNotExist(err) {
			break
		}
		if i > 100 {
			return nil, fmt.Errorf("quarantine destination %s is occupied", base)
		}
		to = fmt.Sprintf("%s-%d", base, i)
	}
	retained, err := moveDir(from, to, root)
	if err != nil {
		return nil, fmt.Errorf("move skill to quarantine: %w", err)
	}

	if err := os.WriteFile(filepath.Join(to, "REMOVED.md"),
		[]byte(removalNote(name, entry, retained)), 0o644); err != nil {
		// The move already happened and is the part that matters. A missing
		// note is worse than useless silence, so report it rather than
		// pretending the enforcement was clean.
		return nil, fmt.Errorf("write removal note: %w", err)
	}

	// The origin record is what a reinstate reads (TENG-3921). Written after
	// the note so a quarantine that has one is complete.
	if err := writeOrigin(to, originRecord{SkillName: name, ContentHash: entry.ContentHash, From: from, Root: root, Retained: retained}); err != nil {
		return nil, fmt.Errorf("write origin record: %w", err)
	}

	return &QuarantineAction{
		SkillName: name, ContentHash: entry.ContentHash,
		From: from, To: to, Reason: entry.Reason, Retained: retained,
	}, nil
}

// removalNote is what the person whose skill was moved actually reads.
//
// It has to answer three questions or it reads as the tool malfunctioning:
// what happened, who decided, and what to do about it. A removal with no
// explanation invites re-creating the file, which is how enforcement turns into
// a loop nobody understands.
func removalNote(name string, entry DeniedSkill, retained string) string {
	var b strings.Builder
	b.WriteString("# " + name + " was removed by your administrator\n\n")
	b.WriteString("This skill is no longer active. It was moved here so your agent stops\n")
	b.WriteString("loading it. Nothing was deleted — the original content is in this folder.\n\n")
	if entry.Reason != "" {
		b.WriteString("## Reason\n\n" + entry.Reason + "\n\n")
	}
	if entry.DeniedBy != "" {
		b.WriteString("Removed by: " + entry.DeniedBy + "\n")
	}
	if entry.DeniedAt != "" {
		b.WriteString("Removed at: " + entry.DeniedAt + "\n")
	}
	if entry.ContentHash != "" {
		b.WriteString("Content hash: " + entry.ContentHash + "\n")
	}
	if retained != "" {
		b.WriteString("\nThe original files were left at " + retained + " because they\n")
		b.WriteString("are on a different disk. They no longer load. Delete them when you choose.\n")
	}
	b.WriteString("\n## If you still need it\n\n")
	b.WriteString("Ask an administrator to reinstate it. Removals are kept as records\n")
	b.WriteString("precisely so a skill can be requested back.\n\n")
	b.WriteString("Re-creating the file will not restore it: the next scan will move it\n")
	b.WriteString("here again, and repeated re-creation is visible to your administrator.\n")
	return b.String()
}
