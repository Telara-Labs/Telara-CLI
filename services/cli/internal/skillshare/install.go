package skillshare

// install.go is the write side of skill sharing (TENG-2720).
//
// share.go reads a local skill and uploads it; this takes an approved registry
// entry and puts it on disk. The two are deliberately symmetric about the
// content hash: share computes it, install VERIFIES it, and the equality
// between them is what lets the AI estate join an installed skill to the entry
// somebody reviewed and approved.
//
// A skill is instruction text the agent loads and obeys. Writing one to disk is
// therefore not a file copy — it is granting something authority inside every
// future session in this workspace. Everything below is shaped by that.

import (
	"bytes"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"runtime"
	"strings"

	"gitlab.com/telara-labs/telara-cli/services/cli/internal/discovery"
)

// InstallResult describes what WriteSkill did, for the command layer to print.
type InstallResult struct {
	Path        string
	Overwrote   bool
	ContentHash string
}

// ErrLocalModification is returned when the on-disk skill differs from every
// version the registry knows about, so overwriting would destroy local edits.
type ErrLocalModification struct {
	Path string
}

func (e *ErrLocalModification) Error() string {
	return fmt.Sprintf("%s has local modifications that are not in the registry", e.Path)
}

// WriteSkill installs one skill into root/<name>/SKILL.md.
//
// Refuses, in this order, before anything touches the filesystem:
//  1. a body whose sha256 disagrees with the hash the registry advertised
//  2. a body that trips a CRITICAL scan rule
//  3. an existing local file that differs from what we are about to write,
//     unless force
func WriteSkill(root, name, body, contentHash string, force bool) (*InstallResult, error) {
	if strings.TrimSpace(name) == "" {
		return nil, fmt.Errorf("skill name is required")
	}
	// A name is about to become a directory. Anything path-shaped in it would
	// let a registry entry decide where on the filesystem it lands.
	if name != filepath.Base(name) || strings.ContainsAny(name, `/\`) || strings.HasPrefix(name, ".") {
		return nil, fmt.Errorf("refusing to install skill with unsafe name %q", name)
	}
	if strings.TrimSpace(body) == "" {
		return nil, fmt.Errorf("skill %q has an empty body", name)
	}

	// 1. HASH VERIFICATION, before the bytes go anywhere.
	//
	// content_hash is what the approver approved and what `telara scan` reports
	// for an installed file. Writing bytes that hash differently would break
	// that join silently: the estate would show an installed skill matching no
	// approved entry, and nobody could tell whether it had been tampered with
	// in transit or merely mis-recorded.
	actual := ContentHash(body)
	if contentHash != "" && actual != contentHash {
		return nil, fmt.Errorf(
			"content hash mismatch for %q: registry advertised %s, received bytes hash to %s — "+
				"refusing to install", name, contentHash, actual)
	}

	// 2. LOCAL RE-SCAN.
	//
	// The server already refused to store anything that trips the policy, so
	// this should never fire. It runs anyway because it is the last check that
	// happens on the user's own machine, with no trust in the network path or
	// in the endpoint being the one we think it is.
	verdict := LocalVerdict(body)
	var critical []string
	for _, f := range verdict.FiredRules {
		if f.Severity == SeverityCritical {
			critical = append(critical, fmt.Sprintf("%s %s (%d occurrence(s))", f.RuleID, f.Name, f.Occurrences))
		}
	}
	if len(critical) > 0 {
		return nil, fmt.Errorf(
			"refusing to install %q: the received body trips %s. "+
				"The server should never have served this — report it before using this skill",
			name, strings.Join(critical, ", "))
	}

	dir := filepath.Join(root, name)
	path := filepath.Join(dir, discovery.SkillFileName)

	// 3. NO SILENT CLOBBER.
	existing, err := os.ReadFile(path)
	overwrote := false
	switch {
	case err == nil:
		overwrote = true
		if string(existing) == body {
			// Already exactly this. Nothing to do, and reporting it as an
			// install would misdescribe what happened.
			return &InstallResult{Path: path, Overwrote: false, ContentHash: actual}, nil
		}
		if !force {
			return nil, &ErrLocalModification{Path: path}
		}
	case !os.IsNotExist(err):
		return nil, fmt.Errorf("read existing skill at %s: %w", path, err)
	}

	if err := os.MkdirAll(dir, 0o755); err != nil {
		return nil, fmt.Errorf("create skill directory %s: %w", dir, err)
	}

	// Atomic: a crash mid-write must not leave a half-written SKILL.md that an
	// agent would still load and follow.
	tmp, err := os.CreateTemp(dir, "."+discovery.SkillFileName+".*")
	if err != nil {
		return nil, fmt.Errorf("create temp file in %s: %w", dir, err)
	}
	tmpName := tmp.Name()
	defer os.Remove(tmpName) // no-op once the rename succeeds

	if _, err := tmp.WriteString(body); err != nil {
		tmp.Close()
		return nil, fmt.Errorf("write skill body: %w", err)
	}
	if err := tmp.Close(); err != nil {
		return nil, fmt.Errorf("close temp file: %w", err)
	}
	if err := os.Chmod(tmpName, 0o644); err != nil {
		return nil, fmt.Errorf("set skill file mode: %w", err)
	}
	if err := os.Rename(tmpName, path); err != nil {
		return nil, fmt.Errorf("install skill to %s: %w", path, err)
	}

	return &InstallResult{Path: path, Overwrote: overwrote, ContentHash: actual}, nil
}

func WriteSkillTree(root, name string, files []File, contentHash, treeHash string, force bool) (*InstallResult, error) {
	if strings.TrimSpace(name) == "" {
		return nil, fmt.Errorf("skill name is required")
	}
	if name != filepath.Base(name) || strings.ContainsAny(name, `/\`) || strings.HasPrefix(name, ".") {
		return nil, fmt.Errorf("refusing to install skill with unsafe name %q", name)
	}
	tree := make([]discovery.TreeFile, 0, len(files))
	body := ""
	for _, f := range files {
		tree = append(tree, discovery.TreeFile{Path: f.Path, Content: f.Content, Executable: f.Executable})
		if f.Path == discovery.SkillFileName {
			body = string(f.Content)
		}
	}
	actualTree, err := discovery.TreeHash(tree)
	if err != nil {
		return nil, fmt.Errorf("refusing to install %q: %w", name, err)
	}
	if actualTree != treeHash {
		return nil, fmt.Errorf("refusing to install %q: The files do not match the tree hash.", name)
	}
	actual := ContentHash(body)
	if contentHash != "" && actual != contentHash {
		return nil, fmt.Errorf("content hash mismatch for %q: registry advertised %s, received bytes hash to %s — "+
			"refusing to install", name, contentHash, actual)
	}
	var critical []string
	for _, f := range ScanSkill(Skill{Body: body, Files: tree}) {
		if f.Severity == SeverityCritical {
			critical = append(critical, fmt.Sprintf("%s %s in %s line %d", f.RuleID, f.Category, orSkillFile(f.Path), f.Line))
		}
	}
	if len(critical) > 0 {
		return nil, fmt.Errorf("refusing to install %q: the received files trip %s. "+
			"The server should never have served this — report it before using this skill",
			name, strings.Join(critical, ", "))
	}

	dir := filepath.Join(root, name)
	path := filepath.Join(dir, discovery.SkillFileName)
	overwrote := false
	if _, err := os.Lstat(dir); err == nil {
		overwrote = true
		if existing, rerr := discovery.ReadTree(dir); rerr == nil {
			if h, herr := discovery.TreeHash(existing); herr == nil && h == treeHash {
				return &InstallResult{Path: path, ContentHash: actual}, nil
			}
		}
		if !force {
			return nil, &ErrLocalModification{Path: dir}
		}
	} else if !os.IsNotExist(err) {
		return nil, fmt.Errorf("read existing skill at %s: %w", dir, err)
	}

	if err := os.MkdirAll(root, 0o755); err != nil {
		return nil, fmt.Errorf("create skill directory %s: %w", root, err)
	}
	staged, err := os.MkdirTemp(root, "."+name+".install-*")
	if err != nil {
		return nil, fmt.Errorf("create temp folder in %s: %w", root, err)
	}
	defer os.RemoveAll(staged)
	if err := os.Chmod(staged, 0o755); err != nil {
		return nil, fmt.Errorf("set skill folder mode: %w", err)
	}
	for _, f := range tree {
		target := filepath.Join(staged, filepath.FromSlash(f.Path))
		if err := os.MkdirAll(filepath.Dir(target), 0o755); err != nil {
			return nil, fmt.Errorf("create folder for %s: %w", f.Path, err)
		}
		mode := os.FileMode(0o644)
		if f.Executable {
			mode = 0o755
		}
		if err := os.WriteFile(target, f.Content, mode); err != nil {
			return nil, fmt.Errorf("write %s: %w", f.Path, err)
		}
		if err := os.Chmod(target, mode); err != nil {
			return nil, fmt.Errorf("set mode of %s: %w", f.Path, err)
		}
	}
	if err := verifyStaged(staged, tree); err != nil {
		return nil, err
	}

	previous := ""
	if overwrote {
		previous = staged + ".previous"
		if err := os.Rename(dir, previous); err != nil {
			return nil, fmt.Errorf("replace skill at %s: %w", dir, err)
		}
	}
	if err := os.Rename(staged, dir); err != nil {
		if previous != "" {
			if rerr := os.Rename(previous, dir); rerr != nil {
				return nil, fmt.Errorf("install skill to %s: %w; the previous folder is at %s", dir, err, previous)
			}
		}
		return nil, fmt.Errorf("install skill to %s: %w", dir, err)
	}
	if previous != "" {
		if err := os.RemoveAll(previous); err != nil {
			return nil, fmt.Errorf("installed, but the previous folder at %s could not be removed: %w", previous, err)
		}
	}
	return &InstallResult{Path: path, Overwrote: overwrote, ContentHash: actual}, nil
}

func verifyStaged(dir string, want []discovery.TreeFile) error {
	got, err := discovery.ReadTree(dir)
	if err != nil {
		return fmt.Errorf("verify installed files: %w", err)
	}
	byPath := make(map[string]discovery.TreeFile, len(got))
	for _, f := range got {
		byPath[f.Path] = f
	}
	if len(got) != len(want) {
		return fmt.Errorf("The files do not match the tree hash.")
	}
	for _, f := range want {
		written, ok := byPath[f.Path]
		if !ok || !bytes.Equal(written.Content, f.Content) || (runtime.GOOS != "windows" && written.Executable != f.Executable) {
			return fmt.Errorf("The files do not match the tree hash.")
		}
	}
	return nil
}

func orSkillFile(path string) string {
	if path == "" {
		return discovery.SkillFileName
	}
	return path
}

// ContentHash is the registry's hash encoding, shared by share and install.
//
// One function so the two sides cannot drift: a different encoding on either
// side would break the equality the estate join depends on, and would do it
// silently.
func ContentHash(body string) string {
	sum := sha256.Sum256([]byte(body))
	return "sha256:" + hex.EncodeToString(sum[:])
}

type AssignedSkill struct {
	Name string            `json:"name"`
	Dirs map[string]string `json:"dirs"`
}

type AssignedSkills struct {
	DeviceKey string                   `json:"device_key"`
	Items     map[string]AssignedSkill `json:"items"`
}

func assignedSkillsPath(homeDir string) string {
	return filepath.Join(homeDir, ".telara", "assigned-skills.json")
}

func LoadAssignedSkills(homeDir string) (AssignedSkills, error) {
	state := AssignedSkills{Items: map[string]AssignedSkill{}}
	raw, err := os.ReadFile(assignedSkillsPath(homeDir))
	switch {
	case errors.Is(err, fs.ErrNotExist):
	case err != nil:
		return state, fmt.Errorf("read the record of assigned skills: %w", err)
	default:
		if err := json.Unmarshal(raw, &state); err != nil {
			return state, fmt.Errorf("the record of assigned skills at %s is unreadable: %w", assignedSkillsPath(homeDir), err)
		}
		if state.Items == nil {
			state.Items = map[string]AssignedSkill{}
		}
	}
	if state.DeviceKey == "" {
		random := make([]byte, 16)
		if _, err := rand.Read(random); err != nil {
			return state, fmt.Errorf("create a device key: %w", err)
		}
		state.DeviceKey = hex.EncodeToString(random)
	}
	return state, nil
}

func SaveAssignedSkills(homeDir string, state AssignedSkills) error {
	raw, err := json.MarshalIndent(state, "", "  ")
	if err != nil {
		return err
	}
	path := assignedSkillsPath(homeDir)
	if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
		return err
	}
	temporary := path + ".tmp"
	if err := os.WriteFile(temporary, raw, 0o600); err != nil {
		return err
	}
	return os.Rename(temporary, path)
}

func DirDigest(dir string) (string, error) {
	digest := sha256.New()
	err := filepath.WalkDir(dir, func(path string, entry fs.DirEntry, err error) error {
		if err != nil || entry.IsDir() {
			return err
		}
		if !entry.Type().IsRegular() {
			return fmt.Errorf("%s is not a regular file", path)
		}
		body, err := os.ReadFile(path)
		if err != nil {
			return err
		}
		relative, err := filepath.Rel(dir, path)
		if err != nil {
			return err
		}
		fmt.Fprintf(digest, "%s\x00%d\x00", filepath.ToSlash(relative), len(body))
		digest.Write(body)
		return nil
	})
	if err != nil {
		return "", err
	}
	return hex.EncodeToString(digest.Sum(nil)), nil
}

func RemoveUnassigned(item AssignedSkill) (removed, kept []string, err error) {
	for dir, recorded := range item.Dirs {
		current, err := DirDigest(dir)
		if errors.Is(err, fs.ErrNotExist) {
			continue
		}
		if err != nil {
			return removed, kept, err
		}
		if current != recorded {
			kept = append(kept, dir)
			continue
		}
		if err := os.RemoveAll(dir); err != nil {
			return removed, kept, err
		}
		removed = append(removed, dir)
	}
	return removed, kept, nil
}
