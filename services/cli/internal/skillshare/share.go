package skillshare

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"path/filepath"
	"strings"
	"unicode/utf8"

	"gitlab.com/telara-labs/telara-cli/services/cli/internal/discovery"
)

// share.go builds what a `telara skill share` actually sends.
//
// The boundary this file defends: DISCOVERY and SHARING are different acts on
// the same file. `telara scan` reports a skill's existence and hash and never
// opens the body. Sharing uploads the body on purpose. Keeping them in separate
// packages, behind separate commands, with separate consent, is what stops the
// second silently inheriting the first's schedule — the scan runs daily and
// unattended, and a share must never do that.

// Scope is the legacy publication label retained for wire compatibility.
// TargetScopeType and TargetScopeID decide who may load a shared skill.
type Scope string

const (
	// ScopeTeam and ScopeEnterprise are revocable: Telara serves the body, so
	// revoking removes access.
	ScopeTeam       Scope = "team"
	ScopeEnterprise Scope = "enterprise"
	// ScopeOpenSource is NOT revocable in any meaningful sense. Once published
	// it can be crawled, forked and indexed; "revoke" only stops Telara serving
	// it. That asymmetry is why it needs its own confirmation rather than being
	// one more option in a list.
	// ScopeOpenSource is REFUSED by the server (TENG-2759). Kept only so an old
	// stored value still parses into something nameable rather than an error
	// nobody can act on; it can never be published.
	ScopeOpenSource Scope = "open-source"
)

// ValidScopes is the accepted set, exposed so the command and the server-side
// validator cannot drift into disagreeing about it.
var ValidScopes = []Scope{ScopeTeam, ScopeEnterprise, ScopeOpenSource}

// ParseScope validates the legacy publication label. Audience validation is
// separate and mandatory in ParseAudience.
func ParseScope(raw string) (Scope, error) {
	s := Scope(strings.ToLower(strings.TrimSpace(raw)))
	for _, v := range ValidScopes {
		if s == v {
			return s, nil
		}
	}
	return "", fmt.Errorf("invalid scope %q (want one of: team, enterprise)", raw)
}

// IsIrreversible reports whether sharing at this scope cannot be taken back.
// Callers must require an explicit extra confirmation when true.
func (s Scope) IsIrreversible() bool { return s == ScopeOpenSource }

// Skill is one local skill available to share.
type Skill struct {
	Name        string
	Description string
	Version     string
	Path        string
	Body        string
	ContentHash string
	AssetCount  int
	Files       []discovery.TreeFile
	TreeHash    string
}

type File struct {
	Path       string `json:"path"`
	Content    []byte `json:"content"`
	Executable bool   `json:"executable,omitempty"`
}

// ShareRequest is the payload uploaded on share.
//
// Body is present BY DESIGN here and must never appear in a discovery report —
// see the package comment. ScanFindings travels with it so the server records
// what the author was shown and accepted: an acknowledged internal hostname is a
// decision with an owner, and reconstructing that later from logs is not
// possible.
type ShareRequest struct {
	SkillName        string    `json:"skillName"`
	Description      string    `json:"description,omitempty"`
	Version          string    `json:"version,omitempty"`
	Scope            Scope     `json:"scope"`
	ContentHash      string    `json:"contentHash"`
	Body             string    `json:"body"`
	AssetCount       int       `json:"assetCount"`
	ScanFindings     []Finding `json:"scanFindings,omitempty"`
	AcknowledgedRisk bool      `json:"acknowledgedRisk"`
	// TargetScopeType and TargetScopeID name who may load the skill. Scope is a
	// legacy publication label; audience is the disclosure decision and is
	// therefore never inferred for a new share.
	TargetScopeType string `json:"targetScopeType"`
	TargetScopeID   string `json:"targetScopeId,omitempty"`
	Files           []File `json:"files,omitempty"`
	TreeHash        string `json:"treeHash,omitempty"`
}

// ParseAudience parses the explicit recipient form accepted by `telara skill
// share`: tenant, or team|project|user:<id>. It deliberately has no default:
// publishing instruction text without naming who receives it is not a safe
// shorthand.
func ParseAudience(raw string) (targetType, targetID string, err error) {
	audience := strings.TrimSpace(raw)
	if audience == "tenant" {
		return "tenant", "", nil
	}
	targetType, targetID, found := strings.Cut(audience, ":")
	targetType = strings.ToLower(strings.TrimSpace(targetType))
	targetID = strings.TrimSpace(targetID)
	if !found || targetID == "" {
		return "", "", fmt.Errorf("--audience is required: tenant | team:<id> | project:<id> | user:<id>")
	}
	switch targetType {
	case "team", "project", "user":
		return targetType, targetID, nil
	default:
		return "", "", fmt.Errorf("invalid audience %q (want tenant | team:<id> | project:<id> | user:<id>)", raw)
	}
}

// LoadSkill reads one skill from a skills root for sharing.
//
// Unlike the discovery scanner this DOES read the body — that is the whole
// point of the share path — and the caller is required to have obtained consent
// before calling it.
func LoadSkill(root, name string) (Skill, error) {
	dir := filepath.Join(root, name)
	path := filepath.Join(dir, "SKILL.md")

	files, err := discovery.ReadTree(dir)
	if err != nil {
		return Skill{}, fmt.Errorf("read skill %q: %w", name, err)
	}
	treeHash, err := discovery.TreeHash(files)
	if err != nil {
		return Skill{}, fmt.Errorf("read skill %q: %w", name, err)
	}
	var raw []byte
	for _, f := range files {
		if f.Path == discovery.SkillFileName {
			raw = f.Content
		}
	}
	sum := sha256.Sum256(raw)

	body := string(raw)
	skillName, description, version := parseFrontmatter(body)
	if skillName == "" {
		skillName = name
	}

	return Skill{
		Name:        skillName,
		Description: description,
		Version:     version,
		Path:        path,
		Body:        body,
		ContentHash: "sha256:" + hex.EncodeToString(sum[:]),
		AssetCount:  len(files) - 1,
		Files:       files,
		TreeHash:    treeHash,
	}, nil
}

// BuildRequest assembles the upload payload and runs the mandatory local scan.
//
// The result is ADVISORY. The server re-scans the same body with the same
// ruleset and its verdict is the one that decides — this scan exists to stop
// secrets leaving the machine at all, and to fail fast before an upload the
// server would refuse anyway.
//
// BuildRequest never decides on the caller's behalf: an automatic redaction that
// guessed wrong would ship a broken skill AND imply the body was reviewed.
func BuildRequest(s Skill, scope Scope, targetScopeType, targetScopeID string, acknowledged bool) (ShareRequest, []Finding) {
	findings := ScanSkill(s)
	var files []File
	for _, f := range s.Files {
		files = append(files, File{Path: f.Path, Content: f.Content, Executable: f.Executable})
	}
	return ShareRequest{
		Files:            files,
		TreeHash:         s.TreeHash,
		SkillName:        s.Name,
		Description:      s.Description,
		Version:          s.Version,
		Scope:            scope,
		ContentHash:      s.ContentHash,
		Body:             s.Body,
		AssetCount:       s.AssetCount,
		ScanFindings:     findings,
		AcknowledgedRisk: acknowledged,
		TargetScopeType:  targetScopeType,
		TargetScopeID:    targetScopeID,
	}, findings
}

func ScanSkill(s Skill) []Finding {
	findings := Scan(s.Body)
	for _, f := range s.Files {
		if f.Path == discovery.SkillFileName || isBinary(f.Content) {
			continue
		}
		for _, finding := range Scan(string(f.Content)) {
			finding.Path = f.Path
			findings = append(findings, finding)
		}
	}
	return findings
}

func Unscanned(s Skill) []string {
	var out []string
	for _, f := range s.Files {
		if isBinary(f.Content) {
			out = append(out, f.Path)
		}
	}
	return out
}

func isBinary(content []byte) bool {
	return bytes.IndexByte(content, 0) >= 0 || !utf8.Valid(content)
}

// parseFrontmatter reads name, description and version from leading YAML.
//
// Shallow line reader rather than a YAML dependency, matching the discovery
// scanner: the CLI ships to employee machines and stays dependency-light.
// Column-zero only, so a nested `metadata:` block cannot contribute a stray
// top-level key — except `version`, which conventionally lives under metadata
// and is read at either level.
func parseFrontmatter(content string) (name, description, version string) {
	lines := strings.Split(content, "\n")
	if len(lines) == 0 || strings.TrimSpace(lines[0]) != "---" {
		return "", "", ""
	}
	const maxLines = 200
	limit := len(lines)
	if limit > maxLines {
		limit = maxLines
	}
	for i := 1; i < limit; i++ {
		line := strings.TrimRight(lines[i], "\r")
		if strings.TrimSpace(line) == "---" {
			break
		}
		indented := line != "" && (line[0] == ' ' || line[0] == '\t')
		key, value, found := strings.Cut(strings.TrimSpace(line), ":")
		if !found {
			continue
		}
		value = strings.Trim(strings.TrimSpace(value), `"'`)
		switch strings.TrimSpace(key) {
		case "name":
			if !indented {
				name = value
			}
		case "description":
			if !indented {
				description = value
			}
		case "version":
			// Accepted at either level: `version:` at top level and
			// `metadata.version:` are both conventional in the wild.
			if version == "" {
				version = value
			}
		}
	}
	return name, description, version
}

// LocalVerdict assesses a body with the CLI-owned preview ruleset.
//
// Shown as a PREVIEW, never as the decision. Presenting it as final would make
// the CLI promise an outcome it cannot guarantee — the user's binary is not the
// enforcement point.
func LocalVerdict(body string) Verdict {
	_, v := ScanAndAssess(body, DefaultPolicy())
	return v
}

// ExplainVerdict renders citations for display.
func ExplainVerdict(v Verdict) []string { return Explain(v) }
