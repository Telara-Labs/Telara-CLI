package capture

import (
	"bytes"
	"crypto/sha256"
	"encoding/binary"
	"encoding/hex"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"runtime"
	"strconv"
	"strings"

	"gitlab.com/telara-labs/telara-cli/services/cli/internal/clientidentity"
)

// ErrUnsupportedPlatform is returned where process attribution has no
var ErrUnsupportedPlatform = errors.New("capture is not supported on this platform")

const kindUnreadable = "unreadable"

type ProcessInfo struct {
	PID           int      `json:"pid"`
	Executable    string   `json:"executable,omitempty"`
	Kind          string   `json:"kind"`
	Identity      string   `json:"identity"`
	Strength      string   `json:"strength,omitempty"`
	CodeID        string   `json:"code_id,omitempty"`
	Bundle        string   `json:"bundle,omitempty"`
	Team          string   `json:"team,omitempty"`
	ClientKind    string   `json:"client_kind,omitempty"`
	Command       []string `json:"command,omitempty"`
	CommandUnread bool     `json:"command_unread,omitempty"`
	Browser       bool     `json:"browser,omitempty"`
	Git           bool     `json:"git,omitempty"`
	Withheld      string   `json:"withheld,omitempty"`
}

type ProcessChain struct {
	Process   ProcessInfo   `json:"process"`
	Ancestors []ProcessInfo `json:"ancestors"`
	Complete  bool          `json:"complete"`
}

type codeIdentity struct {
	Kind, Identity, Strength, CodeID, Bundle, Team string
}

type processView interface {
	lineage(pid int) (parent int, started uint64, err error)
	executable(pid int) (string, error)
	command(pid int) ([]string, error)
	identify(pid int, path string) (codeIdentity, error)
	isInit() bool
}

func walkChain(pid int, view processView) (ProcessChain, error) {
	if pid <= 0 {
		return ProcessChain{}, fmt.Errorf("pid is not positive")
	}
	if view == nil {
		return ProcessChain{}, fmt.Errorf("capture process view is not configured")
	}
	parent, childStarted, lineageErr := view.lineage(pid)
	path, err := view.executable(pid)
	if err != nil {
		return ProcessChain{}, err
	}
	leaf, err := view.identify(pid, path)
	if err != nil {
		return ProcessChain{}, err
	}
	out := ProcessChain{Process: describeProcess(pid, path, leaf, view), Ancestors: []ProcessInfo{}, Complete: true}
	if out.Process.CommandUnread || leaf.Identity == "" || leaf.Strength == StrengthUnknown {
		out.Complete = false
	}
	parentAfter, startedAfter, checkErr := view.lineage(pid)
	pathAfter, pathErr := view.executable(pid)
	if lineageErr != nil || checkErr != nil || pathErr != nil || pathAfter != path || childStarted == 0 || parentAfter != parent || startedAfter != childStarted {
		out.Complete = false
		return out, nil
	}
	if parent <= 0 {
		out.Complete = false
	}
	seen := map[int]struct{}{pid: {}}
	for current := parent; current > 0; {
		if _, ok := seen[current]; ok {
			out.Complete = false
			break
		}
		seen[current] = struct{}{}
		next, started, err := view.lineage(current)
		if err != nil || started == 0 || started > childStarted {
			out.Ancestors = append(out.Ancestors, unreadableProcess(current, ""))
			out.Complete = false
			break
		}
		info, readable := readAncestor(current, view)
		parentAfter, startedAfter, checkErr := view.lineage(current)
		pathAfter, pathErr := view.executable(current)
		if checkErr != nil || (readable && (pathErr != nil || pathAfter != info.Executable)) || parentAfter != next || startedAfter != started {
			info = unreadableProcess(current, "")
			readable = false
			out.Ancestors = append(out.Ancestors, info)
			out.Complete = false
			break
		}
		if !readable {
			out.Complete = false
		}
		out.Ancestors = append(out.Ancestors, info)
		if current == 1 && view.isInit() && next == 0 {
			break
		}
		if next <= 0 {
			out.Complete = false
		}
		current, childStarted = next, started
	}
	return out, nil
}

func readAncestor(pid int, view processView) (ProcessInfo, bool) {
	path, err := view.executable(pid)
	if err != nil {
		return unreadableProcess(pid, ""), false
	}
	identity, err := view.identify(pid, path)
	if err != nil {
		info := describeProcess(pid, path, codeIdentity{Kind: kindUnreadable, Identity: kindUnreadable, Strength: StrengthUnknown}, view)
		return info, false
	}
	info := describeProcess(pid, path, identity, view)
	return info, !info.CommandUnread && identity.Identity != "" && identity.Strength != StrengthUnknown
}

func unreadableProcess(pid int, path string) ProcessInfo {
	return ProcessInfo{PID: pid, Executable: path, Kind: kindUnreadable, Identity: kindUnreadable, Strength: StrengthUnknown, CommandUnread: true}
}

func describeProcess(pid int, path string, id codeIdentity, view processView) ProcessInfo {
	info := ProcessInfo{
		PID: pid, Executable: path, Kind: id.Kind, Identity: id.Identity, Strength: id.Strength,
		CodeID: id.CodeID, Bundle: id.Bundle, Team: id.Team,
	}
	command, err := view.command(pid)
	if err != nil {
		info.CommandUnread = true
	}
	info.Command = command
	names := processNames(path, command)
	info.ClientKind = clientKindOf(names)
	info.Browser = isBrowser(names, id.Bundle)
	info.Git = isGit(names)
	return info
}

func processNames(path string, command []string) []string {
	names := []string{strings.ToLower(filepath.Base(path))}
	if len(command) == 0 {
		return names
	}
	first := strings.ToLower(filepath.Base(command[0]))
	names = append(names, first)
	if (first == "node" || first == "bun") && len(command) > 1 && !strings.HasPrefix(command[1], "-") {
		script := strings.ToLower(filepath.Base(command[1]))
		names = append(names, strings.TrimSuffix(script, filepath.Ext(script)))
	}
	return names
}

var agentNames = map[string]string{
	"claude":       clientidentity.ClaudeCode,
	"codex":        clientidentity.Codex,
	"cursor":       clientidentity.Cursor,
	"cursor-agent": clientidentity.Cursor,
	"windsurf":     clientidentity.Windsurf,
	"code":         clientidentity.VSCode,
	"gemini":       clientidentity.Gemini,
	"amazon-q":     clientidentity.AmazonQ,
	"opencode":     clientidentity.OpenCode,
	"grok":         clientidentity.Grok,
	"qchat":        clientidentity.AmazonQ,
}

func clientKindOf(names []string) string {
	for _, name := range names {
		if kind, ok := agentNames[name]; ok {
			return kind
		}
	}
	return ""
}

var browserNames = map[string]bool{
	"safari": true, "google chrome": true, "google-chrome": true, "chrome": true, "chromium": true,
	"chromium-browser": true, "firefox": true, "microsoft edge": true, "msedge": true,
	"brave browser": true, "brave": true, "brave-browser": true, "arc": true, "opera": true, "vivaldi": true,
}

var browserBundles = []string{
	"com.apple.safari", "com.apple.webkit", "com.google.chrome", "org.chromium.chromium", "org.mozilla.firefox",
	"com.microsoft.edgemac", "com.brave.browser", "company.thebrowser.browser", "com.operasoftware.opera", "com.vivaldi.vivaldi",
}

func isBrowser(names []string, bundle string) bool {
	bundle = strings.ToLower(bundle)
	for _, known := range browserBundles {
		if bundle == known || strings.HasPrefix(bundle, known+".") {
			return true
		}
	}
	for _, name := range names {
		if browserNames[name] {
			return true
		}
	}
	return false
}

func isGit(names []string) bool {
	for _, name := range names {
		if name == "git" || strings.HasPrefix(name, "git-") {
			return true
		}
	}
	return false
}

func callerFromChain(chain ProcessChain) recordedCaller {
	caller := recordedCaller{
		Reported:        true,
		ClientKind:      chain.Process.ClientKind,
		Strength:        chain.Process.Strength,
		ProcessKind:     chain.Process.Kind,
		ProcessIdentity: chain.Process.Identity,
		ChainTruncated:  !chain.Complete,
		Chain:           &chain,
	}
	for _, parent := range chain.Ancestors {
		caller.ParentChain = append(caller.ParentChain, parent.Identity)
	}
	return caller
}

func parseProcArgs(raw []byte) ([]string, error) {
	if len(raw) < 4 {
		return nil, fmt.Errorf("process arguments are short")
	}
	count := int(binary.LittleEndian.Uint32(raw[:4]))
	rest := raw[4:]
	end := bytes.IndexByte(rest, 0)
	if count < 0 || end < 0 {
		return nil, fmt.Errorf("process arguments are not a block")
	}
	rest = bytes.TrimLeft(rest[end:], "\x00")
	args := []string{}
	for len(args) < count {
		end = bytes.IndexByte(rest, 0)
		if end < 0 {
			return nil, fmt.Errorf("process arguments end early")
		}
		args = append(args, string(rest[:end]))
		rest = rest[end+1:]
	}
	return args, nil
}

// ppidFromStat reads the parent pid from /proc/pid/stat. The command is inside
// the last pair of parentheses and may itself contain parentheses and spaces.
func ppidFromStat(stat string) (int, error) {
	end := strings.LastIndex(stat, ")")
	if end < 0 || end+1 >= len(stat) {
		return 0, fmt.Errorf("proc stat has no command")
	}
	fields := strings.Fields(stat[end+1:])
	if len(fields) < 2 {
		return 0, fmt.Errorf("proc stat has no parent")
	}
	ppid, err := strconv.Atoi(fields[1])
	if err != nil || ppid < 0 {
		return 0, fmt.Errorf("proc stat parent is not a pid")
	}
	return ppid, nil
}

func startFromStat(stat string) uint64 {
	fields := strings.Fields(stat[strings.LastIndex(stat, ")")+1:])
	if len(fields) < 20 {
		return 0
	}
	started, err := strconv.ParseUint(fields[19], 10, 64)
	if err != nil {
		return 0
	}
	return started
}

func pathHashIdentity(contents []byte) string {
	sum := sha256.Sum256(contents)
	return "sha256:" + hex.EncodeToString(sum[:])
}

type procFSView struct {
	root string
}

func (v procFSView) lineage(pid int) (int, uint64, error) {
	stat, err := v.stat(pid)
	if err != nil {
		return 0, 0, err
	}
	ppid, err := ppidFromStat(stat)
	if err != nil {
		return 0, 0, err
	}
	return ppid, startFromStat(stat), nil
}

func (v procFSView) stat(pid int) (string, error) {
	body, err := os.ReadFile(filepath.Join(v.root, strconv.Itoa(pid), "stat"))
	if err != nil {
		return "", fmt.Errorf("capture peer stat: %w", err)
	}
	return string(body), nil
}

func (v procFSView) executable(pid int) (string, error) {
	path, err := os.Readlink(filepath.Join(v.root, strconv.Itoa(pid), "exe"))
	if err != nil {
		return "", fmt.Errorf("capture peer exe: %w", err)
	}
	if strings.HasSuffix(path, " (deleted)") {
		return "", fmt.Errorf("capture peer exe %q is deleted", path)
	}
	return path, nil
}

func (v procFSView) command(pid int) ([]string, error) {
	body, err := os.ReadFile(filepath.Join(v.root, strconv.Itoa(pid), "cmdline"))
	if err != nil {
		return nil, fmt.Errorf("capture peer command line: %w", err)
	}
	if len(body) == 0 {
		return nil, fmt.Errorf("capture peer command line is empty")
	}
	if body[len(body)-1] != 0 {
		return nil, fmt.Errorf("capture peer command line is incomplete")
	}
	return strings.Split(strings.TrimSuffix(string(body), "\x00"), "\x00"), nil
}

func (v procFSView) identify(pid int, _ string) (codeIdentity, error) {
	id, err := hashFile(filepath.Join(v.root, strconv.Itoa(pid), "exe"))
	if err != nil {
		return codeIdentity{}, fmt.Errorf("capture peer exe contents: %w", err)
	}
	return codeIdentity{Kind: "path_hash", Identity: id, Strength: "path_hash", CodeID: id}, nil
}

func (v procFSView) isInit() bool {
	stat, err := v.stat(1)
	if err != nil {
		return false
	}
	open, end := strings.Index(stat, "("), strings.LastIndex(stat, ")")
	if open < 0 || end <= open {
		return false
	}
	name := stat[open+1 : end]
	return name == "systemd" || name == "init"
}

// AttributeCurrentPlatform names the calling process on Linux. Other
func AttributeCurrentPlatform(pid int, procRoot string) (ProcessChain, error) {
	if runtime.GOOS != "linux" {
		return ProcessChain{}, ErrUnsupportedPlatform
	}
	return walkChain(pid, procFSView{root: procRoot})
}
