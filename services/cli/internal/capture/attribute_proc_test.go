package capture

import (
	"encoding/binary"
	"errors"
	"fmt"
	"reflect"
	"runtime"
	"testing"
)

type fakeProcess struct {
	parent                       int
	started                      uint64
	path                         string
	command                      []string
	identity                     codeIdentity
	pathErr, signErr, commandErr bool
}

type fakeView map[int]fakeProcess

type changingView struct {
	fakeView
	reads      map[int]int
	changedPID int
}

type changingExecutableView struct {
	fakeView
	reads      map[int]int
	changedPID int
}

func (v changingExecutableView) executable(pid int) (string, error) {
	path, err := v.fakeView.executable(pid)
	v.reads[pid]++
	if pid == v.changedPID && v.reads[pid] > 1 {
		return path + ".changed", err
	}
	return path, err
}

func (v changingView) lineage(pid int) (int, uint64, error) {
	parent, started, err := v.fakeView.lineage(pid)
	v.reads[pid]++
	if pid == v.changedPID && v.reads[pid] > 1 {
		started++
	}
	return parent, started, err
}

func (f fakeView) lineage(pid int) (int, uint64, error) {
	p, ok := f[pid]
	if !ok {
		return 0, 0, fmt.Errorf("no process %d", pid)
	}
	return p.parent, p.started, nil
}

func (f fakeView) executable(pid int) (string, error) {
	p, ok := f[pid]
	if !ok || p.pathErr {
		return "", errors.New("unreadable path")
	}
	return p.path, nil
}

func (f fakeView) command(pid int) ([]string, error) {
	if f[pid].commandErr {
		return nil, errors.New("unreadable command line")
	}
	return f[pid].command, nil
}

func (f fakeView) identify(pid int, _ string) (codeIdentity, error) {
	if f[pid].signErr {
		return codeIdentity{}, errors.New("unreadable signature")
	}
	return f[pid].identity, nil
}

func (f fakeView) isInit() bool { return true }

func signedAs(team, id, bundle string) codeIdentity {
	return codeIdentity{Kind: "signed", Identity: team + ":" + id, Strength: "signed", CodeID: id, Bundle: bundle, Team: team}
}

func terminalChain() fakeView {
	return fakeView{
		1:  {parent: 0, started: 1, path: "/sbin/init", command: []string{"init"}, identity: signedAs("apple", "com.apple.launchd", "")},
		60: {parent: 50, started: 6, path: "/usr/bin/curl", command: []string{"curl", "https://api.openai.com"}, identity: signedAs("apple", "com.apple.curl", "")},
		50: {parent: 40, started: 5, path: "/bin/zsh", command: []string{"zsh", "-c", "curl https://api.openai.com"}, identity: signedAs("apple", "com.apple.zsh", "")},
		40: {parent: 30, started: 4, path: "/Users/u/.local/share/claude/versions/2.1.0", command: []string{"claude"}, identity: signedAs("TEAM123", "com.anthropic.claude-code", "")},
		30: {parent: 20, started: 3, path: "/bin/zsh", command: []string{"-zsh"}, identity: signedAs("apple", "com.apple.zsh", "")},
		20: {parent: 10, started: 2, path: "/usr/bin/login", command: []string{"login"}, identity: signedAs("apple", "com.apple.login", "")},
		10: {parent: 1, started: 1, path: "/System/Applications/Utilities/Terminal.app/Contents/MacOS/Terminal", command: []string{"Terminal"}, identity: signedAs("apple", "com.apple.Terminal", "com.apple.Terminal")},
	}
}

func TestDarwinChainToTerminal(t *testing.T) {
	chain, err := walkChain(60, terminalChain())
	if err != nil {
		t.Fatal(err)
	}
	if !chain.Complete || chain.Process.Identity != "apple:com.apple.curl" || len(chain.Ancestors) != 6 || chain.Ancestors[5].PID != 1 {
		t.Fatalf("%+v", chain)
	}
	agent, terminal := chain.Ancestors[1], chain.Ancestors[4]
	if agent.ClientKind != "claude-code" || agent.Team != "TEAM123" {
		t.Fatalf("agent %+v", agent)
	}
	if terminal.Bundle != "com.apple.Terminal" || terminal.Identity != "apple:com.apple.Terminal" {
		t.Fatalf("terminal %+v", terminal)
	}
	caller := callerFromChain(chain)
	if caller.ChainTruncated || len(caller.ParentChain) != 6 || caller.ParentChain[4] != "apple:com.apple.Terminal" {
		t.Fatalf("%+v", caller)
	}
}

func TestIncompleteChainBlocks(t *testing.T) {
	cases := map[string]struct {
		edit      func(fakeView)
		ancestors int
	}{
		"path":             {func(v fakeView) { p := v[30]; p.pathErr = true; v[30] = p }, 6},
		"signature":        {func(v fakeView) { p := v[30]; p.signErr = true; v[30] = p }, 6},
		"command":          {func(v fakeView) { p := v[30]; p.commandErr = true; v[30] = p }, 6},
		"unknown identity": {func(v fakeView) { p := v[30]; p.identity.Strength = StrengthUnknown; v[30] = p }, 6},
		"gone":             {func(v fakeView) { delete(v, 30) }, 3},
		"reused":           {func(v fakeView) { p := v[30]; p.started = 99; v[30] = p }, 3},
		"missing start":    {func(v fakeView) { p := v[30]; p.started = 0; v[30] = p }, 3},
		"missing parent":   {func(v fakeView) { p := v[30]; p.parent = 0; v[30] = p }, 3},
		"unreadable init":  {func(v fakeView) { p := v[1]; p.pathErr = true; v[1] = p }, 6},
		"cycle":            {func(v fakeView) { p := v[30]; p.parent = 40; p.started = 4; v[30] = p }, 3},
	}
	for name, c := range cases {
		view := terminalChain()
		c.edit(view)
		chain, err := walkChain(60, view)
		if err != nil {
			t.Fatalf("%s: %v", name, err)
		}
		if chain.Complete || len(chain.Ancestors) != c.ancestors {
			t.Fatalf("%s: complete %v ancestors %d", name, chain.Complete, len(chain.Ancestors))
		}
		caller := callerFromChain(chain)
		if !caller.ChainTruncated {
			t.Fatalf("%s: an incomplete chain was not marked", name)
		}
		for _, identity := range caller.ParentChain {
			if identity == "" {
				t.Fatalf("%s: an empty identity is refused by the gateway", name)
			}
		}
		claims := attestedClaims(t, caller)
		if claims["cap_trunc"] != true {
			t.Fatalf("%s: the gateway is not told the chain is incomplete: %v", name, claims)
		}
	}
}

func TestWalkChain_HasNoDepthLimit(t *testing.T) {
	view := fakeView{1: {parent: 0, started: 1, path: "/sbin/init", identity: signedAs("T", "init", "")}}
	for pid := 2; pid <= 80; pid++ {
		view[pid] = fakeProcess{parent: pid - 1, started: uint64(pid), path: "/bin/p", identity: signedAs("T", "p", "")}
	}
	chain, err := walkChain(80, view)
	if err != nil || !chain.Complete || len(chain.Ancestors) != 79 {
		t.Fatalf("ancestors %d complete %v err %v", len(chain.Ancestors), chain.Complete, err)
	}
}

func TestWalkChain_AnUnidentifiedLeafIsAnError(t *testing.T) {
	view := terminalChain()
	p := view[60]
	p.signErr = true
	view[60] = p
	if _, err := walkChain(60, view); err == nil {
		t.Fatal("an unidentified leaf was accepted")
	}
}

func TestWalkChain_ProcessChangesDuringRead(t *testing.T) {
	for _, pid := range []int{60, 30} {
		view := changingView{fakeView: terminalChain(), reads: map[int]int{}, changedPID: pid}
		chain, err := walkChain(60, view)
		if err != nil || chain.Complete {
			t.Fatalf("pid %d: complete %v, error %v", pid, chain.Complete, err)
		}
	}
}

func TestWalkChain_ExecutableChangesDuringRead(t *testing.T) {
	for _, pid := range []int{60, 30} {
		view := changingExecutableView{fakeView: terminalChain(), reads: map[int]int{}, changedPID: pid}
		chain, err := walkChain(60, view)
		if err != nil || chain.Complete {
			t.Fatalf("pid %d: complete %v, error %v", pid, chain.Complete, err)
		}
	}
}

func TestProcessFlags(t *testing.T) {
	view := fakeView{
		1: {parent: 0, started: 1, path: "/sbin/init", identity: signedAs("T", "init", "")},
		3: {parent: 2, started: 2, path: "/usr/libexec/git-core/git-remote-https", identity: signedAs("T", "git", "")},
		2: {parent: 1, started: 1, path: "/Applications/Google Chrome.app/Contents/MacOS/Google Chrome", command: []string{"Google Chrome"}, identity: signedAs("T", "c", "com.google.Chrome")},
	}
	chain, err := walkChain(3, view)
	if err != nil || !chain.Process.Git || chain.Process.Browser || !chain.Ancestors[0].Browser || chain.Ancestors[0].Git {
		t.Fatalf("%+v %v", chain, err)
	}
}

func TestParseProcArgs_StopsBeforeTheEnvironment(t *testing.T) {
	raw := binary.LittleEndian.AppendUint32(nil, 2)
	raw = append(raw, "/usr/bin/curl\x00\x00\x00curl\x00-v\x00SECRET=value\x00"...)
	args, err := parseProcArgs(raw)
	if err != nil || !reflect.DeepEqual(args, []string{"curl", "-v"}) {
		t.Fatalf("%q %v", args, err)
	}
	if _, err := parseProcArgs(raw[:20]); err == nil {
		t.Fatal("a short block was accepted")
	}
}

func TestLinux_PPIDAfterLastParen(t *testing.T) {
	ppid, err := ppidFromStat("42 (python (app)) S 7 1 1")
	if err != nil || ppid != 7 {
		t.Fatalf("ppid %d err %v", ppid, err)
	}
	ppid, err = ppidFromStat("42 (my app) R 1")
	if err != nil || ppid != 1 {
		t.Fatalf("ppid %d err %v", ppid, err)
	}
}

func TestAttributeCurrentPlatformRefusesNonLinux(t *testing.T) {
	if runtime.GOOS == "linux" {
		t.Skip("this process is Linux")
	}
	if _, err := AttributeCurrentPlatform(1, "/proc"); err != ErrUnsupportedPlatform {
		t.Fatalf("%v", err)
	}
}
