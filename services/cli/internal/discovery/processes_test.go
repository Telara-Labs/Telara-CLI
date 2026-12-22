package discovery

import (
	"context"
	"encoding/json"
	"errors"
	"os/exec"
	"strings"
	"testing"
)

func fakeSystem(ps string, containerErr error, commands *[]string) processSystem {
	return processSystem{
		goos: "darwin",
		run: func(_ context.Context, name string, args ...string) ([]byte, error) {
			*commands = append(*commands, name+" "+strings.Join(args, " "))
			switch name {
			case "ps":
				return []byte(ps), nil
			case "docker":
				return []byte("ghcr.io/open-webui/open-webui:main\nnginx\n"), containerErr
			}
			return []byte("Identifier=x\nAuthority=Developer ID Application: Vendor (ABC)\n"), nil
		},
		lookup: func(name string) (string, error) {
			if name == "docker" {
				return "/usr/bin/docker", nil
			}
			return "", exec.ErrNotFound
		},
	}
}

func TestMatchedProcessReported(t *testing.T) {
	var commands []string
	found, unread := scanProcesses(context.Background(), fakeSystem("/usr/local/bin/claude\n/Applications/Claude.app/Contents/MacOS/Claude\n/bin/zsh\n", nil, &commands))
	if len(unread) != 0 || len(found) != 3 {
		t.Fatalf("%+v %v", found, unread)
	}
	names := map[string]string{}
	for _, f := range found {
		names[f.Name] = f.ClientID
	}
	if names["Claude Code"] != ClientClaudeCode || names["Claude Desktop"] != "claude_desktop" {
		t.Fatalf("%v", names)
	}
}

func TestArgumentsNeverSent(t *testing.T) {
	var commands []string
	found, _ := scanProcesses(context.Background(), fakeSystem("/usr/local/bin/codex\n", nil, &commands))
	if commands[0] != "ps -axo comm=" {
		t.Fatalf("the process list asks for more than the executable: %q", commands[0])
	}
	report := DiscoveryReport{}
	AppendProcesses(&report, found, nil, "2026-01-01T00:00:00Z")
	raw, _ := json.Marshal(report)
	for _, forbidden := range []string{`"argCount":1`, "--"} {
		if strings.Contains(string(raw), forbidden) {
			t.Fatalf("%s in %s", forbidden, raw)
		}
	}
}

func TestUnreadableSourceNamed(t *testing.T) {
	var commands []string
	found, unread := scanProcesses(context.Background(), fakeSystem("", errors.New("permission denied"), &commands))
	if len(unread) != 1 || !strings.HasPrefix(unread[0], "docker:") {
		t.Fatalf("%v", unread)
	}
	report := DiscoveryReport{}
	AppendProcesses(&report, found, unread, "2026-01-01T00:00:00Z")
	if report.Scopes[0].CollectionStatus != WireCollectionPartial {
		t.Fatalf("%+v", report.Scopes[0])
	}
}
