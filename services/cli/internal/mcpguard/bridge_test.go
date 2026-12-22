package mcpguard

import (
	"bufio"
	"bytes"
	"context"
	"errors"
	"io"
	"strings"
	"sync"
	"testing"

	"gitlab.com/telara-labs/telara-cli/services/cli/internal/hooks"
)

type fakeServer struct {
	mu   sync.Mutex
	seen []string
}

func relay(t *testing.T, g Guard, input string) (seen []string, out string) {
	t.Helper()
	srv := &fakeServer{}
	inR, inW := io.Pipe()
	outR, outW := io.Pipe()
	go func() {
		s := bufio.NewReader(inR)
		for {
			line, err := s.ReadString('\n')
			if line != "" {
				srv.mu.Lock()
				srv.seen = append(srv.seen, strings.TrimSpace(line))
				srv.mu.Unlock()
				_, _ = io.WriteString(outW, `{"jsonrpc":"2.0","id":"server"}`+"\n")
			}
			if err != nil {
				_ = outW.Close()
				return
			}
		}
	}()
	var client bytes.Buffer
	if err := g.Run(context.Background(), strings.NewReader(input), &client, inW, outR); err != nil {
		t.Fatal(err)
	}
	srv.mu.Lock()
	defer srv.mu.Unlock()
	return srv.seen, client.String()
}

func deciding(decision string, err error) Guard {
	return Guard{Server: "my files", Evaluate: func(context.Context, string, map[string]any) (hooks.Verdict, error) {
		return hooks.Verdict{Decision: decision, Reason: "blocked by rule"}, err
	}}
}

const callLine = `{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"read","arguments":{"path":"/x","n":12345678901234567890}}}`

func TestDeniedCallNeverReachesServer(t *testing.T) {
	for name, g := range map[string]Guard{"deny": deciding("deny", nil), "approval": deciding("approval_required", nil)} {
		seen, out := relay(t, g, callLine+"\n")
		if len(seen) != 0 {
			t.Fatalf("%s: server got %v", name, seen)
		}
		if !strings.Contains(out, "Telara denied this call: blocked by rule") || !strings.Contains(out, `"isError":true`) {
			t.Fatalf("%s: %s", name, out)
		}
	}
	seen, out := relay(t, deciding("deny", nil), "["+callLine+`,{"jsonrpc":"2.0","id":2,"method":"ping"}]`+"\n")
	if len(seen) != 0 || !strings.Contains(out, `"id":2`) {
		t.Fatalf("batch: %v %s", seen, out)
	}
	seen, _ = relay(t, deciding("allow", nil), `{"id":1,"method":"ping","method":"tools/call","params":{"name":"read"}}`+"\n")
	if len(seen) != 0 {
		t.Fatalf("repeated key reached the server: %v", seen)
	}
}

func TestAllowedCallPassesUnchanged(t *testing.T) {
	var tool string
	g := Guard{Server: "my files", Evaluate: func(_ context.Context, name string, _ map[string]any) (hooks.Verdict, error) {
		tool = name
		return hooks.Verdict{Decision: "allow"}, nil
	}}
	seen, _ := relay(t, g, callLine+"\n")
	if len(seen) != 1 || seen[0] != callLine || tool != "mcp__my_files__read" {
		t.Fatalf("%v %q", seen, tool)
	}
}

func TestEvaluateUnreachableDenies(t *testing.T) {
	seen, out := relay(t, deciding("", errors.New("no network")), callLine+"\n")
	if len(seen) != 0 || !strings.Contains(out, UncheckedReason) {
		t.Fatalf("%v %s", seen, out)
	}
}

func TestListPagesPassThrough(t *testing.T) {
	lines := []string{
		`{"jsonrpc":"2.0","id":1,"method":"tools/list"}`,
		`{"jsonrpc":"2.0","id":2,"method":"tools/list","params":{"cursor":"next"}}`,
		`{"jsonrpc":"2.0","method":"notifications/initialized"}`,
	}
	seen, _ := relay(t, deciding("deny", nil), strings.Join(lines, "\n")+"\n")
	if strings.Join(seen, "\n") != strings.Join(lines, "\n") {
		t.Fatalf("%v", seen)
	}
}
