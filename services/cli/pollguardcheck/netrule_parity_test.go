package pollguardcheck_test

import (
	"go/scanner"
	"go/token"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	_ "gitlab.com/telara-labs/telara-utilities/go/governance/netrule"
)

func codeTokens(t *testing.T, path string) []string {
	t.Helper()
	source, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	var lexer scanner.Scanner
	file := token.NewFileSet().AddFile(path, -1, len(source))
	lexer.Init(file, source, func(position token.Position, message string) { t.Fatal(position, message) }, 0)
	var tokens []string
	for {
		_, kind, literal := lexer.Scan()
		if kind == token.EOF {
			return tokens
		}
		if kind == token.SEMICOLON {
			literal = ""
		}
		tokens = append(tokens, kind.String()+" "+literal)
	}
}

func TestNetruleMatchesServerEvaluator(t *testing.T) {
	command := exec.Command("go", "list", "-f", "{{.Dir}}", "gitlab.com/telara-labs/telara-utilities/go/governance/netrule")
	command.Env = append(os.Environ(), "GOWORK=off")
	out, err := command.Output()
	if err != nil {
		t.Fatal(err)
	}
	server := codeTokens(t, filepath.Join(strings.TrimSpace(string(out)), "netrule.go"))
	device := codeTokens(t, "../internal/netrule/netrule.go")
	if !slices.Equal(server, device) {
		t.Fatal("services/cli/internal/netrule differs from telara-utilities go/governance/netrule: copy the server file over the CLI copy")
	}
}
