package pollguardcheck_test

import (
	"encoding/json"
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

func goCommand(t *testing.T, dir string, args ...string) string {
	t.Helper()
	command := exec.CommandContext(t.Context(), "go", args...)
	command.Dir = dir
	command.Env = append(os.Environ(), "GOWORK=off")
	out, err := command.CombinedOutput()
	if err != nil {
		t.Fatalf("go %s: %v\n%s", strings.Join(args, " "), err, out)
	}
	return string(out)
}

func evaluatorSource(t *testing.T, dir, pkg string) string {
	t.Helper()
	var source struct {
		Dir                                                 string
		GoFiles, CgoFiles, CFiles, CXXFiles, MFiles, HFiles []string
		FFiles, SFiles, SwigFiles, SwigCXXFiles, SysoFiles  []string
		EmbedFiles                                          []string
	}
	if err := json.Unmarshal([]byte(goCommand(t, dir, "list", "-json", pkg)), &source); err != nil {
		t.Fatal(err)
	}
	if !slices.Equal(source.GoFiles, []string{"netrule.go"}) ||
		len(source.CgoFiles)+len(source.CFiles)+len(source.CXXFiles)+len(source.MFiles)+len(source.HFiles)+
			len(source.FFiles)+len(source.SFiles)+len(source.SwigFiles)+len(source.SwigCXXFiles)+len(source.SysoFiles)+len(source.EmbedFiles) != 0 {
		t.Fatalf("%s evaluator has additional active sources or assets; qualify the complete package before comparing: %+v", pkg, source)
	}
	return filepath.Join(source.Dir, "netrule.go")
}

func TestNetruleMatchesServerEvaluator(t *testing.T) {
	serverSource := evaluatorSource(t, "", "gitlab.com/telara-labs/telara-utilities/go/governance/netrule")
	deviceSource := evaluatorSource(t, "..", "./internal/netrule")
	if !slices.Equal(codeTokens(t, serverSource), codeTokens(t, deviceSource)) {
		t.Fatal("services/cli/internal/netrule differs from telara-utilities go/governance/netrule: copy the server file over the CLI copy")
	}

	t.Run("device", func(t *testing.T) {
		out := goCommand(t, "..", "test", "-p", "1", "-count=1", "-v", "-run", "^TestSharedEvaluatorContract$", "./internal/netrule")
		requireContractRan(t, out)
	})
	t.Run("server", func(t *testing.T) {
		dir := t.TempDir()
		sources := []string{serverSource, filepath.Join(filepath.Dir(deviceSource), "netrule_test.go")}
		args := []string{"test", "-p", "1", "-count=1", "-v", "-run", "^TestSharedEvaluatorContract$"}
		for _, source := range sources {
			contents, err := os.ReadFile(source)
			if err != nil {
				t.Fatal(err)
			}
			path := filepath.Join(dir, filepath.Base(source))
			if err := os.WriteFile(path, contents, 0o600); err != nil {
				t.Fatal(err)
			}
			args = append(args, path)
		}
		requireContractRan(t, goCommand(t, "", args...))
	})
}

func requireContractRan(t *testing.T, out string) {
	t.Helper()
	if !strings.Contains(out, "--- PASS: TestSharedEvaluatorContract (") {
		t.Fatalf("shared evaluator contract did not pass:\n%s", out)
	}
	t.Log(out)
}
