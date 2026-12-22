package agent

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestSetBedrockBaseURLs(t *testing.T) {
	path := filepath.Join(t.TempDir(), "settings.json")
	const proxy = "http://127.0.0.1:4321"
	for settings, want := range map[string]bool{
		`{"env":{"CLAUDE_CODE_USE_BEDROCK":"1","AWS_REGION":"us-east-1","AWS_BEARER_TOKEN_BEDROCK":"k"}}`:                                                        true,
		`{"env":{"CLAUDE_CODE_USE_BEDROCK":"1","AWS_REGION":"us-east-1"}}`:                                                                                       false,
		`{"env":{"CLAUDE_CODE_USE_BEDROCK":"1","AWS_REGION":"us-east-1","AWS_BEARER_TOKEN_BEDROCK":"k","ANTHROPIC_BEDROCK_BASE_URL":"https://own.example.com"}}`: false,
	} {
		if err := os.WriteFile(path, []byte(settings), 0o600); err != nil {
			t.Fatal(err)
		}
		if err := setBedrockBaseURLs(path, proxy); err != nil {
			t.Fatal(err)
		}
		written, err := os.ReadFile(path)
		if err != nil {
			t.Fatal(err)
		}
		if got := strings.Contains(string(written), proxy+"/mediated/bedrock/us-east-1"); got != want {
			t.Fatalf("%s: %s", settings, written)
		}
	}
}
