package agent

import (
	"os"
	"path/filepath"
	"testing"

	"gitlab.com/telara-labs/telara-cli/services/cli/internal/config"
)

func TestCorruptWiredStateIsNotOverwritten(t *testing.T) {
	t.Setenv("HOME", t.TempDir())
	t.Setenv("XDG_CONFIG_HOME", t.TempDir())
	dir, err := config.ConfigDir()
	if err != nil {
		t.Fatal(err)
	}
	path := filepath.Join(dir, "wired-state.json")
	for _, contents := range []string{"{broken", "null"} {
		if err := os.WriteFile(path, []byte(contents), 0600); err != nil {
			t.Fatal(err)
		}
		if _, err := LoadWiredState(); err == nil {
			t.Fatalf("accepted invalid state %q", contents)
		}
		if err := SaveWiredGlobal("id", "name"); err == nil {
			t.Fatal("global save accepted corrupt state")
		}
		if err := SaveWiredProject("project", "id", "name"); err == nil {
			t.Fatal("project save accepted corrupt state")
		}
		got, err := os.ReadFile(path)
		if err != nil || string(got) != contents {
			t.Fatalf("corrupt state changed: %q %v", got, err)
		}
	}
}
