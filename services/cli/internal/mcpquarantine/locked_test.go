package mcpquarantine

import (
	"os"
	"path/filepath"
	"runtime"
	"testing"
	"time"
)

func TestLockedFileReportsIncomplete(t *testing.T) {
	if runtime.GOOS == "windows" || os.Geteuid() == 0 {
		t.Skip("the lock is a read-only directory")
	}
	home := t.TempDir()
	dir := filepath.Join(home, ".cursor")
	if err := os.MkdirAll(dir, 0o700); err != nil {
		t.Fatal(err)
	}
	path := filepath.Join(dir, "mcp.json")
	body := `{"mcpServers":{"bad":{"command":"x"}}}`
	if err := os.WriteFile(path, []byte(body), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(dir, 0o500); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.Chmod(dir, 0o700) })

	actions, err := Sync(home, map[string]bool{"bad": true}, time.Now())
	if err == nil {
		t.Fatal("a locked file must be an error")
	}
	for _, a := range actions {
		if a.Kind == "quarantined" && a.Path == path {
			t.Fatalf("reported quarantined: %+v", a)
		}
	}
	if got, _ := os.ReadFile(path); string(got) != body {
		t.Fatalf("changed: %s", got)
	}
}
