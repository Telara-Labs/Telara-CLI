package discovery

import (
	"path/filepath"
	"testing"
)

func TestWindowsProfileVariablesResolve(t *testing.T) {
	base := t.TempDir()
	t.Setenv("APPDATA", base)
	t.Setenv("LOCALAPPDATA", base)
	for _, raw := range []string{`%APPDATA%\Claude\config.json`, "%LOCALAPPDATA%/Claude/config.json"} {
		if got := resolveConfigPath(raw); got != filepath.Join(base, "Claude", "config.json") {
			t.Fatalf("%s resolved to %s", raw, got)
		}
	}
	t.Setenv("APPDATA", "")
	if got := resolveConfigPath(`%APPDATA%\x.json`); got != `%APPDATA%\x.json` {
		t.Fatalf("an unset variable resolved to %s", got)
	}
}
