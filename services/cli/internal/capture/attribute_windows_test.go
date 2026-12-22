//go:build windows

package capture

import (
	"os"
	"path/filepath"
	"testing"
)

func TestWindowsAttributionSigner(t *testing.T) {
	signed := filepath.Join(os.Getenv("SystemRoot"), "System32", "cmd.exe")
	id, err := windowsView{}.identify(0, signed)
	if err != nil {
		t.Fatal(err)
	}
	if id.Strength != "signed" || id.Team != "Microsoft Corporation" {
		t.Fatalf("%+v", id)
	}
	self, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	id, err = windowsView{}.identify(0, self)
	if err != nil {
		t.Fatal(err)
	}
	if id.Strength == "signed" || id.Kind != "unsigned" {
		t.Fatalf("an unsigned program was reported as %+v", id)
	}
}
