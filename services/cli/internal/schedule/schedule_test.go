package schedule

import (
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
)

// TENG-4300 PL-54. Install, InstallReceiver and Uninstall load and unload real
// launchd or systemd units for the user running the tests, so they are not run
// here (a test run must never change a developer's scheduled jobs). Open
// debt on PL-54: those three need a disposable Linux container receipt.
// What is covered is the read-only surface, with HOME pointed at a temp dir.
func withHome(t *testing.T) string {
	t.Helper()
	home := t.TempDir()
	t.Setenv("HOME", home)
	return home
}

func TestLabelsAndDefaultsAreStable(t *testing.T) {
	if Label != "dev.telara.cli.scan" || ReceiverLabel != "dev.telara.cli.receiver" || DefaultInterval != "24h" {
		t.Fatalf("%q %q %q", Label, ReceiverLabel, DefaultInterval)
	}
	if Label == ReceiverLabel {
		t.Fatal("the scan job and the receiver must not share a unit name")
	}
}

func TestCurrentReportsNotInstalledUnderAnEmptyHomeThenInstalledWhenTheUnitExists(t *testing.T) {
	home := withHome(t)
	st := Current()
	if st.Installed {
		t.Fatalf("an empty home cannot have the job installed: %+v", st)
	}
	switch runtime.GOOS {
	case "darwin":
		want := filepath.Join(home, "Library", "LaunchAgents", Label+".plist")
		if st.Platform != "darwin" || st.Path != want {
			t.Fatalf("%+v want path %s", st, want)
		}
		if err := os.MkdirAll(filepath.Dir(want), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(want, []byte("x"), 0o644); err != nil {
			t.Fatal(err)
		}
	case "linux":
		want := filepath.Join(home, ".config", "systemd", "user", Label+".timer")
		if st.Platform != "linux" || st.Path != want {
			t.Fatalf("%+v want path %s", st, want)
		}
		if err := os.MkdirAll(filepath.Dir(want), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(want, []byte("x"), 0o644); err != nil {
			t.Fatal(err)
		}
	default:
		if st.Detail != "unsupported" || st.Platform != runtime.GOOS {
			t.Fatalf("unsupported platform must say so: %+v", st)
		}
		return
	}
	if got := Current(); !got.Installed || got.Path != st.Path {
		t.Fatalf("a present unit must read as installed: %+v", got)
	}
}

func TestPathHelpersLiveUnderTheUsersHomeAndNeverElsewhere(t *testing.T) {
	home := withHome(t)
	lp, err := logPath()
	if err != nil || lp != filepath.Join(home, ".telara", "scan.log") {
		t.Fatalf("%q %v", lp, err)
	}
	pp, err := launchdPlistPath()
	if err != nil || !strings.HasPrefix(pp, home) || !strings.HasSuffix(pp, Label+".plist") {
		t.Fatalf("%q %v", pp, err)
	}
	sd, err := systemdUserDir()
	if err != nil || !strings.HasPrefix(sd, home) {
		t.Fatalf("%q %v", sd, err)
	}
}
