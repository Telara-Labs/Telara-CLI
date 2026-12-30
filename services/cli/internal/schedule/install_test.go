package schedule

// TENG-4300 PL-54. Install, InstallReceiver, Uninstall and UninstallReceiver
// for both launchd and systemd, with HOME pointed at a temp dir (the unit
// directories are derived from it) and the platform and command runner
// replaced, so no real launchctl or systemctl runs and no unit of the
// developer is touched.

import (
	"errors"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"sync"
	"testing"
)

type fakeRunner struct {
	mu    sync.Mutex
	calls []string
	fail  map[string]error // key is the joined command line prefix
}

func (f *fakeRunner) run(name string, args ...string) ([]byte, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	line := name + " " + strings.Join(args, " ")
	f.calls = append(f.calls, line)
	for prefix, err := range f.fail {
		if strings.HasPrefix(line, prefix) {
			return []byte("boom"), err
		}
	}
	return nil, nil
}

func useFakeMachine(t *testing.T, platform string, fail map[string]error) (*fakeRunner, string) {
	t.Helper()
	home := withHome(t)
	f := &fakeRunner{fail: fail}
	oldGOOS, oldRun := goos, runCommand
	goos, runCommand = platform, f.run
	t.Cleanup(func() { goos, runCommand = oldGOOS, oldRun })
	return f, home
}

func read(t *testing.T, p string) string {
	t.Helper()
	b, err := os.ReadFile(p)
	if err != nil {
		t.Fatal(err)
	}
	return string(b)
}

func mustContain(t *testing.T, what, body string, parts ...string) {
	t.Helper()
	for _, p := range parts {
		if !strings.Contains(body, p) {
			t.Errorf("%s is missing %q:\n%s", what, p, body)
		}
	}
}

func TestInstallLaunchdWritesThePlistReloadsItAndIsIdempotent(t *testing.T) {
	f, home := useFakeMachine(t, "darwin", nil)
	st, err := Install()
	if err != nil {
		t.Fatal(err)
	}
	want := filepath.Join(home, "Library", "LaunchAgents", Label+".plist")
	if !st.Installed || st.Path != want || st.Platform != "darwin" {
		t.Fatalf("%+v", st)
	}
	mustContain(t, "plist", read(t, want), "<string>"+Label+"</string>", "<string>scan</string>", "<integer>86400</integer>",
		filepath.Join(home, ".telara", "scan.log"))
	if len(f.calls) != 2 || f.calls[0] != "launchctl unload "+want || f.calls[1] != "launchctl load "+want {
		t.Fatalf("a reload is unload then load, got %v", f.calls)
	}
	if _, err := Install(); err != nil {
		t.Fatal(err)
	}
	entries, _ := os.ReadDir(filepath.Dir(want))
	if len(entries) != 1 {
		t.Fatalf("installing twice must replace the unit, found %d files", len(entries))
	}
	if fi, err := os.Stat(filepath.Join(home, ".telara")); err != nil || (runtime.GOOS != "windows" && fi.Mode().Perm() != 0o700) {
		t.Fatalf("the log dir must be private: %v %v", fi, err)
	}
}

func TestInstallLaunchdReportsAFailedLoadWithTheUnitPathAndNotInstalled(t *testing.T) {
	_, home := useFakeMachine(t, "darwin", map[string]error{"launchctl load": errors.New("exit 1")})
	st, err := Install()
	if err == nil || !strings.Contains(err.Error(), "launchctl load failed") || !strings.Contains(err.Error(), "boom") {
		t.Fatalf("%v", err)
	}
	if st.Installed || st.Path != filepath.Join(home, "Library", "LaunchAgents", Label+".plist") {
		t.Fatalf("a failed load is not installed but names the unit: %+v", st)
	}
}

func TestInstallSystemdWritesServiceAndTimerAndEnablesTheTimer(t *testing.T) {
	f, home := useFakeMachine(t, "linux", nil)
	st, err := Install()
	if err != nil {
		t.Fatal(err)
	}
	dir := filepath.Join(home, ".config", "systemd", "user")
	if !st.Installed || st.Path != filepath.Join(dir, Label+".timer") || st.Platform != "linux" {
		t.Fatalf("%+v", st)
	}
	mustContain(t, "service", read(t, filepath.Join(dir, Label+".service")), "Type=oneshot", " scan\n")
	mustContain(t, "timer", read(t, filepath.Join(dir, Label+".timer")), "OnUnitActiveSec=24h", "Persistent=true", "WantedBy=timers.target")
	if len(f.calls) != 2 || f.calls[0] != "systemctl --user daemon-reload" || f.calls[1] != "systemctl --user enable --now "+Label+".timer" {
		t.Fatalf("%v", f.calls)
	}
}

func TestInstallSystemdReportsAFailedEnable(t *testing.T) {
	useFakeMachine(t, "linux", map[string]error{"systemctl --user enable": errors.New("exit 1")})
	st, err := Install()
	if err == nil || !strings.Contains(err.Error(), "systemctl enable failed") || st.Installed {
		t.Fatalf("%+v %v", st, err)
	}
}

func TestInstallRefusesAnUnsupportedPlatformByName(t *testing.T) {
	f, _ := useFakeMachine(t, "plan9", nil)
	st, err := Install()
	if err == nil || !strings.Contains(err.Error(), "not supported on plan9") || st.Platform != "plan9" || st.Installed {
		t.Fatalf("%+v %v", st, err)
	}
	if len(f.calls) != 0 {
		t.Fatalf("nothing may run on an unsupported platform: %v", f.calls)
	}
	if err := Uninstall(); err != nil {
		t.Fatalf("uninstall on an unsupported platform has nothing to remove: %v", err)
	}
}

func TestUninstallRemovesTheUnitsAbsentIsNotAnErrorAndCurrentFlips(t *testing.T) {
	for _, platform := range []string{"darwin", "linux"} {
		t.Run(platform, func(t *testing.T) {
			f, _ := useFakeMachine(t, platform, nil)
			if err := Uninstall(); err != nil {
				t.Fatalf("absent is not an error: %v", err)
			}
			if _, err := Install(); err != nil {
				t.Fatal(err)
			}
			if !Current().Installed {
				t.Fatal("installed unit must read as installed")
			}
			f.calls = nil
			if err := Uninstall(); err != nil {
				t.Fatal(err)
			}
			if Current().Installed {
				t.Fatal("the unit must be gone after Uninstall")
			}
			if len(f.calls) == 0 {
				t.Fatal("uninstall must stop the job through the service manager")
			}
		})
	}
}

func TestUninstallSystemdRemovesBothUnits(t *testing.T) {
	_, home := useFakeMachine(t, "linux", nil)
	if _, err := Install(); err != nil {
		t.Fatal(err)
	}
	if err := Uninstall(); err != nil {
		t.Fatal(err)
	}
	dir := filepath.Join(home, ".config", "systemd", "user")
	for _, n := range []string{Label + ".service", Label + ".timer"} {
		if _, err := os.Stat(filepath.Join(dir, n)); !os.IsNotExist(err) {
			t.Fatalf("%s must be removed: %v", n, err)
		}
	}
}

func TestInstallReceiverBothPlatformsAndUninstallReceiver(t *testing.T) {
	t.Run("darwin", func(t *testing.T) {
		f, home := useFakeMachine(t, "darwin", nil)
		st, err := InstallReceiver()
		if err != nil {
			t.Fatal(err)
		}
		want := filepath.Join(home, "Library", "LaunchAgents", ReceiverLabel+".plist")
		if !st.Installed || st.Path != want {
			t.Fatalf("%+v", st)
		}
		mustContain(t, "receiver plist", read(t, want), "<string>receiver</string>", "<string>run</string>", "<key>KeepAlive</key>",
			filepath.Join(home, ".telara", "receiver.log"))
		if len(f.calls) != 2 {
			t.Fatalf("%v", f.calls)
		}
		if err := UninstallReceiver(); err != nil {
			t.Fatal(err)
		}
		if _, err := os.Stat(want); !os.IsNotExist(err) {
			t.Fatalf("plist must be removed: %v", err)
		}
		if err := UninstallReceiver(); err != nil {
			t.Fatalf("absent is not an error: %v", err)
		}
	})
	t.Run("linux", func(t *testing.T) {
		f, home := useFakeMachine(t, "linux", nil)
		st, err := InstallReceiver()
		if err != nil {
			t.Fatal(err)
		}
		want := filepath.Join(home, ".config", "systemd", "user", ReceiverLabel+".service")
		if !st.Installed || st.Path != want {
			t.Fatalf("%+v", st)
		}
		mustContain(t, "receiver unit", read(t, want), "receiver run", "Restart=on-failure", "WantedBy=default.target")
		if f.calls[len(f.calls)-1] != "systemctl --user enable --now "+ReceiverLabel+".service" {
			t.Fatalf("%v", f.calls)
		}
		if err := UninstallReceiver(); err != nil {
			t.Fatal(err)
		}
		if _, err := os.Stat(want); !os.IsNotExist(err) {
			t.Fatalf("unit must be removed: %v", err)
		}
	})
	t.Run("load failure", func(t *testing.T) {
		useFakeMachine(t, "darwin", map[string]error{"launchctl load": errors.New("exit 1")})
		if st, err := InstallReceiver(); err == nil || st.Installed {
			t.Fatalf("%+v %v", st, err)
		}
	})
	t.Run("enable failure", func(t *testing.T) {
		useFakeMachine(t, "linux", map[string]error{"systemctl --user enable": errors.New("exit 1")})
		if st, err := InstallReceiver(); err == nil || st.Installed {
			t.Fatalf("%+v %v", st, err)
		}
	})
	t.Run("unsupported", func(t *testing.T) {
		useFakeMachine(t, "plan9", nil)
		if _, err := InstallReceiver(); err == nil || !strings.Contains(err.Error(), "not supported on plan9") {
			t.Fatalf("%v", err)
		}
		if err := UninstallReceiver(); err != nil {
			t.Fatal(err)
		}
	})
}
