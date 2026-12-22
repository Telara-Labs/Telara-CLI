package schedule

import (
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestInstallCaptureWritesTheUnitAndLeavesTheReceiver(t *testing.T) {
	t.Run("darwin", func(t *testing.T) {
		f, home := useFakeMachine(t, "darwin", nil)
		if _, err := InstallReceiver(); err != nil {
			t.Fatal(err)
		}
		st, err := InstallCapture()
		if err != nil {
			t.Fatal(err)
		}
		want := filepath.Join(home, "Library", "LaunchAgents", CaptureLabel+".plist")
		if !st.Installed || st.Path != want || st.Platform != "darwin" {
			t.Fatalf("%+v", st)
		}
		body := read(t, want)
		mustContain(t, "capture plist", body, "<string>"+CaptureLabel+"</string>", "<string>capture</string>", "<string>run</string>",
			"<key>SuccessfulExit</key>", "<false/>", filepath.Join(home, ".telara", "capture.log"))
		if strings.Contains(body, "receiver") {
			t.Fatal("the capture unit names the receiver")
		}
		receiver := filepath.Join(home, "Library", "LaunchAgents", ReceiverLabel+".plist")
		if err := UninstallCapture(); err != nil {
			t.Fatal(err)
		}
		if _, err := os.Stat(want); !os.IsNotExist(err) {
			t.Fatalf("capture plist must be removed: %v", err)
		}
		if _, err := os.Stat(receiver); err != nil {
			t.Fatal(err)
		}
		if err := UninstallCapture(); err != nil {
			t.Fatalf("absent is not an error: %v", err)
		}
		var loads int
		for _, call := range f.calls {
			if strings.HasPrefix(call, "launchctl load ") && strings.Contains(call, CaptureLabel) {
				loads++
			}
		}
		if loads != 1 {
			t.Fatalf("launchctl calls %v", f.calls)
		}
	})
	t.Run("linux", func(t *testing.T) {
		f, home := useFakeMachine(t, "linux", nil)
		st, err := InstallCapture()
		if err != nil {
			t.Fatal(err)
		}
		want := filepath.Join(home, ".config", "systemd", "user", CaptureLabel+".service")
		if !st.Installed || st.Path != want {
			t.Fatalf("%+v", st)
		}
		mustContain(t, "capture unit", read(t, want), "capture run", "Restart=on-failure")
		if f.calls[len(f.calls)-1] != "systemctl --user enable --now "+CaptureLabel+".service" {
			t.Fatalf("%v", f.calls)
		}
		if err := UninstallCapture(); err != nil {
			t.Fatal(err)
		}
		if _, err := os.Stat(want); !os.IsNotExist(err) {
			t.Fatalf("unit must be removed: %v", err)
		}
	})
	t.Run("windows registers the service", func(t *testing.T) {
		f, _ := useFakeMachine(t, "windows", nil)
		removed := false
		old := removeWindowsSettings
		removeWindowsSettings = func() error { removed = true; return nil }
		t.Cleanup(func() { removeWindowsSettings = old })
		old2 := runCommand
		installed := false
		runCommand = func(name string, args ...string) ([]byte, error) {
			out, err := old2(name, args...)
			if len(args) > 0 && args[0] == "create" {
				installed = true
			}
			if len(args) > 0 && args[0] == "query" {
				if !installed {
					return []byte("FAILED 1060"), errors.New("exit 1060")
				}
				return []byte("        STATE              : 4  RUNNING"), nil
			}
			return out, err
		}
		st, err := InstallCapture()
		if err != nil || !st.Installed {
			t.Fatalf("%+v %v", st, err)
		}
		calls := strings.Join(f.calls, "\n")
		mustContain(t, "service calls", calls, "sc.exe create TelaraCapture", "capture run", "sc.exe sdset TelaraCapture", "sc.exe start TelaraCapture")
		if err := UninstallCapture(); err != nil {
			t.Fatal(err)
		}
		if !removed || !strings.Contains(strings.Join(f.calls, "\n"), "sc.exe delete TelaraCapture") {
			t.Fatalf("%v %v", removed, f.calls)
		}
	})
	t.Run("load failure", func(t *testing.T) {
		useFakeMachine(t, "darwin", map[string]error{"launchctl load": errors.New("exit 1")})
		if st, err := InstallCapture(); err == nil || st.Installed {
			t.Fatalf("%+v %v", st, err)
		}
	})
}
