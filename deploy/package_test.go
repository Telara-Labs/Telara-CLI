package deploy

import (
	"encoding/xml"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
)

func read(t *testing.T, name string) string {
	t.Helper()
	raw, err := os.ReadFile(filepath.FromSlash(name))
	if err != nil {
		t.Fatal(err)
	}
	return string(raw)
}

func wellFormed(t *testing.T, name string) {
	t.Helper()
	d := xml.NewDecoder(strings.NewReader(read(t, name)))
	for {
		if _, err := d.Token(); err == io.EOF {
			return
		} else if err != nil {
			t.Fatalf("%s: %v", name, err)
		}
	}
}

func TestPkgContainsBothLaunchAgents(t *testing.T) {
	for _, name := range []string{"macos/Distribution.xml", "macos/dev.telara.cli.scan.plist", "macos/dev.telara.cli.receiver.plist"} {
		wellFormed(t, name)
	}
	for _, name := range []string{"macos/dev.telara.cli.scan.plist", "macos/dev.telara.cli.receiver.plist"} {
		if !strings.Contains(read(t, name), "/usr/local/bin/telara ") {
			t.Errorf("%s does not run /usr/local/bin/telara", name)
		}
	}
	if runtime.GOOS != "darwin" {
		t.Skip("pkgbuild and pkgutil exist only on macOS")
	}
	dir := t.TempDir()
	binary := filepath.Join(dir, "telara")
	if err := os.WriteFile(binary, []byte("#!/bin/sh\n"), 0o755); err != nil {
		t.Fatal(err)
	}
	pkg, expanded := filepath.Join(dir, "telara.pkg"), filepath.Join(dir, "expanded")
	for _, args := range [][]string{
		{"sh", "macos/build-pkg.sh", binary, "0.0.1", pkg},
		{"pkgutil", "--expand-full", pkg, expanded},
	} {
		if out, err := exec.Command(args[0], args[1:]...).CombinedOutput(); err != nil {
			t.Fatalf("%v: %v\n%s", args, err, out)
		}
	}
	payload := filepath.Join(expanded, "component.pkg", "Payload")
	for _, name := range []string{
		"usr/local/bin/telara",
		"usr/local/share/telara/uninstall.sh",
		"Library/LaunchAgents/dev.telara.cli.scan.plist",
		"Library/LaunchAgents/dev.telara.cli.receiver.plist",
	} {
		if _, err := os.Stat(filepath.Join(payload, name)); err != nil {
			t.Errorf("the package lacks %s: %v", name, err)
		}
	}
}

func TestDebInstallsTimerAndReceiver(t *testing.T) {
	release := read(t, "../.goreleaser.yaml")
	postinstall := read(t, "linux/postinstall.sh")
	for _, unit := range []string{"scan.service", "scan.timer", "scan.path", "receiver.service", "receiver.path"} {
		name := "dev.telara.cli." + unit
		read(t, "linux/"+name)
		if !strings.Contains(release, "dst: /usr/lib/systemd/user/"+name) {
			t.Errorf("the packages do not place %s under /usr/lib/systemd/user/", name)
		}
		if unit != "scan.service" && !strings.Contains(postinstall, name) {
			t.Errorf("postinstall does not enable %s", name)
		}
	}
	if !strings.Contains(postinstall, "systemctl --global enable") {
		t.Error("postinstall does not enable the units for every user")
	}
}

func uninstallOnStubs(t *testing.T, homes []string, failFor string) (calls string, exitErr error) {
	t.Helper()
	bin, log := t.TempDir(), filepath.Join(t.TempDir(), "calls")
	stubs := map[string]string{
		"id":        "echo 0",
		"dscl":      "printf '%s\\n' '" + "u " + strings.Join(homes, "' 'u ") + "'",
		"ls":        "exit 0",
		"stat":      "echo someone",
		"sudo":      `echo "sudo $*" >>"` + log + `"; case "$*" in *"HOME=` + failFor + ` "*) exit 1 ;; esac`,
		"who":       "exit 0",
		"rm":        `echo "rm $*" >>"` + log + `"`,
		"launchctl": "exit 0",
		"pkgutil":   "exit 0",
	}
	for name, body := range stubs {
		if err := os.WriteFile(filepath.Join(bin, name), []byte("#!/bin/sh\n"+body+"\n"), 0o755); err != nil {
			t.Fatal(err)
		}
	}
	cmd := exec.Command("/bin/sh", "macos/uninstall.sh")
	cmd.Env = append(os.Environ(), "PATH="+bin+string(os.PathListSeparator)+os.Getenv("PATH"))
	_, exitErr = cmd.CombinedOutput()
	raw, err := os.ReadFile(log)
	if err != nil && !os.IsNotExist(err) {
		t.Fatal(err)
	}
	return string(raw), exitErr
}

func TestUninstallRestoresQuarantine(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("the script runs on macOS")
	}
	first, second := t.TempDir(), t.TempDir()
	for _, home := range []string{first, second} {
		if err := os.Mkdir(filepath.Join(home, ".telara"), 0o700); err != nil {
			t.Fatal(err)
		}
	}

	calls, err := uninstallOnStubs(t, []string{first, second}, "/nobody")
	if err != nil {
		t.Fatalf("uninstall failed: %v\n%s", err, calls)
	}
	for _, home := range []string{first, second} {
		if !strings.Contains(calls, "HOME="+home+" /usr/local/bin/telara device uninstall") {
			t.Errorf("no restore ran for %s:\n%s", home, calls)
		}
	}
	if !strings.Contains(calls, "rm -f /Library/LaunchAgents") {
		t.Errorf("the package files were not removed:\n%s", calls)
	}

	calls, err = uninstallOnStubs(t, []string{first, second}, first)
	if err == nil {
		t.Error("uninstall succeeded although one person's files were not restored")
	}
	if strings.Contains(calls, "rm ") {
		t.Errorf("files were removed after a failed restore:\n%s", calls)
	}
}

func TestWindowsInstallerEnrollsSilently(t *testing.T) {
	installer := read(t, "windows/telara.wxs")
	for _, want := range []string{`Property Id="ENROLL_TOKEN" Secure="yes" Hidden="yes"`, `HideTarget="yes"`, "enroll-capture.ps1"} {
		if !strings.Contains(installer, want) {
			t.Errorf("the installer lacks %s", want)
		}
	}
	script := read(t, "windows/enroll-capture.ps1")
	for _, want := range []string{"device enroll", "capture install"} {
		if !strings.Contains(script, want) {
			t.Errorf("enrollment does not run %s", want)
		}
	}
}

func TestWindowsInstallerRegistersBothTasks(t *testing.T) {
	for _, name := range []string{"windows/telara.wxs", "windows/scan-task.xml", "windows/receiver-task.xml"} {
		wellFormed(t, name)
	}
	register := read(t, "windows/register-tasks.ps1")
	installer := read(t, "windows/telara.wxs")
	for _, want := range []string{"scan-task.xml", "receiver-task.xml"} {
		if !strings.Contains(register, want) || !strings.Contains(installer, want) {
			t.Errorf("%s is not both installed and registered", want)
		}
	}
	for _, name := range []string{"windows/scan-task.xml", "windows/receiver-task.xml"} {
		if !strings.Contains(read(t, name), "<GroupId>S-1-5-32-545</GroupId>") {
			t.Errorf("%s is not registered for all users", name)
		}
	}
}
