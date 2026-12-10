package schedule

import (
	"fmt"
	"os"
	"path/filepath"
	"strings"
)

// CaptureLabel identifies the local capture proxy service. It runs
// `telara capture run` for the current user and is restarted only when it
// exits with a failure. This file writes that unit. It does not point a
// client at the proxy, and it does not enroll the device.
const CaptureLabel = "dev.telara.cli.capture"

// InstallCapture registers the capture service for the current user.
// Windows is refused and no unit is written.
func InstallCapture() (Status, error) {
	if goos == "windows" {
		return Status{Platform: goos}, fmt.Errorf("capture is not supported on windows yet")
	}
	exe, err := os.Executable()
	if err != nil {
		return Status{}, fmt.Errorf("resolve telara binary path: %w", err)
	}
	if exe, err = filepath.EvalSymlinks(exe); err != nil {
		return Status{}, fmt.Errorf("resolve telara binary symlink: %w", err)
	}
	logFile, err := logPath()
	if err != nil {
		return Status{}, err
	}
	logFile = filepath.Join(filepath.Dir(logFile), "capture.log")
	if err := os.MkdirAll(filepath.Dir(logFile), 0o700); err != nil {
		return Status{}, fmt.Errorf("create log dir: %w", err)
	}
	switch goos {
	case "darwin":
		home, err := os.UserHomeDir()
		if err != nil {
			return Status{}, err
		}
		path := filepath.Join(home, "Library", "LaunchAgents", CaptureLabel+".plist")
		if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
			return Status{}, err
		}
		plist := `<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0">
<dict>
	<key>Label</key>
	<string>` + CaptureLabel + `</string>
	<key>ProgramArguments</key>
	<array>
		<string>` + exe + `</string>
		<string>capture</string>
		<string>run</string>
	</array>
	<key>RunAtLoad</key>
	<true/>
	<key>KeepAlive</key>
	<dict>
		<key>SuccessfulExit</key>
		<false/>
	</dict>
	<key>ThrottleInterval</key>
	<integer>30</integer>
	<key>StandardOutPath</key>
	<string>` + logFile + `</string>
	<key>StandardErrorPath</key>
	<string>` + logFile + `</string>
	<key>ProcessType</key>
	<string>Background</string>
</dict>
</plist>
`
		if err := os.WriteFile(path, []byte(plist), 0o644); err != nil {
			return Status{}, fmt.Errorf("write %s: %w", path, err)
		}
		_, _ = runCommand("launchctl", "unload", path)
		if out, err := runCommand("launchctl", "load", path); err != nil {
			return Status{Path: path, Platform: "darwin"}, fmt.Errorf("launchctl load failed: %w: %s", err, strings.TrimSpace(string(out)))
		}
		return Status{Installed: true, Path: path, Platform: "darwin"}, nil
	case "linux":
		dir, err := systemdUserDir()
		if err != nil {
			return Status{}, err
		}
		if err := os.MkdirAll(dir, 0o755); err != nil {
			return Status{}, err
		}
		unit := `[Unit]
Description=Telara capture proxy
Documentation=https://telara.dev

[Service]
ExecStart=` + exe + ` capture run
Restart=on-failure
RestartSec=30

[Install]
WantedBy=default.target
`
		path := filepath.Join(dir, CaptureLabel+".service")
		if err := os.WriteFile(path, []byte(unit), 0o644); err != nil {
			return Status{}, fmt.Errorf("write service unit: %w", err)
		}
		_, _ = runCommand("systemctl", "--user", "daemon-reload")
		if out, err := runCommand("systemctl", "--user", "enable", "--now", CaptureLabel+".service"); err != nil {
			return Status{Path: path, Platform: "linux"}, fmt.Errorf("systemctl enable failed: %w: %s", err, strings.TrimSpace(string(out)))
		}
		return Status{Installed: true, Path: path, Platform: "linux"}, nil
	}
	return Status{Platform: goos}, fmt.Errorf("capture is not supported on %s yet", goos)
}

// CaptureUnitPath is the per-user unit file. It does not say the process is running.
func CaptureUnitPath() (string, error) {
	switch goos {
	case "darwin":
		home, err := os.UserHomeDir()
		if err != nil {
			return "", err
		}
		return filepath.Join(home, "Library", "LaunchAgents", CaptureLabel+".plist"), nil
	case "linux":
		dir, err := systemdUserDir()
		if err != nil {
			return "", err
		}
		return filepath.Join(dir, CaptureLabel+".service"), nil
	case "windows":
		return "", fmt.Errorf("capture is not supported on windows yet")
	default:
		return "", fmt.Errorf("capture is not supported on %s yet", goos)
	}
}

// UninstallCapture removes the capture service. Absent is not an error.
// The receiver unit is left in place.
func UninstallCapture() error {
	switch goos {
	case "windows":
		return nil
	case "darwin":
		home, err := os.UserHomeDir()
		if err != nil {
			return err
		}
		path := filepath.Join(home, "Library", "LaunchAgents", CaptureLabel+".plist")
		_, _ = runCommand("launchctl", "unload", path)
		if err := os.Remove(path); err != nil && !os.IsNotExist(err) {
			return err
		}
	case "linux":
		dir, err := systemdUserDir()
		if err != nil {
			return err
		}
		_, _ = runCommand("systemctl", "--user", "disable", "--now", CaptureLabel+".service")
		if err := os.Remove(filepath.Join(dir, CaptureLabel+".service")); err != nil && !os.IsNotExist(err) {
			return err
		}
		_, _ = runCommand("systemctl", "--user", "daemon-reload")
	}
	return nil
}
