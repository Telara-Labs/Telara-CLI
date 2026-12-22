package schedule

import (
	"fmt"
	"strings"

	"gitlab.com/telara-labs/telara-cli/services/cli/internal/capture"
)

const scNotInstalled = "1060"

var removeWindowsSettings = capture.RemoveWindowsSettings

func CaptureServiceState() (string, error) {
	out, err := runCommand("sc.exe", "query", capture.CaptureServiceName)
	if err != nil {
		if strings.Contains(string(out), scNotInstalled) {
			return "not installed", nil
		}
		return "", fmt.Errorf("query the capture service: %w: %s", err, strings.TrimSpace(string(out)))
	}
	for _, line := range strings.Split(string(out), "\n") {
		if fields := strings.Fields(line); len(fields) > 0 && fields[0] == "STATE" {
			return fields[len(fields)-1], nil
		}
	}
	return "", fmt.Errorf("the capture service query named no state: %s", strings.TrimSpace(string(out)))
}

func scCommand(args ...string) error {
	if out, err := runCommand("sc.exe", args...); err != nil {
		return fmt.Errorf("sc.exe %s: %w: %s", args[0], err, strings.TrimSpace(string(out)))
	}
	return nil
}

func installWindowsCapture(exe string) (Status, error) {
	status := Status{Platform: "windows", Path: capture.CaptureServiceName}
	state, err := CaptureServiceState()
	if err != nil {
		return status, err
	}
	verb := "create"
	if state != "not installed" {
		verb = "config"
	}
	name := capture.CaptureServiceName
	for _, args := range [][]string{
		{verb, name, "binPath=", `"` + exe + `" capture run`, "start=", "auto", "obj=", "LocalSystem", "DisplayName=", "Telara capture"},
		{"sdset", name, capture.CaptureServiceSDDL},
		{"failure", name, "reset=", "86400", "actions=", "restart/30000/restart/30000/restart/30000"},
		{"failureflag", name, "1"},
	} {
		if err := scCommand(args...); err != nil {
			return status, err
		}
	}
	if state != "RUNNING" {
		if err := scCommand("start", name); err != nil {
			return status, err
		}
	}
	status.Installed = true
	return status, nil
}

func uninstallWindowsCapture() error {
	state, err := CaptureServiceState()
	if err != nil {
		return err
	}
	if state != "not installed" {
		if out, err := runCommand("powershell.exe", "-NoProfile", "-NonInteractive", "-Command",
			"Stop-Service -Name "+capture.CaptureServiceName+" -ErrorAction Stop"); err != nil {
			return fmt.Errorf("stop the capture service: %w: %s", err, strings.TrimSpace(string(out)))
		}
		if err := scCommand("delete", capture.CaptureServiceName); err != nil {
			return err
		}
	}
	return removeWindowsSettings()
}
