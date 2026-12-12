package cmd

import (
	"context"
	"encoding/json"
	"fmt"
	"net"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
	"time"

	"gitlab.com/telara-labs/telara-cli/services/cli/internal/api"
	"gitlab.com/telara-labs/telara-cli/services/cli/internal/capture"
	"gitlab.com/telara-labs/telara-cli/services/cli/internal/schedule"
)

func TestCaptureInstallPointsClientsAndUninstallRestoresThem(t *testing.T) {
	home := t.TempDir()
	t.Setenv("HOME", home)
	previous := captureEnroll
	captureEnroll = func() error { return nil }
	t.Cleanup(func() { captureEnroll = previous })
	oldOS, oldInstall, oldUninstall := captureGOOS, installCapture, uninstallCapture
	t.Cleanup(func() {
		captureGOOS, installCapture, uninstallCapture = oldOS, oldInstall, oldUninstall
	})
	captureGOOS = "darwin"
	var installed int
	installCapture = func() (schedule.Status, error) {
		installed++
		path, err := schedule.CaptureUnitPath()
		if err != nil {
			return schedule.Status{}, err
		}
		if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
			return schedule.Status{}, err
		}
		if err := os.WriteFile(path, []byte("unit"), 0o644); err != nil {
			return schedule.Status{}, err
		}
		return schedule.Status{Installed: true, Path: path, Platform: "darwin"}, nil
	}
	uninstallCapture = func() error {
		path, err := schedule.CaptureUnitPath()
		if err != nil {
			return err
		}
		err = os.Remove(path)
		if err != nil && !os.IsNotExist(err) {
			return err
		}
		return nil
	}
	if err := installCaptureCommand(false); err != nil {
		t.Fatal(err)
	}
	if installed != 1 {
		t.Fatalf("service installs %d", installed)
	}
	claude, err := os.ReadFile(filepath.Join(home, ".claude", "settings.json"))
	if err != nil {
		t.Fatal(err)
	}
	codex, err := os.ReadFile(filepath.Join(home, ".codex", "config.toml"))
	if err != nil {
		t.Fatal(err)
	}
	state, err := os.ReadFile(filepath.Join(home, ".telara", "capture", "state.json"))
	if err != nil {
		t.Fatal(err)
	}
	var st capture.State
	if err := json.Unmarshal(state, &st); err != nil || st.Port == 0 {
		t.Fatal(err)
	}
	port := strconv.Itoa(st.Port)
	if !strings.Contains(string(claude), "ANTHROPIC_BASE_URL") || !strings.Contains(string(claude), port) {
		t.Fatalf("claude settings %s", claude)
	}
	if !strings.Contains(string(codex), "OPENAI_BASE_URL") || !strings.Contains(string(codex), port) {
		t.Fatalf("codex config %s", codex)
	}
	status := captureStatusText()
	for _, want := range []string{
		"capture unit installed",
		"not running",
		"capture_silent",
		"fail closed at the proxy, observed bypass at the OS level",
		"a raw git push that the proxy cannot see is not covered",
		"a second user on this host that the proxy does not see is not covered",
		"apps that ignore proxy settings are not covered",
		"not covered, no documented base URL setting",
		"base URL set",
		"a failed peer lookup follows the fail closed mode",
	} {
		if !strings.Contains(status, want) {
			t.Fatalf("status missing %q\n%s", want, status)
		}
	}
	if err := uninstallCaptureCommand(); err != nil {
		t.Fatal(err)
	}
	if _, err := os.Stat(filepath.Join(home, ".claude", "settings.json")); !os.IsNotExist(err) {
		t.Fatalf("settings must be removed: %v", err)
	}
	if _, err := os.Stat(filepath.Join(home, ".codex", "config.toml")); !os.IsNotExist(err) {
		t.Fatalf("codex config must be removed: %v", err)
	}
	if _, err := os.Stat(filepath.Join(home, "Library", "LaunchAgents", schedule.CaptureLabel+".plist")); !os.IsNotExist(err) {
		t.Fatal("unit must be removed")
	}
}

func TestCaptureInstallRefusesWhenEnrollmentFails(t *testing.T) {
	home := t.TempDir()
	t.Setenv("HOME", home)
	previousEnroll, previousRevoked := captureEnroll, captureRevoked
	captureEnroll = func() error { return fmt.Errorf("register the capture device: not logged in") }
	captureRevoked = func(context.Context) (bool, *api.ReceiverWait, error) { return true, nil, nil }
	t.Cleanup(func() {
		captureEnroll = previousEnroll
		captureRevoked = previousRevoked
	})
	if err := installCaptureCommand(false); err == nil || err.Error() != "register the capture device: not logged in" {
		t.Fatal(err)
	}
	if _, err := os.Stat(filepath.Join(home, ".claude")); !os.IsNotExist(err) {
		t.Fatal("a refused enrollment wrote a client setting")
	}
	if _, err := os.Stat(filepath.Join(home, ".telara", "capture", "state.json")); !os.IsNotExist(err) {
		t.Fatal("a refused enrollment wrote the capture state")
	}
	if err := runCaptureCommand(context.Background()); err == nil || err.Error() != "capture enrollment was revoked" {
		t.Fatal(err)
	}
}

func TestCaptureUninstallRestoresBytesAndAFailedUndoKeepsTheUnit(t *testing.T) {
	home := t.TempDir()
	t.Setenv("HOME", home)
	previous := captureEnroll
	captureEnroll = func() error { return nil }
	oldOS, oldInstall, oldUninstall := captureGOOS, installCapture, uninstallCapture
	t.Cleanup(func() {
		captureEnroll = previous
		captureGOOS, installCapture, uninstallCapture = oldOS, oldInstall, oldUninstall
	})
	captureGOOS = "darwin"
	var removed int
	installCapture = func() (schedule.Status, error) {
		path, err := schedule.CaptureUnitPath()
		if err != nil {
			return schedule.Status{}, err
		}
		if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
			return schedule.Status{}, err
		}
		if err := os.WriteFile(path, []byte("unit"), 0o644); err != nil {
			return schedule.Status{}, err
		}
		return schedule.Status{Installed: true, Path: path, Platform: "darwin"}, nil
	}
	uninstallCapture = func() error {
		removed++
		path, err := schedule.CaptureUnitPath()
		if err != nil {
			return err
		}
		return os.Remove(path)
	}
	claudePath := filepath.Join(home, ".claude", "settings.json")
	codexPath := filepath.Join(home, ".codex", "config.toml")
	claudeBefore := []byte("{\n  \"theme\": \"dark\",\n  \"env\": {\"OTHER\": \"stay\", \"ANTHROPIC_BASE_URL\": \"https://kept.example\"}\n}\n")
	codexBefore := []byte("other = \"stay\"\nOPENAI_BASE_URL = \"https://kept.example\"\n")
	if err := os.MkdirAll(filepath.Dir(claudePath), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.MkdirAll(filepath.Dir(codexPath), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(claudePath, claudeBefore, 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(codexPath, codexBefore, 0o600); err != nil {
		t.Fatal(err)
	}
	if err := installCaptureCommand(false); err != nil {
		t.Fatal(err)
	}
	if err := uninstallCaptureCommand(); err != nil {
		t.Fatal(err)
	}
	claudeAfter, err := os.ReadFile(claudePath)
	if err != nil {
		t.Fatal(err)
	}
	codexAfter, err := os.ReadFile(codexPath)
	if err != nil {
		t.Fatal(err)
	}
	if string(claudeAfter) != string(claudeBefore) || string(codexAfter) != string(codexBefore) {
		t.Fatalf("restore changed bytes\nclaude %q\ncodex %q", claudeAfter, codexAfter)
	}
	if removed != 1 {
		t.Fatalf("unit removals %d", removed)
	}

	if err := installCaptureCommand(false); err != nil {
		t.Fatal(err)
	}
	restorePath := filepath.Join(home, ".telara", "capture", "restore.json")
	if err := os.WriteFile(restorePath, []byte(`[{"name":"not-a-client","token":{"Path":"/tmp/absent","Existed":false}}]`), 0o600); err != nil {
		t.Fatal(err)
	}
	err = uninstallCaptureCommand()
	if err == nil || err.Error() != "capture cannot restore not-a-client" {
		t.Fatal(err)
	}
	if removed != 1 {
		t.Fatal("a failed undo removed the unit")
	}
	unitPath, err := schedule.CaptureUnitPath()
	if err != nil {
		t.Fatal(err)
	}
	if _, err := os.Stat(unitPath); err != nil {
		t.Fatal(err)
	}
	if _, err := os.Stat(restorePath); err != nil {
		t.Fatal("a failed undo deleted the restore file")
	}
}

func TestCaptureRunSandboxDoesNotPollAndCannotPrompt(t *testing.T) {
	previousRevoked, previousConfig, previousPrompt := captureRevoked, captureConfigFile, captureNonInteractive
	t.Cleanup(func() {
		captureRevoked, captureConfigFile, captureNonInteractive = previousRevoked, previousConfig, previousPrompt
	})
	captureRevoked = func(context.Context) (bool, *api.ReceiverWait, error) {
		t.Fatal("sandbox mode polled the receiver")
		return false, nil, nil
	}
	dir := t.TempDir()
	key := filepath.Join(dir, "key")
	if err := os.WriteFile(key, []byte("secret-key-value"), 0o600); err != nil {
		t.Fatal(err)
	}
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	port := ln.Addr().(*net.TCPAddr).Port
	ln.Close()
	body := `{
  "api_url": "https://api.telara.dev",
  "listen": "127.0.0.1:` + strconv.Itoa(port) + `",
  "credential": {"method": "service_key", "key_file": "` + key + `"},
  "profile": {"fail_mode": {"llm": "fail_closed", "mcp": "fail_closed", "other": "fail_closed"}, "max_offline_seconds": 600}
}`
	path := filepath.Join(dir, "config.json")
	if err := os.WriteFile(path, []byte(body), 0o600); err != nil {
		t.Fatal(err)
	}
	captureConfigFile = path
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	if err := runCaptureCommand(ctx); err != nil {
		t.Fatal(err)
	}
	captureNonInteractive = true
	if err := capturePrompt("login"); err == nil || err.Error() != "capture cannot prompt: login" {
		t.Fatal(err)
	}
}

func TestCaptureInstallOnWindowsWritesNothing(t *testing.T) {
	home := t.TempDir()
	t.Setenv("HOME", home)
	oldOS, oldInstall := captureGOOS, installCapture
	t.Cleanup(func() { captureGOOS, installCapture = oldOS, oldInstall })
	captureGOOS = "windows"
	installCapture = func() (schedule.Status, error) {
		t.Fatal("windows called the service installer")
		return schedule.Status{}, nil
	}
	err := installCaptureCommand(false)
	if err == nil || err.Error() != "capture is not supported on windows yet" {
		t.Fatal(err)
	}
	if _, err := os.Stat(filepath.Join(home, ".claude")); !os.IsNotExist(err) {
		t.Fatal("windows wrote a client setting")
	}
	if !strings.Contains(captureStatusText(), "capture is not supported on windows yet") {
		t.Fatal(captureStatusText())
	}
}

func TestCaptureStatus_AlertsOnlyAfterTheProxyHasBeenGone(t *testing.T) {
	home := t.TempDir()
	t.Setenv("HOME", home)
	path := filepath.Join(home, ".telara", "capture", "state.json")
	if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
		t.Fatal(err)
	}
	write := func(ago time.Duration) {
		body := []byte(`{"port":1,"last_seen":"` + time.Now().Add(-ago).UTC().Format(time.RFC3339Nano) + `"}`)
		if err := os.WriteFile(path, body, 0o600); err != nil {
			t.Fatal(err)
		}
	}
	write(30 * time.Second)
	if status := captureStatusText(); strings.Contains(status, "capture_silent") || !strings.Contains(status, "not running") {
		t.Fatalf("a recent stop raised an alert\n%s", status)
	}
	write(capture.CaptureSilentAfter)
	if status := captureStatusText(); !strings.Contains(status, "capture_silent") || !strings.Contains(status, capture.CaptureFailOpenSentence) {
		t.Fatalf("an old stop did not raise the alert\n%s", status)
	}
	kept, err := os.ReadFile(path)
	if err != nil || !strings.Contains(string(kept), `"port":1`) {
		t.Fatalf("status rewrote the port: %s", kept)
	}
}

func TestCaptureRunListensUntilCancelled(t *testing.T) {
	home := t.TempDir()
	t.Setenv("HOME", home)
	port, err := capture.EnsurePort()
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	done := make(chan error, 1)
	go func() { done <- capture.Run(ctx) }()
	deadline := time.Now().Add(2 * time.Second)
	var dialErr error
	for {
		conn, err := net.DialTimeout("tcp", net.JoinHostPort("127.0.0.1", strconv.Itoa(port)), 50*time.Millisecond)
		if err == nil {
			conn.Close()
			break
		}
		dialErr = err
		if time.Now().After(deadline) {
			t.Fatal(dialErr)
		}
		time.Sleep(20 * time.Millisecond)
	}
	running := captureStatusText()
	if !strings.Contains(running, "\nrunning\n") || strings.Contains(running, "capture_silent") {
		t.Fatalf("a running proxy raised an alert\n%s", running)
	}
	seen, err := os.ReadFile(filepath.Join(home, ".telara", "capture", "state.json"))
	if err != nil {
		t.Fatal(err)
	}
	var recorded capture.State
	if err := json.Unmarshal(seen, &recorded); err != nil || recorded.LastSeen.IsZero() || time.Since(recorded.LastSeen) > time.Minute {
		t.Fatalf("last seen %+v", recorded)
	}
	cancel()
	select {
	case err := <-done:
		if err != nil {
			t.Fatal(err)
		}
	case <-time.After(2 * time.Second):
		t.Fatal("capture run did not stop")
	}
}

func TestCaptureStatus_ShowsThePinAndAClosedClass(t *testing.T) {
	home := t.TempDir()
	t.Setenv("HOME", home)
	path := filepath.Join(home, ".telara", "capture", "status.json")
	if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
		t.Fatal(err)
	}
	body := []byte(`{"pinned_version":"9.9.9","closed":["llm"]}`)
	if err := os.WriteFile(path, body, 0o600); err != nil {
		t.Fatal(err)
	}
	status := captureStatusText()
	for _, line := range []string{"pinned version 9.9.9", "llm is closed, bypass queue is full", capture.UpdatesSentence} {
		if !strings.Contains(status, line) {
			t.Fatalf("missing %q\n%s", line, status)
		}
	}
	if strings.Contains(status, "refused") {
		t.Fatalf("the pin was enforced\n%s", status)
	}
}

func TestCaptureRunPassesTheWaitProfileToTheProxy(t *testing.T) {
	t.Setenv("HOME", t.TempDir())
	previousRevoked, previousLoop, previousListen := captureRevoked, captureProfileLoop, captureListen
	t.Cleanup(func() {
		captureRevoked, captureProfileLoop, captureListen = previousRevoked, previousLoop, previousListen
	})
	raw := json.RawMessage(`{"blocked_destinations":["api.moonshot.cn"]}`)
	captureRevoked = func(context.Context) (bool, *api.ReceiverWait, error) {
		return false, &api.ReceiverWait{Version: "v9", CaptureProfile: raw}, nil
	}
	started := make(chan string, 1)
	captureProfileLoop = func(ctx context.Context, _ func(error), _ chan<- capture.ProfileUpdate, since string) error {
		started <- since
		<-ctx.Done()
		return nil
	}
	captureListen = func(_ context.Context, updates <-chan capture.ProfileUpdate, cfg capture.LaptopConfig) error {
		got := <-updates
		if got.Version != "v9" || string(got.Raw) != string(raw) {
			t.Fatalf("profile %s %s", got.Version, got.Raw)
		}
		if cfg.APIURL == "" {
			t.Fatal("the real command passed no API URL to the proxy")
		}
		return nil
	}
	if err := runCaptureCommand(context.Background()); err != nil {
		t.Fatal(err)
	}
	if since := <-started; since != "v9" {
		t.Fatalf("next wait started at %q", since)
	}
}
