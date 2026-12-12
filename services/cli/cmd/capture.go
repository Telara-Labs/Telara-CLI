package cmd

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"os"
	"os/signal"
	"path/filepath"
	"runtime"
	"strings"
	"sync"
	"syscall"
	"time"

	"github.com/spf13/cobra"
	"gitlab.com/telara-labs/telara-cli/services/cli/internal/agent"
	"gitlab.com/telara-labs/telara-cli/services/cli/internal/api"
	"gitlab.com/telara-labs/telara-cli/services/cli/internal/auth"
	"gitlab.com/telara-labs/telara-cli/services/cli/internal/capture"
	"gitlab.com/telara-labs/telara-cli/services/cli/internal/config"
	"gitlab.com/telara-labs/telara-cli/services/cli/internal/discovery"
	"gitlab.com/telara-labs/telara-cli/services/cli/internal/receiver"
	"gitlab.com/telara-labs/telara-cli/services/cli/internal/schedule"
)

var (
	captureGOOS           = runtime.GOOS
	captureNoService      bool
	captureConfigFile     string
	captureNonInteractive bool
	installCapture        = schedule.InstallCapture
	uninstallCapture      = schedule.UninstallCapture
	// captureEnroll registers this device before any local setting is written.
	captureEnroll = func() error {
		client, err := receiverClient(true)
		if err != nil {
			return err
		}
		if err := client.RegisterEstateReceiver(context.Background(), installationKey()); err != nil {
			return fmt.Errorf("register the capture device: %w", err)
		}
		return nil
	}
	// captureRevoked asks whether the server still accepts this device. A
	// revoked receiver is not bound, and the proxy must not keep listening.
	// A still-bound device returns the wait, including its capture profile.
	captureRevoked = func(ctx context.Context) (bool, *api.ReceiverWait, error) {
		client, err := receiverClient(false)
		if err != nil {
			return false, nil, err
		}
		wait, err := client.WaitEstateReceiver(ctx, installationKey(), "capture-revoke-check")
		if err == nil {
			return false, wait, nil
		}
		if strings.Contains(err.Error(), "not the registered receiver") {
			return true, nil, nil
		}
		return false, nil, err
	}
	// captureProfileLoop holds the receiver wait and sends each later profile.
	// Act does nothing. A revoked key stops the proxy and returns that error.
	captureProfileLoop = func(ctx context.Context, stop func(error), updates chan<- capture.ProfileUpdate, since string) error {
		client, err := receiverClient(false)
		if err != nil {
			return err
		}
		r := &receiver.Receiver{
			Control:         client,
			InstallationKey: installationKey(),
			StartVersion:    since,
			Log:             os.Stderr,
			Act:             func(context.Context) error { return nil },
			OnWait: func(w *api.ReceiverWait) {
				if w == nil {
					return
				}
				update := capture.ProfileUpdate{Version: w.Version, Raw: append(json.RawMessage(nil), w.CaptureProfile...)}
				select {
				case <-ctx.Done():
				case updates <- update:
				}
			},
		}
		err = r.Run(ctx)
		if errors.Is(err, receiver.ErrNotBound) {
			fmt.Fprintln(os.Stderr, err)
			stop(err)
			return nil
		}
		return err
	}
	captureListen = capture.RunWithProfilesConfig
)

// captureLaptopConfig builds the real command wiring from the saved CLI
// configuration. The API URL is the configured one, honoring the hidden
// api-url flag through prefs. A missing MCP key stays empty so the proxy
// still listens and the gateway answers the missing credential. Any other
// credential read failure stops the command before it listens.
func captureLaptopConfig() (capture.LaptopConfig, error) {
	apiURL := config.DefaultPrefs().APIURL
	if prefs != nil && prefs.APIURL != "" {
		apiURL = prefs.APIURL
	}
	key, err := auth.LoadMCPKey(apiURL)
	switch {
	case err == nil:
	case errors.Is(err, auth.ErrNoMCPKey):
		key = ""
	default:
		return capture.LaptopConfig{}, err
	}
	return capture.LaptopConfig{
		APIURL:          apiURL,
		MCPKey:          key,
		InstallationKey: installationKey(),
		ReportUpload: func(reports []discovery.DiscoveryReport) error {
			client, err := receiverClient(false)
			if err != nil {
				return err
			}
			return capture.UploadReports(context.Background(), client, reports)
		},
	}, nil
}

func init() {
	captureInstallCmd.Flags().BoolVar(&captureNoService, "no-service", false, "point clients at the proxy without installing the background service")
	captureRunCmd.Flags().StringVar(&captureConfigFile, "config-file", "", "read the workload proxy configuration from this file")
	captureRunCmd.Flags().BoolVar(&captureNonInteractive, "non-interactive", false, "refuse any prompt")
	captureCmd.AddCommand(captureInstallCmd, captureRunCmd, captureStatusCmd, captureUninstallCmd)
	rootCmd.AddCommand(captureCmd)
}

var captureCmd = &cobra.Command{
	Use:   "capture",
	Short: "Point this device's model clients at the local capture proxy",
}

var captureInstallCmd = &cobra.Command{
	Use:   "install",
	Short: "Record a loopback port, point clients at it, and install the capture service",
	RunE: func(cmd *cobra.Command, args []string) error {
		return installCaptureCommand(captureNoService)
	},
}

var captureRunCmd = &cobra.Command{
	Use:   "run",
	Short: "Listen on the recorded capture port",
	RunE: func(cmd *cobra.Command, args []string) error {
		ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
		defer stop()
		return runCaptureCommand(ctx)
	},
}

var captureStatusCmd = &cobra.Command{
	Use:   "status",
	Short: "Show the capture unit, the port, and what is not covered",
	RunE: func(cmd *cobra.Command, args []string) error {
		fmt.Print(captureStatusText())
		return nil
	},
}

var captureUninstallCmd = &cobra.Command{
	Use:   "uninstall",
	Short: "Restore client settings and remove the capture service",
	RunE: func(cmd *cobra.Command, args []string) error {
		return uninstallCaptureCommand()
	},
}

func runCaptureCommand(ctx context.Context) error {
	if captureConfigFile != "" {
		cfg, err := capture.LoadSandboxConfig(captureConfigFile)
		if err != nil {
			return err
		}
		return capture.RunSandbox(ctx, cfg)
	}
	revoked, first, err := captureRevoked(ctx)
	if err != nil {
		return err
	}
	if revoked {
		return fmt.Errorf("capture enrollment was revoked")
	}
	updates := make(chan capture.ProfileUpdate, 1)
	runCtx, cancel := context.WithCancel(ctx)
	defer cancel()
	var stopErr error
	var stopMu sync.Mutex
	stop := func(reason error) {
		stopMu.Lock()
		stopErr = reason
		stopMu.Unlock()
		cancel()
	}
	since := ""
	if first != nil {
		since = first.Version
		updates <- capture.ProfileUpdate{Version: first.Version, Raw: append(json.RawMessage(nil), first.CaptureProfile...)}
	}
	go func() {
		if err := captureProfileLoop(runCtx, stop, updates, since); err != nil && runCtx.Err() == nil {
			stop(err)
		}
	}()
	cfg, cfgErr := captureLaptopConfig()
	if cfgErr != nil {
		return cfgErr
	}
	err = captureListen(runCtx, updates, cfg)
	stopMu.Lock()
	reason := stopErr
	stopMu.Unlock()
	if errors.Is(reason, receiver.ErrNotBound) {
		return nil
	}
	if reason != nil {
		return reason
	}
	return err
}

func capturePrompt(why string) error {
	if captureNonInteractive {
		return fmt.Errorf("capture cannot prompt: %s", why)
	}
	return fmt.Errorf("capture prompt is not available: %s", why)
}

func installCaptureCommand(noService bool) error {
	if captureGOOS == "windows" {
		return fmt.Errorf("capture is not supported on windows yet")
	}
	if err := captureEnroll(); err != nil {
		return err
	}
	port, err := capture.EnsurePort()
	if err != nil {
		return err
	}
	if err := pointCaptureClients(port); err != nil {
		return err
	}
	if noService {
		return nil
	}
	st, err := installCapture()
	if err != nil {
		return err
	}
	fmt.Printf("capture service installed %s\n", st.Path)
	return nil
}

type captureRestore struct {
	Name  string             `json:"name"`
	Token agent.RestoreToken `json:"token"`
}

func pointCaptureClients(port int) error {
	url := fmt.Sprintf("http://127.0.0.1:%d", port)
	path, err := captureRestorePath()
	if err != nil {
		return err
	}
	if _, err := os.Stat(path); err == nil {
		for _, w := range agent.AllWriters() {
			setter, ok := w.(agent.LLMBaseURLWriter)
			if !ok {
				continue
			}
			if _, err := setter.SetLLMBaseURL(agent.ScopeGlobal, url); err != nil {
				return err
			}
		}
		return nil
	} else if !os.IsNotExist(err) {
		return err
	}
	var saved []captureRestore
	for _, w := range agent.AllWriters() {
		setter, ok := w.(agent.LLMBaseURLWriter)
		if !ok {
			continue
		}
		token, err := setter.SetLLMBaseURL(agent.ScopeGlobal, url)
		if err != nil {
			restoreCapture(saved)
			return err
		}
		saved = append(saved, captureRestore{Name: w.Name(), Token: token})
	}
	body, err := json.Marshal(saved)
	if err != nil {
		restoreCapture(saved)
		return err
	}
	if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
		restoreCapture(saved)
		return err
	}
	if err := os.WriteFile(path, body, 0o600); err != nil {
		restoreCapture(saved)
		return err
	}
	return nil
}

func uninstallCaptureCommand() error {
	path, err := captureRestorePath()
	if err != nil {
		return err
	}
	body, err := os.ReadFile(path)
	if err != nil && !os.IsNotExist(err) {
		return err
	}
	if err == nil {
		var saved []captureRestore
		if err := json.Unmarshal(body, &saved); err != nil {
			return fmt.Errorf("capture restore file is not valid JSON")
		}
		if err := restoreCapture(saved); err != nil {
			return err
		}
		if err := os.Remove(path); err != nil && !os.IsNotExist(err) {
			return err
		}
	}
	if err := uninstallCapture(); err != nil {
		return err
	}
	fmt.Println("capture removed")
	return nil
}

func restoreCapture(saved []captureRestore) error {
	for _, item := range saved {
		w := agent.WriterByName(item.Name)
		setter, ok := w.(agent.LLMBaseURLWriter)
		if !ok {
			return fmt.Errorf("capture cannot restore %s", item.Name)
		}
		if err := setter.RestoreLLMBaseURL(item.Token); err != nil {
			return err
		}
	}
	return nil
}

func captureRestorePath() (string, error) {
	state, err := capture.StatePath()
	if err != nil {
		return "", err
	}
	return filepath.Join(filepath.Dir(state), "restore.json"), nil
}

func captureStatusText() string {
	var lines []string
	if captureGOOS == "windows" {
		lines = append(lines, "capture is not supported on windows yet")
	} else {
		path, err := schedule.CaptureUnitPath()
		if err != nil {
			lines = append(lines, err.Error())
		} else if _, err := os.Stat(path); err == nil {
			lines = append(lines, "capture unit installed "+path)
		} else {
			lines = append(lines, "capture unit is not installed")
		}
	}
	statePath, err := capture.StatePath()
	if err != nil {
		lines = append(lines, err.Error())
	} else if body, err := os.ReadFile(statePath); err == nil {
		var st capture.State
		if json.Unmarshal(body, &st) == nil && st.Port > 0 {
			lines = append(lines, fmt.Sprintf("port %d", st.Port))
			if captureListening(st.Port) {
				lines = append(lines, "running")
				_ = capture.RecordLastSeen(time.Now())
			} else {
				lines = append(lines, "not running")
				alert, sentence := capture.AbsenceAlert(st.LastSeen, time.Now())
				if alert != "" {
					lines = append(lines, alert, sentence)
				}
			}
		}
	}
	statusPath, err := capture.StatusPath()
	if err != nil {
		lines = append(lines, err.Error())
	} else {
		snap, readErr := capture.ReadStatus(statusPath)
		if readErr != nil && !os.IsNotExist(readErr) {
			lines = append(lines, readErr.Error())
			lines = append(lines, capture.UpdatesSentence)
		} else {
			lines = append(lines, capture.StatusSentences(snap)...)
		}
	}
	lines = append(lines, "a failed peer lookup follows the fail closed mode")
	lines = append(lines, capture.RawGitPushUncovered)
	lines = append(lines, capture.OtherUserUncovered)
	lines = append(lines, capture.ProxySettingsIgnoredGap)
	for _, w := range agent.AllWriters() {
		lines = append(lines, agent.CaptureBaseURLLine(w))
		lines = append(lines, agent.CaptureProviderKeyLine(w))
	}
	return joinLines(lines)
}

func captureListening(port int) bool {
	conn, err := net.DialTimeout("tcp", fmt.Sprintf("127.0.0.1:%d", port), 200*time.Millisecond)
	if err != nil {
		return false
	}
	conn.Close()
	return true
}

func joinLines(lines []string) string {
	out := ""
	for _, line := range lines {
		out += line + "\n"
	}
	return out
}
