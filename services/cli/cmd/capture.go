package cmd

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"os"
	"os/exec"
	"os/signal"
	"path/filepath"
	"runtime"
	"strconv"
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
	captureGOOS                  = runtime.GOOS
	captureEUID                  = os.Geteuid
	captureNoService             bool
	captureTransparentRedirect   bool
	captureServiceState          = schedule.CaptureServiceState
	captureSystemAccount         = requireSystemAccount
	captureOwnerSandbox          bool
	captureSandboxReadinessFile  string
	captureConfigFile            string
	captureNonInteractive        bool
	installCapture               = schedule.InstallCapture
	uninstallCapture             = schedule.UninstallCapture
	checkCaptureOwnerHelper      = capture.CheckOwnerHelperSocket
	startProtectedCaptureChannel = capture.StartProtectedCaptureChannel
	checkProtectedCaptureStopped = capture.CheckProtectedCaptureServiceStopped
	removeLegacyCapture          = removeLegacyCaptureService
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
		client.AppliedRulesVersion = capture.StoredRulesVersion
		r := &receiver.Receiver{
			Control:         client,
			InstallationKey: installationKey(),
			StartVersion:    since,
			Log:             capture.RedactingWriter(os.Stderr),
			Act:             func(context.Context) error { return nil },
			OnWait: func(w *api.ReceiverWait) {
				if w == nil {
					return
				}
				update := capture.ProfileUpdate{Version: w.Version, Raw: append(json.RawMessage(nil), w.CaptureProfile...), Rules: append(json.RawMessage(nil), w.NetworkRules...)}
				select {
				case <-ctx.Done():
				case updates <- update:
				}
			},
		}
		err = r.Run(ctx)
		if errors.Is(err, receiver.ErrNotBound) {
			fmt.Fprintln(capture.RedactingWriter(os.Stderr), err)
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
	cfg, err := capture.DefaultLaptopConfig()
	if err != nil {
		return capture.LaptopConfig{}, err
	}
	cfg.APIURL, cfg.MCPKey, cfg.InstallationKey = apiURL, key, installationKey()
	cfg.ReportUpload = func(reports []discovery.DiscoveryReport) error {
		client, err := receiverClient(false)
		if err != nil {
			return err
		}
		return capture.UploadReports(context.Background(), client, reports)
	}
	return cfg, nil
}

func init() {
	captureInstallCmd.Flags().BoolVar(&captureNoService, "no-service", false, "point clients at the proxy without installing the background service")
	captureRunCmd.Flags().StringVar(&captureConfigFile, "config-file", "", "read the workload proxy configuration from this file")
	captureRunCmd.Flags().BoolVar(&captureTransparentRedirect, "transparent", false, "redirect this host's TCP traffic here with nftables (Linux, needs CAP_NET_ADMIN)")
	captureRunCmd.Flags().BoolVar(&captureNonInteractive, "non-interactive", false, "refuse any prompt")
	captureOwnerEnrollCmd.Flags().BoolVar(&captureOwnerSandbox, "sandbox", false, "use the root-managed sandbox configuration for this user")
	captureSandboxReadinessCmd.Flags().StringVar(&captureSandboxReadinessFile, "config-file", "", "read the sandbox configuration from this file")
	captureCmd.AddCommand(captureInstallCmd, capturePrepareCmd, captureOwnerInstallCmd, captureStandaloneInstallCmd, captureStandaloneSandboxCmd, captureStandaloneRecoverCmd, captureOwnerEnrollCmd, captureOwnerRemoveCmd, captureRunCmd, captureStatusCmd, captureSandboxReadinessCmd, captureUninstallCmd, captureOwnerHelperCmd, captureOwnerWorkerCmd, captureOwnerServiceWorkerCmd, captureRootOwnerWorkerCmd, captureStandaloneOwnerChildCmd, captureOwnerIdentityWorkerCmd, captureOwnerReadinessWorkerCmd)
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

var capturePrepareCmd = &cobra.Command{
	Use: "prepare", Short: "Enroll this device and reserve the capture port", Args: cobra.NoArgs,
	RunE: func(cmd *cobra.Command, args []string) error { return prepareCaptureCommand() },
}

func prepareCaptureCommand() error {
	if captureGOOS == "linux" {
		if err := removeLegacyCapture(); err != nil {
			return err
		}
	}
	if err := captureEnroll(); err != nil {
		return err
	}
	_, err := capture.EnsurePort()
	return err
}

func removeLegacyCaptureService() error {
	path, err := schedule.CaptureUnitPath()
	if err != nil {
		return err
	}
	info, err := os.Lstat(path)
	missing := os.IsNotExist(err)
	if err != nil && !missing {
		return fmt.Errorf("legacy capture service unavailable: %w", err)
	}
	if !missing && !info.Mode().IsRegular() {
		return fmt.Errorf("legacy capture unit is not a regular file")
	}
	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
	defer cancel()
	unit := schedule.CaptureLabel + ".service"
	if missing {
		out, err := exec.CommandContext(ctx, "systemctl", "--user", "show", unit, "--property=LoadState,ActiveState").Output()
		if err != nil {
			return fmt.Errorf("legacy capture service state unavailable: %w", err)
		}
		state := strings.Split(strings.TrimSpace(string(out)), "\n")
		seen := map[string]bool{}
		for _, line := range state {
			if seen[line] {
				return fmt.Errorf("legacy capture service state is ambiguous")
			}
			seen[line] = true
		}
		if len(seen) == 2 && seen["LoadState=not-found"] && seen["ActiveState=inactive"] {
			return nil
		}
		return fmt.Errorf("legacy capture service has no unit file but is not confirmed absent and inactive")
	}
	if out, err := exec.CommandContext(ctx, "systemctl", "--user", "disable", "--now", unit).CombinedOutput(); err != nil {
		return fmt.Errorf("cannot stop legacy capture service: %w: %s", err, strings.TrimSpace(string(out)))
	}
	out, err := exec.CommandContext(ctx, "systemctl", "--user", "show", unit, "--property=ActiveState").Output()
	if err != nil || (strings.TrimSpace(string(out)) != "ActiveState=inactive" && strings.TrimSpace(string(out)) != "ActiveState=failed") {
		return fmt.Errorf("legacy capture service is not confirmed stopped")
	}
	current, err := os.Lstat(path)
	if err != nil || !os.SameFile(info, current) {
		return fmt.Errorf("legacy capture unit changed during removal")
	}
	if err := os.Remove(path); err != nil {
		return fmt.Errorf("cannot remove legacy capture unit: %w", err)
	}
	if out, err := exec.CommandContext(ctx, "systemctl", "--user", "daemon-reload").CombinedOutput(); err != nil {
		return fmt.Errorf("legacy capture unit removed but service manager reload failed: %w: %s", err, strings.TrimSpace(string(out)))
	}
	return nil
}

func configureOwnerService(cmd *cobra.Command, args []string, enable bool) error {
	uid, err := strconv.ParseUint(args[0], 10, 32)
	if err != nil || uid == 0 || strconv.FormatUint(uid, 10) != args[0] {
		return fmt.Errorf("protected capture UID must be a non-root numeric UID")
	}
	var configureErr error
	if enable && captureOwnerSandbox {
		configureErr = capture.ConfigureProtectedCaptureSandboxService(cmd.Context(), uint32(uid))
	} else {
		configureErr = capture.ConfigureProtectedCaptureService(cmd.Context(), uint32(uid), enable)
	}
	if configureErr != nil {
		return configureErr
	}
	if enable && captureOwnerSandbox {
		fmt.Printf("protected sandbox service enabled; run capture sandbox-readiness --config-file /etc/telara/capture-sandbox-%d.json as the service user\n", uid)
	} else if enable {
		fmt.Println("protected service enabled; run capture install as the prepared user to verify readiness")
	} else {
		fmt.Println("protected service disabled")
	}
	return nil
}

var captureOwnerEnrollCmd = &cobra.Command{
	Use: "owner-enroll UID", Short: "Enable the root-managed capture service for a prepared user", Args: cobra.ExactArgs(1),
	RunE: func(cmd *cobra.Command, args []string) error { return configureOwnerService(cmd, args, true) },
}

var captureOwnerInstallCmd = &cobra.Command{
	Use: "owner-install ASSET_DIRECTORY", Short: "Install root-controlled capture service assets", Args: cobra.ExactArgs(1),
	RunE: func(cmd *cobra.Command, args []string) error {
		if err := capture.InstallAndRestartProtectedCaptureAssets(cmd.Context(), args[0]); err != nil {
			return err
		}
		fmt.Println("capture assets installed and active services restarted")
		return nil
	},
}

var captureStandaloneInstallCmd = &cobra.Command{
	Use: "owner-install-standalone ASSET_DIRECTORY", Short: "Install the protected binary for a non-systemd host", Args: cobra.ExactArgs(1),
	RunE: func(cmd *cobra.Command, args []string) error { return capture.InstallStandaloneCaptureBinary(args[0]) },
}

var captureStandaloneSandboxCmd = &cobra.Command{
	Use: "sandbox-supervise UID [UID...]", Short: "Run protected sandbox services on a non-systemd host", Args: cobra.MinimumNArgs(1),
	RunE: func(cmd *cobra.Command, args []string) error {
		uids := make([]uint32, 0, len(args))
		seen := make(map[uint32]bool, len(args))
		for _, arg := range args {
			uid, err := strconv.ParseUint(arg, 10, 32)
			if err != nil || uid == 0 || strconv.FormatUint(uid, 10) != arg || seen[uint32(uid)] {
				return fmt.Errorf("standalone capture UIDs must be distinct canonical non-root numbers")
			}
			seen[uint32(uid)] = true
			uids = append(uids, uint32(uid))
		}
		ctx, stop := signal.NotifyContext(cmd.Context(), os.Interrupt, syscall.SIGTERM)
		defer stop()
		return capture.RunStandaloneSandbox(ctx, uids)
	},
}

var captureStandaloneRecoverCmd = &cobra.Command{
	Use: "sandbox-recover UID", Short: "Recover stopped standalone capture resources", Args: cobra.ExactArgs(1),
	RunE: func(cmd *cobra.Command, args []string) error {
		uid, err := strconv.ParseUint(args[0], 10, 32)
		if err != nil || uid == 0 || strconv.FormatUint(uid, 10) != args[0] {
			return fmt.Errorf("standalone capture UID invalid")
		}
		return capture.RecoverStandaloneSandbox(uint32(uid))
	},
}

var captureOwnerRemoveCmd = &cobra.Command{
	Use: "owner-remove UID", Short: "Disable the root-managed capture service for a user", Args: cobra.ExactArgs(1),
	RunE: func(cmd *cobra.Command, args []string) error { return configureOwnerService(cmd, args, false) },
}

var captureRunCmd = &cobra.Command{
	Use:   "run",
	Short: "Listen on the recorded capture port",
	RunE: func(cmd *cobra.Command, args []string) error {
		ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
		defer stop()
		return capture.RedactError(runCaptureCommand(ctx))
	},
}

var captureOwnerHelperCmd = &cobra.Command{
	Use:    "owner-helper",
	Hidden: true,
	Args:   cobra.NoArgs,
	RunE: func(cmd *cobra.Command, args []string) error {
		ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
		defer stop()
		return capture.RunOwnerEvidenceHelper(ctx)
	},
}

var captureOwnerWorkerCmd = &cobra.Command{
	Use: "owner-helper-worker", Hidden: true, Args: cobra.NoArgs,
	RunE: func(cmd *cobra.Command, args []string) error { return capture.RunOwnerEvidenceWorker() },
}

var captureOwnerServiceWorkerCmd = &cobra.Command{
	Use: "owner-service-worker UID PID", Hidden: true, Args: cobra.ExactArgs(2),
	RunE: func(cmd *cobra.Command, args []string) error {
		uid, err := strconv.ParseUint(args[0], 10, 32)
		if err != nil || uid == 0 || strconv.FormatUint(uid, 10) != args[0] {
			return fmt.Errorf("capture service UID invalid")
		}
		pid, err := strconv.Atoi(args[1])
		if err != nil || pid <= 0 || strconv.Itoa(pid) != args[1] {
			return fmt.Errorf("capture service PID invalid")
		}
		return capture.RunOwnerServiceWorker(uint32(uid), pid)
	},
}

var captureRootOwnerWorkerCmd = &cobra.Command{
	Use: "root-owner-worker", Hidden: true, Args: cobra.NoArgs,
	RunE: func(cmd *cobra.Command, args []string) error { return capture.RunRootSandboxOwnerWorker() },
}

var captureStandaloneOwnerChildCmd = &cobra.Command{
	Use: "owner-standalone-child UID", Hidden: true, Args: cobra.ExactArgs(1),
	RunE: func(cmd *cobra.Command, args []string) error {
		uid, err := strconv.ParseUint(args[0], 10, 32)
		if err != nil || uid == 0 || strconv.FormatUint(uid, 10) != args[0] {
			return fmt.Errorf("standalone capture UID invalid")
		}
		return capture.RunStandaloneCaptureChild(uint32(uid))
	},
}

var captureOwnerIdentityWorkerCmd = &cobra.Command{
	Use: "owner-identity-worker", Hidden: true, Args: cobra.NoArgs,
	RunE: func(cmd *cobra.Command, args []string) error { return capture.RunOwnerIdentityWorker() },
}

var captureOwnerReadinessWorkerCmd = &cobra.Command{
	Use: "owner-readiness-worker PORT", Hidden: true, Args: cobra.ExactArgs(1),
	RunE: func(cmd *cobra.Command, args []string) error {
		port, err := strconv.Atoi(args[0])
		if err != nil || port <= 0 || port > 65535 || strconv.Itoa(port) != args[0] {
			return fmt.Errorf("capture readiness port invalid")
		}
		return capture.RunOwnerReadinessWorker(port)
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

var captureSandboxReadinessCmd = &cobra.Command{
	Use: "sandbox-readiness", Short: "Verify the protected sandbox listener", Args: cobra.NoArgs,
	RunE: func(cmd *cobra.Command, args []string) error {
		if captureSandboxReadinessFile == "" {
			return fmt.Errorf("sandbox readiness requires --config-file")
		}
		cfg, err := capture.LoadSandboxConfig(captureSandboxReadinessFile)
		if err != nil {
			return err
		}
		if err := capture.CheckOwnerHelperSocketForPort(cfg.ListenPort); err != nil {
			return err
		}
		fmt.Println("protected sandbox capture is ready")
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
		if captureGOOS == "linux" {
			if captureEUID() == 0 {
				finish, err := capture.BeginRootSandboxEvidence()
				if err != nil {
					return err
				}
				defer finish()
				return capture.RunSandbox(ctx, cfg)
			}
			runCtx, cancel := context.WithCancel(ctx)
			defer cancel()
			errs, err := startProtectedCaptureChannel(runCtx)
			if err != nil {
				return err
			}
			channelDone := make(chan error, 1)
			go func() {
				err := <-errs
				if err != nil {
					cancel()
				}
				channelDone <- err
			}()
			runErr := capture.RunSandbox(runCtx, cfg)
			cancel()
			if channelErr := <-channelDone; channelErr != nil {
				return channelErr
			}
			return runErr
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
		updates <- capture.ProfileUpdate{Version: first.Version, Raw: append(json.RawMessage(nil), first.CaptureProfile...), Rules: append(json.RawMessage(nil), first.NetworkRules...)}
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
	cfg.Transparent = captureTransparentRedirect
	if captureGOOS == "linux" {
		errs, err := startProtectedCaptureChannel(runCtx)
		if err != nil {
			return err
		}
		go func() {
			if err, ok := <-errs; ok && err != nil {
				stop(err)
			}
		}()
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
		return installWindowsCaptureCommand(noService)
	}
	if captureGOOS == "linux" {
		if noService {
			return fmt.Errorf("Linux capture requires a root-managed protected service")
		}
		if err := checkCaptureOwnerHelper(); err != nil {
			return fmt.Errorf("prepare capture and enable its root-managed service before configuring clients: %w", err)
		}
		port, err := capture.EnsurePort()
		if err != nil {
			return err
		}
		if err := pointCaptureClients(port); err != nil {
			return err
		}
		fmt.Println("protected capture service installed")
		return nil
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

func installWindowsCaptureCommand(noService bool) error {
	if noService {
		return fmt.Errorf("capture on Windows runs as the %s service, --no-service is not supported", capture.CaptureServiceName)
	}
	if err := captureSystemAccount(); err != nil {
		return err
	}
	if err := captureEnroll(); err != nil {
		return err
	}
	if _, err := capture.EnsurePort(); err != nil {
		return err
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
	if err := capture.WriteRestoreRecord(path, body); err != nil {
		restoreCapture(saved)
		return err
	}
	return nil
}

func uninstallCaptureCommand() error {
	if captureGOOS == "linux" {
		if err := checkProtectedCaptureStopped(context.Background(), uint32(os.Getuid())); err != nil {
			return fmt.Errorf("disable the protected service with capture owner-remove before uninstalling: %w", err)
		}
		if err := removeLegacyCapture(); err != nil {
			return err
		}
	}
	path, err := captureRestorePath()
	if err != nil {
		return err
	}
	body, err := capture.ReadRestoreRecord(path)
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
	if captureGOOS != "linux" {
		if err := uninstallCapture(); err != nil {
			return err
		}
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
		if state, err := captureServiceState(); err != nil {
			lines = append(lines, err.Error())
		} else {
			lines = append(lines, "capture service "+state)
		}
		if statePath, err := capture.StatePath(); err == nil {
			if _, err := os.Stat(filepath.Join(filepath.Dir(statePath), "ca", "key.pem")); err == nil {
				lines = append(lines, "device key is a DPAPI protected file, not held by a TPM")
			}
		}
	} else if captureGOOS == "linux" {
		lines = append(lines, "capture uses a root-managed protected service")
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
		if json.Unmarshal(body, &st) == nil && st.Port > 0 && st.Port <= 65535 {
			lines = append(lines, fmt.Sprintf("port %d", st.Port))
			if captureGOOS == "linux" {
				if err := checkCaptureOwnerHelper(); err != nil {
					lines = append(lines, "capture readiness unavailable: "+err.Error())
				} else {
					lines = append(lines, "running")
					if err := capture.RecordLastSeen(time.Now()); err != nil {
						lines = append(lines, "capture last-seen update failed: "+err.Error())
					}
				}
			} else if captureListening(st.Port) {
				lines = append(lines, "running")
				if err := capture.RecordLastSeen(time.Now()); err != nil {
					lines = append(lines, "capture last-seen update failed: "+err.Error())
				}
			} else {
				lines = append(lines, "not running")
				alert, sentence := capture.AbsenceAlert(st.LastSeen, time.Now())
				if alert != "" {
					lines = append(lines, alert, sentence)
				}
			}
		} else {
			lines = append(lines, "capture state is invalid")
		}
	} else if os.IsNotExist(err) {
		lines = append(lines, "capture is not prepared")
	} else {
		lines = append(lines, "capture state unavailable: "+err.Error())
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
	coexistCtx, cancelCoexist := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancelCoexist()
	lines = append(lines, capture.CoexistSentences(capture.DetectCoexisting(coexistCtx))...)
	if version := capture.StoredRulesVersion(); version > 0 {
		lines = append(lines, fmt.Sprintf("network rules version %d applied", version))
		if expired, stale := capture.StoredRulesExpiredAt(time.Now()); stale {
			lines = append(lines, "network rules are stale since "+expired.Format(time.RFC3339)+". Blocks still apply and unmatched traffic is open")
		}
	} else {
		lines = append(lines, "no network rules delivered")
	}
	lines = append(lines, "a failed peer lookup closes the connection")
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
