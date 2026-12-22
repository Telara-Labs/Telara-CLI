package cmd

import (
	"context"
	"errors"
	"fmt"
	"io"
	"os"
	"os/exec"
	"os/user"
	"path/filepath"
	"runtime"
	"sort"
	"strings"
	"time"

	"github.com/spf13/cobra"
	"gitlab.com/telara-labs/telara-cli/services/cli/internal/api"
	"gitlab.com/telara-labs/telara-cli/services/cli/internal/auth"
	"gitlab.com/telara-labs/telara-cli/services/cli/internal/config"
	"gitlab.com/telara-labs/telara-cli/services/cli/internal/mcpquarantine"
	"gitlab.com/telara-labs/telara-cli/services/cli/internal/schedule"
	"gitlab.com/telara-labs/telara-cli/services/cli/internal/skillshare"
)

const enrollmentKeyRejected = "This enrollment key is no longer valid. Ask your administrator for a new one."

var (
	errNotEnrolled = errors.New("not enrolled")
	errKeyRejected = errors.New(enrollmentKeyRejected)
)

var systemEnrollmentKeyPath = defaultSystemEnrollmentKeyPath()

func defaultSystemEnrollmentKeyPath() string {
	switch runtime.GOOS {
	case "darwin":
		return "/Library/Application Support/Telara/enrollment.key"
	case "windows":
		base := os.Getenv("ProgramData")
		if base == "" {
			base = `C:\ProgramData`
		}
		return filepath.Join(base, "Telara", "enrollment.key")
	default:
		return "/etc/telara/enrollment.key"
	}
}

func enrollDevice(ctx context.Context, endpoint, keyFile string) (auth.DeviceCredential, error) {
	var none auth.DeviceCredential
	raw, err := os.ReadFile(keyFile)
	if err != nil {
		return none, fmt.Errorf("read the enrollment key file: %w", err)
	}
	secret := strings.TrimSpace(string(raw))
	if secret == "" {
		return none, fmt.Errorf("the enrollment key file %s is empty", keyFile)
	}
	current, err := user.Current()
	if err != nil {
		return none, fmt.Errorf("determine the signed-in operating system user: %w", err)
	}
	hostname, err := os.Hostname()
	if err != nil {
		hostname = ""
	}
	out, err := api.NewClient(endpoint, "").EnrollDevice(ctx, api.DeviceEnrollment{
		Secret:          secret,
		InstallationKey: installationKey(),
		SerialNumber:    serialNumber(),
		OSUser:          current.Username,
		Hostname:        hostname,
	})
	if err != nil {
		if strings.Contains(err.Error(), enrollmentKeyRejected) {
			return none, errKeyRejected
		}
		return none, fmt.Errorf("enroll this device: %w", err)
	}
	cred := auth.DeviceCredential{APIURL: endpoint, Token: out.DeviceToken, DeviceID: out.DeviceID}
	if err := auth.SaveDeviceCredential(cred); err != nil {
		return none, err
	}
	return cred, nil
}

func serialNumber() string {
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	switch runtime.GOOS {
	case "darwin":
		out, err := exec.CommandContext(ctx, "/usr/sbin/ioreg", "-rd1", "-c", "IOPlatformExpertDevice").Output()
		if err != nil {
			return ""
		}
		return ioregSerial(string(out))
	case "windows":
		out, err := exec.CommandContext(ctx, "powershell", "-NoProfile", "-Command", "(Get-CimInstance Win32_BIOS).SerialNumber").Output()
		if err != nil {
			return ""
		}
		return strings.TrimSpace(string(out))
	default:
		raw, err := os.ReadFile("/sys/class/dmi/id/product_serial")
		if err != nil {
			return ""
		}
		return strings.TrimSpace(string(raw))
	}
}

func ioregSerial(out string) string {
	for _, line := range strings.Split(out, "\n") {
		key, value, found := strings.Cut(line, "=")
		if found && strings.Trim(strings.TrimLeft(key, "| \t"), `"`+" ") == "IOPlatformSerialNumber" {
			return strings.Trim(strings.TrimSpace(value), `"`)
		}
	}
	return ""
}

func reportingCredential(ctx context.Context, loginURL, deviceURL string) (token, endpoint string, err error) {
	token, err = auth.LoadToken(loginURL)
	if err == nil {
		return token, loginURL, nil
	}
	if !errors.Is(err, auth.ErrNoToken) {
		return "", "", err
	}
	cred, err := auth.LoadDeviceCredential(deviceURL)
	if err == nil {
		return cred.Token, deviceURL, nil
	}
	if !errors.Is(err, auth.ErrNoToken) {
		return "", "", err
	}
	if _, err := os.Stat(systemEnrollmentKeyPath); errors.Is(err, os.ErrNotExist) {
		return "", "", errNotEnrolled
	} else if err != nil {
		return "", "", fmt.Errorf("read the enrollment key file: %w", err)
	}
	cred, err = enrollDevice(ctx, deviceURL, systemEnrollmentKeyPath)
	if err != nil {
		return "", "", err
	}
	return cred.Token, deviceURL, nil
}

func restoreQuarantined(home string, out io.Writer) []string {
	var left []string
	actions, err := mcpquarantine.Sync(home, map[string]bool{}, time.Now())
	for _, a := range actions {
		if a.Kind == "reinstated" {
			fmt.Fprintf(out, "Put MCP server %q back in %s\n", a.Server, a.Path)
		}
	}
	if err != nil {
		left = append(left, err.Error())
	}
	credentials, err := mcpquarantine.SyncCredentials(home, nil, time.Now())
	for _, a := range credentials {
		if a.Kind == "credential_restored" {
			fmt.Fprintf(out, "Put a credential back in %s, server %q\n", a.Path, a.Server)
		}
	}
	if err != nil {
		left = append(left, err.Error())
	}
	skills, err := skillshare.Reinstate(home, nil)
	for _, a := range skills {
		if a.Kind == "reinstated" {
			fmt.Fprintf(out, "Put skill %q back at %s\n", a.SkillName, a.To)
		}
	}
	if err != nil {
		left = append(left, err.Error())
	}
	for _, root := range []string{mcpquarantine.Root(home), mcpquarantine.CredentialRoot(home), skillshare.QuarantineRoot(home)} {
		entries, err := os.ReadDir(root)
		if errors.Is(err, os.ErrNotExist) {
			continue
		}
		if err != nil {
			left = append(left, err.Error())
			continue
		}
		for _, e := range entries {
			left = append(left, filepath.Join(root, e.Name()))
		}
	}
	sort.Strings(left)
	return left
}

func uninstallDevice(out io.Writer) error {
	home, err := os.UserHomeDir()
	if err != nil {
		return fmt.Errorf("resolve home directory: %w", err)
	}
	left := restoreQuarantined(home, out)

	var failed []error
	if err := schedule.UninstallReceiver(); err != nil {
		failed = append(failed, fmt.Errorf("remove the receiver service: %w", err))
	}
	if err := schedule.Uninstall(); err != nil {
		failed = append(failed, fmt.Errorf("remove the scheduled scan: %w", err))
	}
	keyPath, err := receiverKeyPath()
	if err != nil {
		failed = append(failed, err)
	} else if err := os.Remove(keyPath); err != nil && !errors.Is(err, os.ErrNotExist) {
		failed = append(failed, fmt.Errorf("remove the receiver key: %w", err))
	}
	if err := auth.DeleteDeviceCredential(); err != nil {
		failed = append(failed, err)
	}
	if len(left) > 0 {
		failed = append(failed, fmt.Errorf("could not restore:\n  %s", strings.Join(left, "\n  ")))
	}
	return errors.Join(failed...)
}

var deviceKeyFile string

var deviceCmd = &cobra.Command{
	Use:   "device",
	Short: "Enroll or remove a machine managed by your organization",
}

var deviceEnrollCmd = &cobra.Command{
	Use:   "enroll",
	Short: "Give this machine its own credential from an enrollment key",
	RunE: func(cmd *cobra.Command, args []string) error {
		keyFile := deviceKeyFile
		if keyFile == "" {
			keyFile = systemEnrollmentKeyPath
		}
		cred, err := enrollDevice(cmd.Context(), config.ScanSubmitEndpoint(), keyFile)
		if err != nil {
			return err
		}
		fmt.Fprintf(cmd.OutOrStdout(), "This device is enrolled (%s).\n", cred.DeviceID)
		return nil
	},
}

var deviceUninstallCmd = &cobra.Command{
	Use:   "uninstall",
	Short: "Put quarantined files back and remove this device's credential",
	RunE: func(cmd *cobra.Command, args []string) error {
		if err := uninstallDevice(cmd.OutOrStdout()); err != nil {
			return err
		}
		fmt.Fprintln(cmd.OutOrStdout(), "Removed this device's credential.")
		return nil
	},
}

func init() {
	deviceEnrollCmd.Flags().StringVar(&deviceKeyFile, "key-file", "", "file holding the enrollment key (default: the one device management installs)")
	deviceCmd.AddCommand(deviceEnrollCmd, deviceUninstallCmd)
	rootCmd.AddCommand(deviceCmd)
}
