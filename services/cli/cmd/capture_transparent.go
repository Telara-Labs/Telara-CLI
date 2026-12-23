package cmd

import (
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"

	"github.com/spf13/cobra"

	"gitlab.com/telara-labs/telara-cli/services/cli/internal/capture"
)

var captureTransparentCmd = &cobra.Command{
	Use:   "transparent",
	Short: "Show or change this device's transparent capture settings",
	Long:  "A value your organization sets cannot be changed here. status says where each value came from.",
	Args:  cobra.NoArgs,
	RunE:  runCaptureTransparent,
}

var (
	transparentFail      string
	transparentCAEnv     string
	transparentQUIC      bool
	transparentLocalhost bool
	transparentIPv4      string
	transparentIPv6      string
)

func init() {
	flags := captureTransparentCmd.Flags()
	flags.StringVar(&transparentFail, "fail", "", "open or closed when a matched flow cannot be decided")
	flags.StringVar(&transparentCAEnv, "runtime-ca-env", "", "none, agents_only or all")
	flags.BoolVar(&transparentQUIC, "allow-quic", false, "let UDP 443 through for matched apps")
	flags.BoolVar(&transparentLocalhost, "intercept-localhost", false, "capture loopback destinations too")
	flags.StringVar(&transparentIPv4, "synthetic-ipv4-cidr", "", "IPv4 range for synthetic addresses")
	flags.StringVar(&transparentIPv6, "synthetic-ipv6-cidr", "", "IPv6 range for synthetic addresses")
	captureCmd.AddCommand(captureTransparentCmd)
}

func managedTransparent() (*capture.TransparentSettings, error) {
	status, err := capture.StatusPath()
	if err != nil {
		return nil, err
	}
	body, err := os.ReadFile(filepath.Join(filepath.Dir(status), "managed-transparent.json"))
	if os.IsNotExist(err) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	var out capture.TransparentSettings
	if err := json.Unmarshal(body, &out); err != nil {
		return nil, fmt.Errorf("managed transparent settings are not readable: %w", err)
	}
	return &out, nil
}

func runCaptureTransparent(cmd *cobra.Command, _ []string) error {
	path, err := capture.TransparentPath()
	if err != nil {
		return err
	}
	local, err := capture.ReadLocalTransparent(path)
	if err != nil {
		return err
	}
	organization, err := managedTransparent()
	if err != nil {
		return err
	}
	device, err := capture.ReadDeviceTransparent()
	if err != nil {
		return err
	}
	managed := capture.OverlayTransparent(organization, device)
	if cmd.Flags().NFlag() > 0 {
		next := capture.TransparentSettings{}
		if local != nil {
			next = *local
		}
		changed := cmd.Flags().Changed
		if changed("fail") {
			next.Fail = transparentFail
		}
		if changed("runtime-ca-env") {
			next.RuntimeCAEnv = transparentCAEnv
		}
		if changed("allow-quic") {
			next.AllowQUIC = &transparentQUIC
		}
		if changed("intercept-localhost") {
			next.InterceptLocalhost = &transparentLocalhost
		}
		if changed("synthetic-ipv4-cidr") {
			next.SyntheticIPv4CIDR = transparentIPv4
		}
		if changed("synthetic-ipv6-cidr") {
			next.SyntheticIPv6CIDR = transparentIPv6
		}
		if err := capture.SetLocalTransparent(path, managed, next); err != nil {
			return err
		}
		local = &next
		fmt.Fprintln(cmd.OutOrStdout(), "saved. Restart capture for it to take effect.")
	}
	for _, line := range capture.Effective(managed, local).Sentences() {
		fmt.Fprintln(cmd.OutOrStdout(), line)
	}
	return nil
}
