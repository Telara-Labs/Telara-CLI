package cmd

import (
	"fmt"
	"os"
	"os/exec"
	"slices"

	"github.com/spf13/cobra"
)

func bigqueryEndpoint(cmd *cobra.Command, name string) (string, string, error) {
	r, url, token, err := webEndpoint(cmd.Context(), name)
	if err == nil && r.Technology != "bigquery" {
		err = fmt.Errorf("%q is a %s connection, not BigQuery", name, r.Technology)
	}
	return url, token, err
}

func bigqueryCommand(cmd *cobra.Command, url, token, caFile string, args, environ []string) *exec.Cmd {
	full := []string{"--api=" + url}
	if caFile != "" {
		full = append(full, "--ca_certificates_file="+caFile)
	}
	child := exec.CommandContext(cmd.Context(), "bq", append(full, args...)...)
	child.Env = append(slices.Clone(environ), "CLOUDSDK_AUTH_ACCESS_TOKEN="+token)
	return child
}

var bqCmd = &cobra.Command{
	Use:   "bq",
	Short: "Query BigQuery through a Telara connector",
}

var bqRunCmd = &cobra.Command{
	Use:   "run <connection> -- <bq arguments>",
	Short: "Run bq against a connection",
	Args:  cobra.MinimumNArgs(1),
	RunE: func(cmd *cobra.Command, args []string) error {
		url, token, err := bigqueryEndpoint(cmd, args[0])
		if err != nil {
			return err
		}
		if _, err := exec.LookPath("bq"); err != nil {
			return fmt.Errorf("bq is not installed or not on PATH")
		}
		child := bigqueryCommand(cmd, url, token, caCertPath, args[1:], os.Environ())
		child.Stdin, child.Stdout, child.Stderr = os.Stdin, os.Stdout, os.Stderr
		return child.Run()
	},
}

var bqURLCmd = &cobra.Command{
	Use:   "url <connection>",
	Short: "Print the API endpoint for a BigQuery library",
	Args:  cobra.ExactArgs(1),
	RunE: func(cmd *cobra.Command, args []string) error {
		url, _, err := bigqueryEndpoint(cmd, args[0])
		if err != nil {
			return err
		}
		fmt.Fprintln(cmd.OutOrStdout(), url)
		return nil
	},
}

func init() {
	connectionFlags(bqRunCmd, bqURLCmd)
	bqCmd.AddCommand(bqRunCmd, bqURLCmd)
	rootCmd.AddCommand(bqCmd)
}
