package cmd

import (
	"fmt"
	"os"
	"path/filepath"
	"regexp"
	"runtime"
	"strings"

	"github.com/spf13/cobra"
	cliconfig "gitlab.com/telara-labs/telara-cli/services/cli/internal/config"
)

var gcloudServices = map[string]struct{ property, path string }{
	"bigquery": {"bigquery", "/bigquery/v2/"},
}

var gcloudName = regexp.MustCompile(`[^a-z0-9-]+`)

func gcloudDir() (string, error) {
	if dir := os.Getenv("CLOUDSDK_CONFIG"); dir != "" {
		return dir, nil
	}
	if runtime.GOOS == "windows" {
		return filepath.Join(os.Getenv("APPDATA"), "gcloud"), nil
	}
	home, err := os.UserHomeDir()
	return filepath.Join(home, ".config", "gcloud"), err
}

func writeGcloudConfiguration(gcloud, telara string, r connectorResource, connection, url, token, caFile string) (string, error) {
	service, ok := gcloudServices[r.Technology]
	if !ok {
		return "", fmt.Errorf("gcloud is not opened for %s connections", r.Technology)
	}
	name := "telara-" + strings.Trim(gcloudName.ReplaceAllString(strings.ToLower(connection), "-"), "-")
	tokenFile := filepath.Join(telara, "gcloud", name+".token")
	if err := writePrivate(tokenFile, []byte(token)); err != nil {
		return "", err
	}
	var out strings.Builder
	out.WriteString("[auth]\naccess_token_file = " + tokenFile + "\n")
	if caFile != "" {
		out.WriteString("[core]\ncustom_ca_certs_file = " + caFile + "\n")
	}
	out.WriteString("[api_endpoint_overrides]\n" + service.property + " = " + url + service.path + "\n")
	return name, writePrivate(filepath.Join(gcloud, "configurations", "config_"+name), []byte(out.String()))
}

var gcloudCmd = &cobra.Command{
	Use:   "gcloud",
	Short: "Use gcloud through a Telara connector",
}

var gcloudConfigureCmd = &cobra.Command{
	Use:   "configure <connection>",
	Short: "Write a gcloud configuration for a connection",
	Long:  "Write a gcloud configuration for a connection. Run it again after the next telara login to refresh its token file.",
	Args:  cobra.ExactArgs(1),
	RunE: func(cmd *cobra.Command, args []string) error {
		r, url, token, err := webEndpoint(cmd.Context(), args[0])
		if err != nil {
			return err
		}
		gcloud, err := gcloudDir()
		if err != nil {
			return err
		}
		telara, err := cliconfig.ConfigDir()
		if err != nil {
			return err
		}
		name, err := writeGcloudConfiguration(gcloud, telara, r, args[0], url, token, caCertPath)
		if err != nil {
			return err
		}
		fmt.Fprintf(cmd.OutOrStdout(), "Wrote gcloud configuration %s. Use it with: gcloud --configuration=%s ...\n", name, name)
		return nil
	},
}

func init() {
	connectionFlags(gcloudConfigureCmd)
	gcloudCmd.AddCommand(gcloudConfigureCmd)
	rootCmd.AddCommand(gcloudCmd)
}
