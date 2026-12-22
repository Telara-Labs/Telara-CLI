package cmd

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"time"

	"github.com/spf13/cobra"
	"gitlab.com/telara-labs/telara-cli/services/cli/internal/api"
)

type awsAccessKey struct {
	ID        string    `json:"id"`
	Secret    string    `json:"secret"`
	ExpiresAt time.Time `json:"expires_at"`
}

func issueAccessKey(ctx context.Context, apiURL, token string, r connectorResource) (awsAccessKey, error) {
	var key awsAccessKey
	body, err := json.Marshal(map[string]string{"connector_id": r.ConnectorID, "resource_id": r.ResourceID})
	if err != nil {
		return key, err
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, strings.TrimRight(apiURL, "/")+"/v1/connector/access-keys", bytes.NewReader(body))
	if err != nil {
		return key, err
	}
	req.Header.Set("Authorization", "Bearer "+token)
	req.Header.Set("Content-Type", "application/json")
	res, err := (&http.Client{Timeout: 30 * time.Second, Transport: api.NewTransport()}).Do(req)
	if err != nil {
		return key, fmt.Errorf("issue access key: %w", err)
	}
	defer res.Body.Close()
	if res.StatusCode != http.StatusOK {
		var refusal struct {
			Message string `json:"message"`
		}
		_ = json.NewDecoder(res.Body).Decode(&refusal)
		return key, fmt.Errorf("issue access key: Telara answered %d %s", res.StatusCode, refusal.Message)
	}
	if err := json.NewDecoder(res.Body).Decode(&key); err != nil || key.ID == "" || key.Secret == "" {
		return key, errors.New("issue access key: the answer is incomplete")
	}
	return key, nil
}

func writeCredentialProcess(out io.Writer, key awsAccessKey) error {
	return json.NewEncoder(out).Encode(map[string]any{"Version": 1, "AccessKeyId": key.ID,
		"SecretAccessKey": key.Secret, "Expiration": key.ExpiresAt.UTC().Format(time.RFC3339)})
}

func signedConnection(r connectorResource) error {
	if r.Engine != "http" || r.Region == "" {
		return fmt.Errorf("%s connections are not opened with AWS clients", r.Technology)
	}
	return nil
}

func replaceSection(content, header, body string) string {
	var out []string
	skipping := false
	for _, line := range strings.Split(content, "\n") {
		if strings.HasPrefix(line, "[") {
			skipping = strings.TrimSpace(line) == header
		}
		if !skipping {
			out = append(out, line)
		}
	}
	kept := strings.TrimRight(strings.Join(out, "\n"), "\n")
	if kept != "" {
		kept += "\n\n"
	}
	return kept + header + "\n" + body
}

func awsConfigFile() (string, error) {
	if path := os.Getenv("AWS_CONFIG_FILE"); path != "" {
		return path, nil
	}
	home, err := os.UserHomeDir()
	return filepath.Join(home, ".aws", "config"), err
}

func writeAWSProfile(path, executable string, r connectorResource, connection, url, caFile string) (string, error) {
	if err := signedConnection(r); err != nil {
		return "", err
	}
	if strings.ContainsAny(connection, " \t\r\n\"'[]") {
		return "", fmt.Errorf("the connection name %q cannot be written to an AWS profile", connection)
	}
	name := "telara-" + connection
	process := fmt.Sprintf("%q aws credentials %s", executable, connection)
	if r.ConnectorName != "" {
		process += fmt.Sprintf(" --connector %q", r.ConnectorName)
	}
	body := "region = " + r.Region + "\nendpoint_url = " + url + "\ncredential_process = " + process + "\n"
	if caFile != "" {
		body += "ca_bundle = " + caFile + "\n"
	}
	if r.Technology == "s3" {
		body += "s3 =\n    addressing_style = path\n"
	}
	old, err := os.ReadFile(path)
	if err != nil && !errors.Is(err, fs.ErrNotExist) {
		return "", err
	}
	return name, writePrivate(path, []byte(replaceSection(string(old), "[profile "+name+"]", body)))
}

var awsCmd = &cobra.Command{
	Use:   "aws",
	Short: "Use AWS clients through a Telara connector",
}

var awsConfigureCmd = &cobra.Command{
	Use:   "configure <connection>",
	Short: "Write an AWS profile for a connection",
	Args:  cobra.ExactArgs(1),
	RunE: func(cmd *cobra.Command, args []string) error {
		r, url, _, err := webEndpoint(cmd.Context(), args[0])
		if err != nil {
			return err
		}
		path, err := awsConfigFile()
		if err != nil {
			return err
		}
		executable, err := os.Executable()
		if err != nil {
			return err
		}
		name, err := writeAWSProfile(path, executable, r, args[0], url, caCertPath)
		if err != nil {
			return err
		}
		fmt.Fprintf(cmd.OutOrStdout(), "Wrote AWS profile %s. Use it with: aws --profile %s ...\n", name, name)
		return nil
	},
}

var awsCredentialsCmd = &cobra.Command{
	Use:   "credentials <connection>",
	Short: "Print a short-lived key pair, for credential_process",
	Args:  cobra.ExactArgs(1),
	RunE: func(cmd *cobra.Command, args []string) error {
		resources, token, err := dbResources(cmd.Context())
		if err != nil {
			return err
		}
		r, err := pickConnection(resources, args[0], dbConnectorName)
		if err != nil {
			return err
		}
		if err := signedConnection(r); err != nil {
			return err
		}
		key, err := issueAccessKey(cmd.Context(), prefs.APIURL, token, r)
		if err != nil {
			return err
		}
		return writeCredentialProcess(cmd.OutOrStdout(), key)
	},
}

func init() {
	connectionFlags(awsConfigureCmd)
	awsCredentialsCmd.Flags().StringVar(&dbConnectorName, "connector", "", "connector that serves the connection")
	awsCmd.AddCommand(awsConfigureCmd, awsCredentialsCmd)
	rootCmd.AddCommand(awsCmd)
}
